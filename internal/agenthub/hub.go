package agenthub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

type agentConn struct {
	nodeID       int64
	role         string
	arch         string
	ws           *websocket.Conn
	writeTimeout time.Duration
	connectedAt  time.Time
	mu           sync.Mutex
}

type ControlLiveness struct {
	ReadTimeout  time.Duration
	PingInterval time.Duration
	WriteTimeout time.Duration
}

func DefaultControlLiveness() ControlLiveness {
	return ControlLiveness{
		ReadTimeout:  45 * time.Second,
		PingInterval: 15 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
}

func (l ControlLiveness) Normalized() ControlLiveness {
	d := DefaultControlLiveness()
	if l.ReadTimeout <= 0 {
		l.ReadTimeout = d.ReadTimeout
	}
	if l.PingInterval <= 0 {
		l.PingInterval = d.PingInterval
	}
	if l.WriteTimeout <= 0 {
		l.WriteTimeout = d.WriteTimeout
	}
	return l
}

func InstallControlLiveness(ws *websocket.Conn, l ControlLiveness) func() {
	l = l.Normalized()
	refresh := func() {
		_ = ws.SetReadDeadline(time.Now().Add(l.ReadTimeout))
	}
	ws.SetPongHandler(func(string) error {
		refresh()
		return nil
	})
	ws.SetPingHandler(func(appData string) error {
		refresh()
		return ws.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(l.WriteTimeout))
	})
	refresh()
	return refresh
}

func RunControlPingLoop(stop <-chan struct{}, ws *websocket.Conn, l ControlLiveness, onFailure func(error)) {
	l = l.Normalized()
	ticker := time.NewTicker(l.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(l.WriteTimeout)); err != nil {
				if onFailure != nil {
					onFailure(err)
				}
				return
			}
		}
	}
}

func ControlCloseReason(err error) string {
	if err == nil {
		return "closed"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "read deadline expired (half-open or blackholed peer, missed pong/heartbeat): " + err.Error()
	}
	if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		return "peer closed connection: " + err.Error()
	}
	return err.Error()
}

func ReconnectDelay(current, base, maxBackoff, connectedFor time.Duration, connected bool) time.Duration {
	if base <= 0 {
		base = 2 * time.Second
	}
	if maxBackoff <= 0 {
		maxBackoff = 10 * time.Second
	}
	if base > maxBackoff {
		base = maxBackoff
	}
	if connected && connectedFor >= 30*time.Second {
		return base
	}
	if current < base {
		return base
	}
	if current > maxBackoff {
		return maxBackoff
	}
	return current
}

func NextReconnectBackoff(current, maxBackoff time.Duration) time.Duration {
	if maxBackoff <= 0 {
		maxBackoff = 10 * time.Second
	}
	next := current * 2
	if next <= 0 || next > maxBackoff {
		return maxBackoff
	}
	return next
}

type checksumCacheEntry struct {
	sums      map[string]string
	fetchedAt time.Time
}

type nodeUpdateTracker struct {
	targetVersion string
	attempts      int
	lastAttemptAt time.Time
	status        UpdateStatusPayload
}

func (a *agentConn) send(env Envelope) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	timeout := a.writeTimeout
	if timeout <= 0 {
		timeout = DefaultControlLiveness().WriteTimeout
	}
	_ = a.ws.SetWriteDeadline(time.Now().Add(timeout))
	if err := a.ws.WriteJSON(env); err != nil {
		log.Printf("agent hub node %d control write failed, closing dead connection: %v", a.nodeID, err)
		_ = a.ws.Close()
		return err
	}
	return nil
}

func (a *agentConn) close() {
	_ = a.ws.Close()
}

type nodeLiveMetric struct {
	CPUUsage       float64
	RAMUsage       float64
	SwapUsage      float64
	DiskUsage      float64
	RxRate         int64
	TxRate         int64
	TCPConnections int
	UDPConnections int
	OnlineClients  int
	UpdatedAt      time.Time
}

type inboundLiveMetric struct {
	RxRate    int64
	TxRate    int64
	UpdatedAt time.Time
}

type timedTrafficPoint struct {
	Unix int64
	Pt   models.TrafficPoint
}

type Hub struct {
	store          *database.Store
	ca             *pki.CA
	events         *events.Bus
	onTrafficDelta func(ctx context.Context, clientID int64, clientName string, deltaBytes int64)
	upgrader       websocket.Upgrader

	mu          sync.RWMutex
	conns       map[int64]*agentConn
	syncBuildMu sync.Mutex
	syncPushMu  sync.Mutex
	syncPushing map[int64]bool
	syncDirty   map[int64]bool
	statusMu    sync.Mutex

	metricsMu        sync.RWMutex
	nodeMetrics      map[int64]nodeLiveMetric
	inboundMetrics   map[int64]inboundLiveMetric
	nodeLastHBAt     map[int64]time.Time
	nodeLastHBSeenAt map[int64]time.Time
	metricsRing      []timedTrafficPoint
	lastPersistedAt  time.Time
	lastPrunedAt     time.Time
	xrayMetricsCache map[int64]models.XrayMetricsSnapshot

	clientOnlineMu     sync.RWMutex
	clientOnlineByNode map[int64]map[int64]clientNodeOnlineEntry

	probeMu              sync.Mutex
	probeWaiters         map[string]chan ProbeRealityResponsePayload
	outboundWaiters      map[string]chan TestOutboundResponsePayload
	networkWaiters       map[string]chan ProbeNetworkResponsePayload
	tunnelTestWaiters    map[string]chan TestTunnelResponsePayload
	engineInstallWaiters map[string]chan InstallEngineResponsePayload
	xrayConfigWaiters    map[string]chan QueryXrayConfigResponsePayload
	xrayMetricsWaiters   map[string]chan QueryXrayMetricsResponsePayload

	srv            *http.Server
	enrollHandler  http.Handler
	liveness       ControlLiveness
	staleTimeout   time.Duration
	monitorStopCh  chan struct{}
	monitorStopped chan struct{}

	updateMu       sync.Mutex
	releaseBaseURL string
	masterVersion  string
	httpClient     *http.Client
	checksumCache  map[string]checksumCacheEntry
	updateTrackers map[int64]*nodeUpdateTracker
	artifactCache  *ArtifactCache
}

func NewHub(store *database.Store, ca *pki.CA) *Hub {
	return &Hub{
		store: store,
		ca:    ca,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  64 * 1024,
			WriteBufferSize: 64 * 1024,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
		conns:                make(map[int64]*agentConn),
		nodeMetrics:          make(map[int64]nodeLiveMetric),
		inboundMetrics:       make(map[int64]inboundLiveMetric),
		nodeLastHBAt:         make(map[int64]time.Time),
		nodeLastHBSeenAt:     make(map[int64]time.Time),
		metricsRing:          make([]timedTrafficPoint, 0, 360),
		xrayMetricsCache:     make(map[int64]models.XrayMetricsSnapshot),
		clientOnlineByNode:   make(map[int64]map[int64]clientNodeOnlineEntry),
		probeWaiters:         make(map[string]chan ProbeRealityResponsePayload),
		outboundWaiters:      make(map[string]chan TestOutboundResponsePayload),
		networkWaiters:       make(map[string]chan ProbeNetworkResponsePayload),
		tunnelTestWaiters:    make(map[string]chan TestTunnelResponsePayload),
		engineInstallWaiters: make(map[string]chan InstallEngineResponsePayload),
		xrayConfigWaiters:    make(map[string]chan QueryXrayConfigResponsePayload),
		xrayMetricsWaiters:   make(map[string]chan QueryXrayMetricsResponsePayload),
		liveness:             DefaultControlLiveness(),
		staleTimeout:         30 * time.Second,
		monitorStopCh:        make(chan struct{}),
		monitorStopped:       make(chan struct{}),
		releaseBaseURL:       selfupdate.DefaultReleaseBaseURL,
		httpClient:           selfupdate.NewStreamingHTTPClient(nil),
		checksumCache:        make(map[string]checksumCacheEntry),
		updateTrackers:       make(map[int64]*nodeUpdateTracker),
		artifactCache:        NewArtifactCache(DefaultArtifactCacheDir),
	}
}

func (h *Hub) SetReleaseBaseURL(baseURL string) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if strings.TrimSpace(baseURL) == "" {
		h.releaseBaseURL = selfupdate.DefaultReleaseBaseURL
	} else {
		h.releaseBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	h.checksumCache = make(map[string]checksumCacheEntry)
}

func (h *Hub) SetMasterVersion(ver string) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	h.masterVersion = strings.TrimSpace(ver)
}

func (h *Hub) getMasterVersion() string {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if h.masterVersion != "" {
		return h.masterVersion
	}
	return version.Version
}

func (h *Hub) GetNodeUpdateState(nodeID int64) UpdateStatusPayload {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if tr, ok := h.updateTrackers[nodeID]; ok && tr != nil {
		return tr.status
	}
	return UpdateStatusPayload{}
}

func (h *Hub) EnrichNodesWithUpdateState(nodes []models.Node) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	for i := range nodes {
		if tr, ok := h.updateTrackers[nodes[i].ID]; ok && tr != nil && tr.status.Status != "" && tr.status.Status != selfupdate.StatusIdle {
			nodes[i].UpdateStatus = tr.status.Status
			nodes[i].UpdateTargetVersion = tr.status.TargetVersion
			nodes[i].UpdateMessage = tr.status.Message
		}
	}
}

func resolveSyncTargetHost(settingsJSON, fallback string) string {
	if strings.TrimSpace(settingsJSON) != "" {
		var obj struct {
			ListenIP string `json:"listen_ip"`
		}
		if err := json.Unmarshal([]byte(settingsJSON), &obj); err == nil {
			ip := strings.TrimSpace(obj.ListenIP)
			if ip != "" && ip != "0.0.0.0" && ip != "::" {
				return ip
			}
		}
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback
	}
	return "127.0.0.1"
}

func (h *Hub) PushSyncStateAll(ctx context.Context) {
	h.mu.RLock()
	ids := make([]int64, 0, len(h.conns))
	for id, c := range h.conns {
		if c != nil && c.role != models.NodeRoleMixel {
			ids = append(ids, id)
		}
	}
	h.mu.RUnlock()
	for _, id := range ids {
		_ = h.PushSyncState(ctx, id)
	}
}

func ValidateRestartEngine(raw string) (string, error) {
	engine := strings.ToLower(strings.TrimSpace(raw))
	switch engine {
	case "all", "xray", "tunnels", "agent":
		return engine, nil
	default:
		return "", errors.New("engine must be all, xray, tunnels, or agent")
	}
}

func ParseRestartEnginePayload(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", errors.New("restart engine payload is required")
	}
	var payload RestartEnginePayload
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return "", fmt.Errorf("invalid restart engine payload: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return "", errors.New("invalid restart engine payload: trailing data")
		}
		return "", fmt.Errorf("invalid restart engine payload: %w", err)
	}
	return ValidateRestartEngine(payload.Engine)
}

func (h *Hub) RestartNodeEngine(ctx context.Context, nodeID int64, engine string) error {
	normalized, err := ValidateRestartEngine(engine)
	if err != nil {
		return err
	}
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}
	raw, err := json.Marshal(RestartEnginePayload{Engine: normalized})
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeRestartEngine,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	})
}

func (h *Hub) SetNodeXrayVersion(ctx context.Context, nodeID int64, targetVersion string) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}
	if c.role == models.NodeRoleMixel {
		return errors.New("xray version control is only supported on node_mix VPN nodes")
	}
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		ver = "latest"
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	mappedArch, aErr := selfupdate.MapArch(arch)
	if aErr != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(SetXrayVersionPayload{
		Version:           ver,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/xray/%s/%s", ver, mappedArch),
	})
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSetXrayVersion,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	})
}

func (h *Hub) SetAllNodesXrayVersion(ctx context.Context, targetVersion string) (triggered []int64, skipped []int64, errs map[int64]string) {
	triggered = make([]int64, 0)
	skipped = make([]int64, 0)
	errs = make(map[int64]string)
	nodes, err := h.store.ListNodes(ctx)
	if err != nil {
		return triggered, skipped, errs
	}
	for _, n := range nodes {
		if n.NodeRole == models.NodeRoleMixel || !h.IsNodeConnected(n.ID) {
			skipped = append(skipped, n.ID)
			continue
		}
		if sErr := h.SetNodeXrayVersion(ctx, n.ID, targetVersion); sErr != nil {
			errs[n.ID] = sErr.Error()
		} else {
			triggered = append(triggered, n.ID)
		}
	}
	return triggered, skipped, errs
}

func (h *Hub) fetchChecksumsCached(ctx context.Context, targetVersion string) (map[string]string, error) {
	h.updateMu.Lock()
	baseURL := h.releaseBaseURL
	client := h.httpClient
	if entry, ok := h.checksumCache[targetVersion]; ok && time.Since(entry.fetchedAt) < 10*time.Minute && len(entry.sums) > 0 {
		sums := entry.sums
		h.updateMu.Unlock()
		return sums, nil
	}
	h.updateMu.Unlock()

	sums, err := selfupdate.FetchChecksums(ctx, client, baseURL, targetVersion)
	if err != nil {
		return nil, err
	}
	h.updateMu.Lock()
	h.checksumCache[targetVersion] = checksumCacheEntry{sums: sums, fetchedAt: time.Now()}
	h.updateMu.Unlock()
	return sums, nil
}

func (h *Hub) TriggerNodeUpdate(ctx context.Context, nodeID int64, force bool) error {
	targetVersion := h.getMasterVersion()
	if !selfupdate.IsReleaseVersion(targetVersion) {
		return fmt.Errorf("master is running non-release version %q; self-update requires a release tag", targetVersion)
	}

	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return errors.New("node is not connected")
	}

	node, err := h.store.GetNodeByID(ctx, nodeID)
	if err != nil {
		return err
	}
	if !force && strings.TrimSpace(node.AgentVersion) == targetVersion {
		return nil
	}

	binaryName := node.NodeRole
	if binaryName != models.NodeRoleMixel {
		binaryName = models.NodeRoleMix
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	assetName, err := selfupdate.BinaryAssetName(binaryName, arch)
	if err != nil {
		return err
	}

	sums, err := h.fetchChecksumsCached(ctx, targetVersion)
	if err != nil {
		return fmt.Errorf("fetch release checksums for %s: %w", targetVersion, err)
	}
	expectedSHA, ok := sums[assetName]
	if !ok || expectedSHA == "" {
		return fmt.Errorf("checksum missing for %s in release %s", assetName, targetVersion)
	}

	mappedArch, err := selfupdate.MapArch(arch)
	if err != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(SelfUpdatePayload{
		TargetVersion:     targetVersion,
		ExpectedSHA256:    expectedSHA,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/%s/%s/%s", binaryName, targetVersion, mappedArch),
		Force:             force,
	})
	if err != nil {
		return err
	}

	h.updateMu.Lock()
	tr := h.updateTrackers[nodeID]
	if tr == nil || tr.targetVersion != targetVersion {
		tr = &nodeUpdateTracker{targetVersion: targetVersion}
		h.updateTrackers[nodeID] = tr
	}
	if force {
		tr.attempts = 0
	}
	tr.attempts++
	tr.lastAttemptAt = time.Now()
	tr.status = UpdateStatusPayload{
		Status:        selfupdate.StatusDownloading,
		TargetVersion: targetVersion,
		Message:       "dispatched self-update to agent",
		UpdatedAtUnix: time.Now().UTC().Unix(),
	}
	h.updateMu.Unlock()

	if err := c.send(Envelope{
		Type:    TypeSelfUpdate,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	}); err != nil {
		h.updateMu.Lock()
		if cur := h.updateTrackers[nodeID]; cur != nil {
			cur.status = UpdateStatusPayload{
				Status:        selfupdate.StatusFailed,
				TargetVersion: targetVersion,
				Message:       err.Error(),
				UpdatedAtUnix: time.Now().UTC().Unix(),
			}
		}
		h.updateMu.Unlock()
		return err
	}
	return nil
}

func (h *Hub) TriggerUpdateAll(ctx context.Context) (triggered []int64, skipped []int64, errs map[int64]string) {
	triggered = make([]int64, 0)
	skipped = make([]int64, 0)
	errs = make(map[int64]string)

	targetVersion := h.getMasterVersion()
	nodes, err := h.store.ListNodes(ctx)
	if err != nil {
		return triggered, skipped, errs
	}
	for _, n := range nodes {
		if !h.IsNodeConnected(n.ID) || strings.TrimSpace(n.AgentVersion) == targetVersion {
			skipped = append(skipped, n.ID)
			continue
		}
		if uErr := h.TriggerNodeUpdate(ctx, n.ID, true); uErr != nil {
			errs[n.ID] = uErr.Error()
		} else {
			triggered = append(triggered, n.ID)
		}
	}
	return triggered, skipped, errs
}

func (h *Hub) maybeAutoUpdateNode(nodeID int64, agentVersion string) {
	targetVersion := h.getMasterVersion()
	if !selfupdate.IsReleaseVersion(targetVersion) {
		return
	}
	av := strings.TrimSpace(agentVersion)
	if av == "" || av == targetVersion || strings.Contains(strings.ToLower(av), "-test") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if strings.EqualFold(h.store.GetSettingOrDefault(ctx, "auto_update_agents", "true"), "false") {
		return
	}

	h.updateMu.Lock()
	tr := h.updateTrackers[nodeID]
	if tr != nil && tr.targetVersion == targetVersion {
		if tr.status.Status == selfupdate.StatusDownloading || tr.status.Status == selfupdate.StatusVerifying || tr.status.Status == selfupdate.StatusRestarting {
			h.updateMu.Unlock()
			return
		}
		if tr.attempts >= 3 {
			h.updateMu.Unlock()
			return
		}
		backoff := time.Duration(tr.attempts) * 30 * time.Second
		if backoff < 30*time.Second {
			backoff = 30 * time.Second
		}
		if time.Since(tr.lastAttemptAt) < backoff {
			h.updateMu.Unlock()
			return
		}
	}
	h.updateMu.Unlock()

	if err := h.TriggerNodeUpdate(ctx, nodeID, false); err != nil {
		h.updateMu.Lock()
		cur := h.updateTrackers[nodeID]
		if cur == nil || cur.targetVersion != targetVersion {
			cur = &nodeUpdateTracker{targetVersion: targetVersion}
			h.updateTrackers[nodeID] = cur
		}
		cur.attempts++
		cur.lastAttemptAt = time.Now()
		h.updateMu.Unlock()
	}
}

func (h *Hub) SetEventBus(bus *events.Bus) {
	h.events = bus
}

func (h *Hub) SetTrafficDeltaHook(fn func(ctx context.Context, clientID int64, clientName string, deltaBytes int64)) {
	h.onTrafficDelta = fn
}

func (h *Hub) SetEnrollHandler(handler http.Handler) {
	h.enrollHandler = handler
}

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", h.handleAgentWS)
	mux.HandleFunc("/agent/version", h.handleAgentVersion)
	mux.HandleFunc("GET /agent/artifacts/{kind}/{version}/{arch}", h.handleAgentArtifact)
	if h.enrollHandler != nil {
		mux.Handle("/api/", h.enrollHandler)
	}
	return mux
}

func (h *Hub) handleAgentVersion(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authenticateAgentCert(w, r); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"version": version.Version,
	})
}

func (h *Hub) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen mTLS control plane: %w", err)
	}
	return h.StartWithListener(ln)
}

func (h *Hub) StartWithListener(ln net.Listener) error {
	tlsLn := tls.NewListener(ln, h.ca.ControlPlaneTLSConfig())
	h.srv = &http.Server{
		Handler:           h.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go h.monitorStaleNodes()
	return h.srv.Serve(tlsLn)
}

func (h *Hub) Shutdown(ctx context.Context) error {
	select {
	case <-h.monitorStopCh:
	default:
		close(h.monitorStopCh)
	}

	h.mu.Lock()
	for id, c := range h.conns {
		c.close()
		delete(h.conns, id)
	}
	h.mu.Unlock()

	if h.srv != nil {
		return h.srv.Shutdown(ctx)
	}
	return nil
}

func (h *Hub) IsNodeConnected(nodeID int64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[nodeID]
	return ok
}

func (h *Hub) DisconnectNode(nodeID int64) {
	h.mu.Lock()
	c, ok := h.conns[nodeID]
	if ok {
		delete(h.conns, nodeID)
	}
	h.mu.Unlock()
	if ok && c != nil {
		c.close()
	}
}

func (h *Hub) ProbeRealityOnNode(ctx context.Context, nodeID int64, targets []string, xver int, timeoutMs int) ([]netprobe.RealityProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return nil, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan ProbeRealityResponsePayload, 1)
	h.probeMu.Lock()
	h.probeWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.probeWaiters, reqID)
		h.probeMu.Unlock()
	}()

	payload := ProbeRealityRequestPayload{
		RequestID: reqID,
		Targets:   targets,
		Xver:      xver,
		TimeoutMs: timeoutMs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := c.send(Envelope{
		Type:    TypeProbeReality,
		Payload: raw,
	}); err != nil {
		return nil, err
	}

	waitTimeout := 12 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 6*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return resp.Results, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errors.New("node probe timed out")
	}
}

func (h *Hub) TestOutboundOnNode(ctx context.Context, nodeID, outboundID int64, protocol, endpoint, tag string, settings json.RawMessage, timeoutMs int) (netprobe.OutboundProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return netprobe.OutboundProbeResult{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan TestOutboundResponsePayload, 1)
	h.probeMu.Lock()
	h.outboundWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.outboundWaiters, reqID)
		h.probeMu.Unlock()
	}()

	payload := TestOutboundRequestPayload{
		RequestID:  reqID,
		OutboundID: outboundID,
		Protocol:   protocol,
		Endpoint:   endpoint,
		Tag:        tag,
		Settings:   settings,
		TimeoutMs:  timeoutMs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return netprobe.OutboundProbeResult{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeTestOutbound,
		Payload: raw,
	}); err != nil {
		return netprobe.OutboundProbeResult{}, err
	}

	waitTimeout := 8 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 10*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return netprobe.OutboundProbeResult{
			Status:      resp.Status,
			LatencyMs:   resp.LatencyMs,
			ExitIP:      resp.ExitIP,
			CountryCode: resp.CountryCode,
			Reachable:   resp.Reachable,
			Confirmed:   resp.Confirmed,
			PingMs:      resp.PingMs,
			Error:       resp.Error,
		}, nil
	case <-ctx.Done():
		return netprobe.OutboundProbeResult{}, ctx.Err()
	case <-timer.C:
		return netprobe.OutboundProbeResult{}, errors.New("outbound test timed out")
	}
}

func (h *Hub) ProbeNetworkOnNode(ctx context.Context, nodeID int64, req netprobe.NetworkProbeRequest) (netprobe.NetworkProbeResult, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return netprobe.NetworkProbeResult{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan ProbeNetworkResponsePayload, 1)
	h.probeMu.Lock()
	h.networkWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.networkWaiters, reqID)
		h.probeMu.Unlock()
	}()

	raw, err := json.Marshal(ProbeNetworkRequestPayload{
		RequestID: reqID,
		Request:   req,
	})
	if err != nil {
		return netprobe.NetworkProbeResult{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeProbeNetwork,
		Payload: raw,
	}); err != nil {
		return netprobe.NetworkProbeResult{}, err
	}

	waitTimeout := 10 * time.Second
	if req.TimeoutMs > 0 {
		cand := time.Duration(req.TimeoutMs)*time.Millisecond + 5*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		if resp.Error != "" {
			return resp.Result, errors.New(resp.Error)
		}
		return resp.Result, nil
	case <-ctx.Done():
		return netprobe.NetworkProbeResult{}, ctx.Err()
	case <-timer.C:
		return netprobe.NetworkProbeResult{}, errors.New("network probe timed out")
	}
}

func (h *Hub) TestTunnelOnNode(ctx context.Context, nodeID, tunnelID int64, timeoutMs int) (TestTunnelResponsePayload, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return TestTunnelResponsePayload{}, errors.New("iran relay node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan TestTunnelResponsePayload, 1)
	h.probeMu.Lock()
	h.tunnelTestWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.tunnelTestWaiters, reqID)
		h.probeMu.Unlock()
	}()

	raw, err := json.Marshal(TestTunnelRequestPayload{
		RequestID: reqID,
		TunnelID:  tunnelID,
		TimeoutMs: timeoutMs,
	})
	if err != nil {
		return TestTunnelResponsePayload{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeTestTunnel,
		Payload: raw,
	}); err != nil {
		return TestTunnelResponsePayload{}, err
	}

	waitTimeout := 8 * time.Second
	if timeoutMs > 0 {
		cand := time.Duration(timeoutMs)*time.Millisecond + 3*time.Second
		if cand > waitTimeout {
			waitTimeout = cand
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return TestTunnelResponsePayload{}, ctx.Err()
	case <-timer.C:
		return TestTunnelResponsePayload{}, errors.New("tunnel link test timed out")
	}
}

func (h *Hub) InstallEngineOnNode(ctx context.Context, nodeID int64, engine, targetVersion string) (InstallEngineResponsePayload, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return InstallEngineResponsePayload{}, errors.New("node is not connected")
	}

	reqID := uuid.NewString()
	ch := make(chan InstallEngineResponsePayload, 1)
	h.probeMu.Lock()
	h.engineInstallWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.engineInstallWaiters, reqID)
		h.probeMu.Unlock()
	}()

	eng := strings.ToLower(strings.TrimSpace(engine))
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		ver = "latest"
	}
	arch := c.arch
	if arch == "" {
		arch = "amd64"
	}
	mappedArch, aErr := selfupdate.MapArch(arch)
	if aErr != nil {
		mappedArch = "amd64"
	}
	raw, err := json.Marshal(InstallEngineRequestPayload{
		RequestID:         reqID,
		Engine:            eng,
		Version:           ver,
		MasterArtifactURL: fmt.Sprintf("/agent/artifacts/%s/%s/%s", eng, ver, mappedArch),
	})
	if err != nil {
		return InstallEngineResponsePayload{}, err
	}
	if err := c.send(Envelope{
		Type:    TypeInstallEngine,
		Seq:     time.Now().UTC().UnixNano(),
		Payload: raw,
	}); err != nil {
		return InstallEngineResponsePayload{}, err
	}

	timer := time.NewTimer(660 * time.Second)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return InstallEngineResponsePayload{}, ctx.Err()
	case <-timer.C:
		return InstallEngineResponsePayload{}, errors.New("engine installation timed out")
	}
}

func (h *Hub) QueryXrayConfigOnNode(ctx context.Context, nodeID int64) (QueryXrayConfigResponsePayload, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return QueryXrayConfigResponsePayload{}, errors.New("node is not connected")
	}
	if c.role == models.NodeRoleMixel {
		return QueryXrayConfigResponsePayload{}, errors.New("xray config is only available on node_mix VPN nodes")
	}

	reqID := uuid.NewString()
	ch := make(chan QueryXrayConfigResponsePayload, 1)
	h.probeMu.Lock()
	h.xrayConfigWaiters[reqID] = ch
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.xrayConfigWaiters, reqID)
		h.probeMu.Unlock()
	}()

	raw, err := json.Marshal(QueryXrayConfigRequestPayload{RequestID: reqID})
	if err != nil {
		return QueryXrayConfigResponsePayload{}, err
	}
	if err := c.send(Envelope{Type: TypeQueryXrayConfig, Payload: raw}); err != nil {
		return QueryXrayConfigResponsePayload{}, err
	}

	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp.Error != "" {
			return resp, errors.New(resp.Error)
		}
		return resp, nil
	case <-ctx.Done():
		return QueryXrayConfigResponsePayload{}, ctx.Err()
	case <-timer.C:
		return QueryXrayConfigResponsePayload{}, errors.New("query xray config timed out")
	}
}

func (h *Hub) QueryXrayMetricsOnNode(ctx context.Context, nodeID int64) (models.XrayMetricsSnapshot, error) {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if ok && c != nil && c.role != models.NodeRoleMixel {
		reqID := uuid.NewString()
		ch := make(chan QueryXrayMetricsResponsePayload, 1)
		h.probeMu.Lock()
		h.xrayMetricsWaiters[reqID] = ch
		h.probeMu.Unlock()
		defer func() {
			h.probeMu.Lock()
			delete(h.xrayMetricsWaiters, reqID)
			h.probeMu.Unlock()
		}()

		if raw, err := json.Marshal(QueryXrayMetricsRequestPayload{RequestID: reqID}); err == nil {
			if sErr := c.send(Envelope{Type: TypeQueryXrayMetrics, Payload: raw}); sErr == nil {
				timer := time.NewTimer(6 * time.Second)
				defer timer.Stop()
				select {
				case resp := <-ch:
					if resp.Error == "" {
						resp.Snapshot.NodeID = nodeID
						resp.Snapshot.Source = "live"
						h.metricsMu.Lock()
						h.xrayMetricsCache[nodeID] = resp.Snapshot
						h.metricsMu.Unlock()
						return resp.Snapshot, nil
					}
				case <-ctx.Done():
					return models.XrayMetricsSnapshot{}, ctx.Err()
				case <-timer.C:
				}
			}
		}
	}

	h.metricsMu.RLock()
	cached, hasCached := h.xrayMetricsCache[nodeID]
	h.metricsMu.RUnlock()
	if hasCached {
		cached.NodeID = nodeID
		if cached.Source == "" {
			cached.Source = "cached"
		}
		return cached, nil
	}
	return models.XrayMetricsSnapshot{}, errors.New("no live xray metrics available for node")
}

func (h *Hub) PushSyncTunnels(ctx context.Context, nodeID int64) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return fmt.Errorf("node %d is not connected; tunnel sync will be pushed on reconnect", nodeID)
	}

	payload, err := h.BuildSyncTunnels(ctx, nodeID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSyncTunnels,
		Seq:     payload.Version,
		Payload: raw,
	})
}

func (h *Hub) BuildSyncTunnels(ctx context.Context, nodeID int64) (*SyncTunnelsPayload, error) {
	h.syncBuildMu.Lock()
	defer h.syncBuildMu.Unlock()
	tunnels, err := h.store.ListTunnels(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	items := make([]SyncTunnelItem, 0, len(tunnels))
	for _, t := range tunnels {
		if !t.Enabled {
			continue
		}
		role := "iran"
		peerHost := t.ForeignNodeHost
		if t.ForeignNodeID == nodeID {
			role = "foreign"
			peerHost = t.IranNodeHost
		}
		muxConns := t.Config.MuxConns
		if muxConns <= 0 {
			muxConns = 4
		}
		carryTCP := t.Config.CarryTCP
		carryUDP := t.Config.CarryUDP
		if !carryTCP && !carryUDP {
			switch t.Protocol {
			case "udp":
				carryUDP = true
			case "both":
				carryTCP = true
				carryUDP = true
			default:
				carryTCP = true
			}
		}
		eng := strings.ToLower(strings.TrimSpace(t.Engine))
		if eng == "" {
			eng = "native"
		}
		tlsCertPEM := ""
		tlsKeyPEM := ""
		tlsFingerprint := strings.ToLower(strings.TrimSpace(t.Config.TLSCertFingerprint))
		if strings.TrimSpace(t.Config.TLSCertPath) == "" {
			if !tunnelCertUsable(t.Config.TLSCertPEM, t.Config.TLSKeyPEM, tlsFingerprint) {
				cPEM, kPEM, fp, gErr := pki.GenerateSelfSignedTunnelCert(t.Config.SNI)
				if gErr != nil {
					return nil, fmt.Errorf("generate tunnel %d tls cert: %w", t.ID, gErr)
				}
				t.Config.TLSCertPEM = cPEM
				t.Config.TLSKeyPEM = kPEM
				t.Config.TLSCertFingerprint = fp
				tlsFingerprint = fp
				if uErr := h.store.UpdateTunnelConfig(ctx, t.ID, t.Config); uErr != nil {
					return nil, fmt.Errorf("persist tunnel %d tls cert: %w", t.ID, uErr)
				}
			}
			if role == "iran" {
				tlsCertPEM = t.Config.TLSCertPEM
				tlsKeyPEM = t.Config.TLSKeyPEM
			}
		}
		targetAcceptProxy := t.SendProxyProtocol
		forwards := make([]SyncTunnelForward, 0, len(t.Inbounds))
		for _, link := range t.Inbounds {
			fwd := SyncTunnelForward{
				InboundID:       link.InboundID,
				InboundTag:      link.InboundTag,
				InboundProtocol: link.InboundProtocol,
				Domain:          link.Domain,
				ListenPort:      link.ListenPort,
				TargetHost:      t.Config.TargetHost,
				TargetPort:      link.TargetPort,
			}
			if linkedInb, iErr := h.store.GetInboundByID(ctx, link.InboundID); iErr == nil && linkedInb != nil {
				fwd.AcceptProxyProtocol = linkedInb.AcceptProxyProtocol
				fwd.TargetHost = resolveSyncTargetHost(linkedInb.SettingsJSON, t.Config.TargetHost)
				if fwd.InboundTag == "" {
					fwd.InboundTag = linkedInb.Tag
				}
				if fwd.InboundProtocol == "" {
					fwd.InboundProtocol = linkedInb.Protocol
				}
			}
			forwards = append(forwards, fwd)
		}
		if len(forwards) > 0 {
			targetAcceptProxy = forwards[0].AcceptProxyProtocol
		}
		ppVer := t.ProxyProtocolVersion
		if ppVer != 1 && ppVer != 2 {
			ppVer = 2
		}
		items = append(items, SyncTunnelItem{
			TunnelID:                  t.ID,
			Name:                      t.Name,
			Role:                      role,
			Engine:                    eng,
			Mode:                      t.Mode,
			Protocol:                  t.Protocol,
			CarryTCP:                  carryTCP,
			CarryUDP:                  carryUDP,
			Preset:                    t.Config.Preset,
			ListenPort:                t.ListenPort,
			TargetHost:                t.Config.TargetHost,
			TargetPort:                t.TargetPort,
			TransportPort:             t.TransportPort,
			PeerHost:                  peerHost,
			MTU:                       t.MTU,
			KeepaliveSec:              t.KeepaliveSec,
			HeartbeatSec:              t.Config.HeartbeatSec,
			PSK:                       t.PSK,
			MuxConns:                  muxConns,
			ConnectionPool:            t.Config.ConnectionPool,
			ChannelSize:               t.Config.ChannelSize,
			NoDelay:                   t.Config.NoDelay,
			ObfsTLS:                   t.Config.ObfsTLS,
			WSPath:                    t.Config.WSPath,
			TrafficLimitBytes:         t.TrafficLimitBytes,
			FallbackMode:              t.Config.FallbackMode,
			NoisePrivateKey:           noisePrivateKeyForRole(role, t.Config.NoisePrivateKey),
			NoisePublicKey:            t.Config.NoisePublicKey,
			TLSCertPath:               t.Config.TLSCertPath,
			TLSKeyPath:                t.Config.TLSKeyPath,
			TLSCertPEM:                tlsCertPEM,
			TLSKeyPEM:                 tlsKeyPEM,
			TLSCertFingerprint:        tlsFingerprint,
			PeerFingerprint:           tlsFingerprint,
			SNI:                       t.Config.SNI,
			AggressivePool:            t.Config.AggressivePool,
			MuxVersion:                t.Config.MuxVersion,
			MuxFrameSize:              t.Config.MuxFrameSize,
			MuxReceiveBuffer:          t.Config.MuxReceiveBuffer,
			MuxStreamBuffer:           t.Config.MuxStreamBuffer,
			MSS:                       t.Config.MSS,
			SoRcvBuf:                  t.Config.SoRcvBuf,
			SoSndBuf:                  t.Config.SoSndBuf,
			DialTimeout:               t.Config.DialTimeout,
			RetryInterval:             t.Config.RetryInterval,
			SendProxyProtocol:         t.SendProxyProtocol,
			ProxyProtocolVersion:      ppVer,
			TargetAcceptProxyProtocol: targetAcceptProxy,
			GamingStability:           t.Config.GamingStability,
			GamingDupFactor:           t.Config.GamingDupFactor,
			Forwards:                  forwards,
			Enabled:                   t.Enabled,
		})
	}
	return &SyncTunnelsPayload{
		NodeID:        nodeID,
		Version:       time.Now().UTC().UnixNano(),
		MasterVersion: version.Version,
		Tunnels:       items,
	}, nil
}

func (h *Hub) PushSyncState(ctx context.Context, nodeID int64) error {
	h.syncPushMu.Lock()
	if h.syncPushing == nil {
		h.syncPushing = make(map[int64]bool)
		h.syncDirty = make(map[int64]bool)
	}
	if h.syncPushing[nodeID] {
		h.syncDirty[nodeID] = true
		h.syncPushMu.Unlock()
		return nil
	}
	h.syncPushing[nodeID] = true
	h.syncPushMu.Unlock()
	defer func() {
		h.syncPushMu.Lock()
		delete(h.syncPushing, nodeID)
		delete(h.syncDirty, nodeID)
		h.syncPushMu.Unlock()
	}()
	for {
		err := h.pushSyncStateOnce(ctx, nodeID)
		h.syncPushMu.Lock()
		dirty := h.syncDirty[nodeID]
		h.syncDirty[nodeID] = false
		h.syncPushMu.Unlock()
		if !dirty {
			return err
		}
		trailingCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err = h.pushSyncStateOnce(trailingCtx, nodeID)
		cancel()
		h.syncPushMu.Lock()
		dirty = h.syncDirty[nodeID]
		h.syncDirty[nodeID] = false
		h.syncPushMu.Unlock()
		if !dirty {
			return err
		}
		ctx = context.WithoutCancel(ctx)
	}
}

func (h *Hub) pushSyncStateOnce(ctx context.Context, nodeID int64) error {
	h.mu.RLock()
	c, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok || c == nil {
		return nil
	}
	payload, err := h.BuildSyncState(ctx, nodeID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.send(Envelope{
		Type:    TypeSyncState,
		Seq:     payload.Version,
		Payload: raw,
	})
}

func (h *Hub) BuildSyncState(ctx context.Context, nodeID int64) (*SyncStatePayload, error) {
	now := time.Now().UTC()
	_, _ = h.store.MaybeResetDueInbounds(ctx, now)
	inbounds, err := h.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	syncInbounds := make([]SyncInbound, 0, len(inbounds))
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		var syncClients []SyncClient
		if inb.QuotaActive(now) {
			clients, err := h.store.ListActiveClientsByInbound(ctx, inb.ID)
			if err != nil {
				return nil, err
			}
			syncClients = make([]SyncClient, 0, len(clients))
			for _, cl := range clients {
				cfgRaw := json.RawMessage(cl.ConfigJSON)
				if len(cfgRaw) == 0 {
					cfgRaw = json.RawMessage("{}")
				}
				syncClients = append(syncClients, SyncClient{
					ClientID:    cl.ID,
					AdminID:     cl.AdminID,
					EmailOrName: cl.EmailOrName,
					Enabled:     cl.Enabled,
					MaxDevices:  cl.MaxDevices,
					Config:      cfgRaw,
				})
			}
		} else {
			syncClients = []SyncClient{}
		}
		settingsRaw := json.RawMessage(inb.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncInbounds = append(syncInbounds, SyncInbound{
			InboundID:           inb.ID,
			Tag:                 inb.Tag,
			Protocol:            inb.Protocol,
			Engine:              inb.Engine,
			ListenPort:          inb.ListenPort,
			AcceptProxyProtocol: inb.AcceptProxyProtocol,
			Enabled:             inb.Enabled,
			Settings:            settingsRaw,
			Clients:             syncClients,
		})
	}
	outbounds, err := h.store.ListOutbounds(ctx, nodeID, "")
	if err != nil {
		return nil, err
	}
	syncOutbounds := make([]SyncOutbound, 0, len(outbounds))
	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		settingsRaw := json.RawMessage(ob.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncOutbounds = append(syncOutbounds, SyncOutbound{
			OutboundID: ob.ID,
			Tag:        ob.Tag,
			Protocol:   ob.Protocol,
			Enabled:    ob.Enabled,
			Settings:   settingsRaw,
		})
	}

	rules, err := h.store.ListRoutingRules(ctx, nodeID, 0)
	if err != nil {
		return nil, err
	}
	syncRules := make([]SyncRoutingRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		syncRules = append(syncRules, SyncRoutingRule{
			RuleID:          r.ID,
			InboundID:       r.InboundID,
			InboundTag:      r.InboundTag,
			InboundEngine:   r.InboundEngine,
			OutboundID:      r.OutboundID,
			UseWARP:         r.UseWARP,
			WARPOutboundID:  r.WARPOutboundID,
			WARPMode:        r.WARPMode,
			WARPDomains:     r.WARPDomains,
			IPBlacklist:     r.IPBlacklist,
			IPWhitelist:     r.IPWhitelist,
			WhitelistMode:   r.WhitelistMode,
			BlockPrivateIPs: r.BlockPrivateIPs,
			Enabled:         r.Enabled,
		})
	}

	engineAlias := strings.TrimSpace(h.store.GetSettingOrDefault(ctx, "engine_stealth_alias", "mg-engine"))
	if engineAlias == "" {
		engineAlias = "mg-engine"
	}
	antiBan := &AntiBanPolicy{
		BlockPrivate:    !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_private", "true"), "false"),
		BlockBitTorrent: !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_bittorrent", "true"), "false"),
		BlockAbusePorts: !strings.EqualFold(h.store.GetSettingOrDefault(ctx, "antiban_block_abuse_ports", "true"), "false"),
	}

	return &SyncStatePayload{
		NodeID:        nodeID,
		Version:       time.Now().UTC().UnixNano(),
		MasterVersion: h.getMasterVersion(),
		EngineAlias:   engineAlias,
		AntiBan:       antiBan,
		Inbounds:      syncInbounds,
		Outbounds:     syncOutbounds,
		RoutingRules:  syncRules,
	}, nil
}

func (h *Hub) authenticateAgentCert(w http.ResponseWriter, r *http.Request) (*models.Node, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return nil, false
	}
	clientCert := r.TLS.PeerCertificates[0]
	nodeUUID := pki.NodeUUIDFromCert(clientCert)
	fingerprint := pki.CertFingerprint(clientCert)
	node, err := h.store.GetNodeByUUID(r.Context(), nodeUUID)
	if err != nil {
		http.Error(w, "unknown or revoked node", http.StatusForbidden)
		return nil, false
	}
	if err := pki.ValidateAgentCertBinding(clientCert, node.NodeUUID); err != nil {
		http.Error(w, "certificate identity mismatch", http.StatusForbidden)
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(node.CertFingerprint)), []byte(fingerprint)) != 1 {
		http.Error(w, "certificate fingerprint mismatch", http.StatusForbidden)
		return nil, false
	}
	certRole := pki.ExtractAgentRole(clientCert)
	if node.NodeRole != "" && certRole != "" && certRole != node.NodeRole {
		http.Error(w, "certificate role mismatch", http.StatusForbidden)
		return nil, false
	}
	return node, true
}

func (h *Hub) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	node, ok := h.authenticateAgentCert(w, r)
	if !ok {
		return
	}

	respHeaders := http.Header{}
	respHeaders.Set("X-MixGate-Master-Version", version.Version)
	ws, err := h.upgrader.Upgrade(w, r, respHeaders)
	if err != nil {
		return
	}

	liveness := h.liveness.Normalized()
	ac := &agentConn{nodeID: node.ID, role: node.NodeRole, arch: "amd64", ws: ws, writeTimeout: liveness.WriteTimeout, connectedAt: time.Now()}
	refreshReadDeadline := InstallControlLiveness(ws, liveness)
	ws.SetReadLimit(4 << 20)
	h.mu.Lock()
	prev, hadPrev := h.conns[node.ID]
	h.conns[node.ID] = ac
	h.mu.Unlock()
	if hadPrev && prev != nil && prev != ac {
		log.Printf("agent hub node %d reconnected, closing stale previous control connection", node.ID)
		prev.close()
	}
	defer func() {
		wasActive := false
		h.mu.Lock()
		if cur, ok := h.conns[node.ID]; ok && cur == ac {
			delete(h.conns, node.ID)
			wasActive = true
		}
		h.mu.Unlock()
		ac.close()
		if !wasActive {
			return
		}
		h.statusMu.Lock()
		if h.IsNodeConnected(node.ID) {
			_ = h.store.SetNodeStatus(context.Background(), node.ID, "online")
			h.statusMu.Unlock()
			return
		}
		_ = h.store.MarkNodeOffline(context.Background(), node.ID)
		h.statusMu.Unlock()
		if h.events != nil {
			h.events.Publish(events.Event{
				Type:    events.NodeOffline,
				Key:     fmt.Sprintf("node-%d", node.ID),
				Title:   "Node offline",
				Message: fmt.Sprintf("Node %s (%s) disconnected", node.Name, node.Host),
				Data:    map[string]any{"node_id": node.ID, "name": node.Name, "host": node.Host, "role": node.NodeRole},
			})
		}
	}()

	pingStop := make(chan struct{})
	defer close(pingStop)
	go RunControlPingLoop(pingStop, ws, liveness, func(err error) {
		log.Printf("agent hub node %d control ping write failed, closing dead connection: %v", node.ID, err)
		ac.close()
	})
	heartbeatQueue := make(chan HeartbeatPayload, 32)
	defer close(heartbeatQueue)
	go func() {
		for hb := range heartbeatQueue {
			if h.processHeartbeat(context.Background(), node.ID, hb) && hb.HeartbeatID != "" {
				raw, err := json.Marshal(HeartbeatAckPayload{HeartbeatID: hb.HeartbeatID})
				if err == nil {
					_ = ac.send(Envelope{Type: TypeHeartbeatAck, Payload: raw})
				}
			}
		}
	}()

	wasOffline := node.Status != "online"
	h.statusMu.Lock()
	_ = h.store.SetNodeStatus(context.Background(), node.ID, "online")
	h.statusMu.Unlock()
	if wasOffline && h.events != nil {
		h.events.Publish(events.Event{
			Type:    events.NodeOnline,
			Key:     fmt.Sprintf("node-%d", node.ID),
			Title:   "Node online",
			Message: fmt.Sprintf("Node %s (%s) is online", node.Name, node.Host),
			Data:    map[string]any{"node_id": node.ID, "name": node.Name, "host": node.Host, "role": node.NodeRole},
		})
	}
	if node.NodeRole == "mixel" {
		_ = h.PushSyncTunnels(context.Background(), node.ID)
	} else {
		_ = h.PushSyncState(context.Background(), node.ID)
		if tuns, err := h.store.ListTunnels(context.Background(), node.ID); err == nil && len(tuns) > 0 {
			_ = h.PushSyncTunnels(context.Background(), node.ID)
		}
	}

	refreshReadDeadline()
	for {
		var env Envelope
		if err := ws.ReadJSON(&env); err != nil {
			log.Printf("agent hub node %d control connection closed: %s", node.ID, ControlCloseReason(err))
			return
		}
		refreshReadDeadline()
		if !IsAllowedMessageType(env.Type) {
			_ = h.store.AppendNodeError(context.Background(), node.ID, "rejected disallowed rpc message type")
			return
		}
		switch env.Type {
		case TypeHeartbeatTelemetry:
			h.metricsMu.Lock()
			if h.nodeLastHBSeenAt == nil {
				h.nodeLastHBSeenAt = make(map[int64]time.Time)
			}
			h.nodeLastHBSeenAt[node.ID] = time.Now()
			h.metricsMu.Unlock()
			var hb HeartbeatPayload
			if err := json.Unmarshal(env.Payload, &hb); err != nil {
				continue
			}
			select {
			case heartbeatQueue <- hb:
			default:
				log.Printf("agent hub node %d heartbeat queue full, dropping telemetry sample to keep control liveness responsive", node.ID)
			}
		case TypeSyncAck:
			var ack SyncAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil && !ack.Success && ack.Message != "" {
				_ = h.store.AppendNodeError(context.Background(), node.ID, ack.Message)
			}
		case TypeNodeError:
			var ne NodeErrorPayload
			if err := json.Unmarshal(env.Payload, &ne); err == nil && ne.Message != "" {
				_ = h.store.AppendNodeError(context.Background(), node.ID, fmt.Sprintf("%s: %s", ne.Engine, ne.Message))
			}
		case TypeProbeRealityResult:
			var resp ProbeRealityResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.probeWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeTestOutboundResult:
			var resp TestOutboundResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.outboundWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeProbeNetworkResult:
			var resp ProbeNetworkResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.networkWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeTunnelTelemetry:
			var tel TunnelTelemetryPayload
			if err := json.Unmarshal(env.Payload, &tel); err == nil {
				for _, item := range tel.Tunnels {
					h.applyTunnelTelemetry(context.Background(), node.ID, item)
				}
			}
		case TypeUpdateStatus:
			var up UpdateStatusPayload
			if err := json.Unmarshal(env.Payload, &up); err == nil && up.Status != "" {
				if up.UpdatedAtUnix == 0 {
					up.UpdatedAtUnix = time.Now().UTC().Unix()
				}
				h.updateMu.Lock()
				tr := h.updateTrackers[node.ID]
				if tr == nil {
					tr = &nodeUpdateTracker{targetVersion: up.TargetVersion}
					h.updateTrackers[node.ID] = tr
				}
				tr.status = up
				h.updateMu.Unlock()
				if up.Status == selfupdate.StatusFailed && up.Message != "" {
					_ = h.store.AppendNodeError(context.Background(), node.ID, "self-update failed: "+up.Message)
				}
			}
		case TypeTestTunnelResult:
			var resp TestTunnelResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.tunnelTestWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeInstallEngineResult:
			var resp InstallEngineResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.engineInstallWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeQueryXrayConfigRes:
			var resp QueryXrayConfigResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.xrayConfigWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		case TypeQueryXrayMetricsRes:
			var resp QueryXrayMetricsResponsePayload
			if err := json.Unmarshal(env.Payload, &resp); err == nil && resp.RequestID != "" {
				h.probeMu.Lock()
				waiter, exists := h.xrayMetricsWaiters[resp.RequestID]
				h.probeMu.Unlock()
				if exists {
					select {
					case waiter <- resp:
					default:
					}
				}
			}
		}
	}
}

func (h *Hub) applyTunnelTelemetry(ctx context.Context, nodeID int64, item TunnelTelemetryItem) {
	role := strings.ToLower(strings.TrimSpace(item.Role))
	if role == "" {
		role = "iran"
	}
	if role != "iran" && role != "foreign" {
		return
	}
	prev, prevErr := h.store.GetTunnelByID(ctx, item.TunnelID)
	if prevErr != nil || prev == nil {
		return
	}
	if role == "iran" && prev.IranNodeID != nodeID {
		return
	}
	if role == "foreign" && prev.ForeignNodeID != nodeID {
		return
	}
	if len(item.Links) > 1 {
		upLinks := 0
		downLinks := 0
		linkErrs := make([]string, 0)
		for _, link := range item.Links {
			if link.Status == "down" {
				downLinks++
				if link.LastError != "" {
					linkErrs = append(linkErrs, fmt.Sprintf("inbound %d :%d: %s", link.InboundID, link.ListenPort, link.LastError))
				}
			} else {
				upLinks++
			}
		}
		if downLinks > 0 && upLinks > 0 && item.Status == "up" {
			item.Status = "degraded"
		}
		if len(linkErrs) > 0 && item.LastError == "" {
			item.LastError = strings.Join(linkErrs, "; ")
		}
	}
	_ = h.store.UpdateTunnelRoleTelemetry(ctx, item.TunnelID, role, item.Status, item.LatencyMs, item.PacketLoss, item.RxBytes, item.TxBytes, item.ActiveConns, item.LastError)
	if role != "iran" || prevErr != nil || h.events == nil || prev.Status == item.Status {
		return
	}
	switch {
	case item.Status == "down" && prev.Status != "down":
		h.events.Publish(events.Event{
			Type:    events.TunnelDown,
			Key:     fmt.Sprintf("tunnel-%d", prev.ID),
			Title:   "Tunnel down",
			Message: fmt.Sprintf("Tunnel %s is down (%s)", prev.Name, item.LastError),
			Data:    map[string]any{"tunnel_id": prev.ID, "name": prev.Name, "status": item.Status, "error": item.LastError},
		})
	case item.Status == "up" && prev.Status == "down":
		h.events.Publish(events.Event{
			Type:    events.TunnelUp,
			Key:     fmt.Sprintf("tunnel-%d", prev.ID),
			Title:   "Tunnel recovered",
			Message: fmt.Sprintf("Tunnel %s is up (RTT %.1f ms)", prev.Name, item.LatencyMs),
			Data:    map[string]any{"tunnel_id": prev.ID, "name": prev.Name, "status": item.Status, "latency_ms": item.LatencyMs},
		})
	}
}

func NormalizeTelemetryWindow(raw string) (window string, dur time.Duration, bucketSec int64) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "2m":
		return "2m", 2 * time.Minute, 10
	case "10m":
		return "10m", 10 * time.Minute, 10
	case "30m":
		return "30m", 30 * time.Minute, 30
	case "1h":
		return "1h", time.Hour, 60
	case "24h":
		return "24h", 24 * time.Hour, 900
	default:
		return "10m", 10 * time.Minute, 10
	}
}

func (h *Hub) recordClusterMetrics(ctx context.Context, nodeID int64, cpu, ram, swap, disk float64, rxRate, txRate int64, tcpConns, udpConns, onlineClients int) {
	now := time.Now().UTC()
	nowUnix := now.Unix()

	h.metricsMu.Lock()
	h.nodeMetrics[nodeID] = nodeLiveMetric{
		CPUUsage:       cpu,
		RAMUsage:       ram,
		SwapUsage:      swap,
		DiskUsage:      disk,
		RxRate:         rxRate,
		TxRate:         txRate,
		TCPConnections: tcpConns,
		UDPConnections: udpConns,
		OnlineClients:  onlineClients,
		UpdatedAt:      now,
	}

	var totalRx, totalTx int64
	var totalTCP, totalUDP int
	var sumCPU, sumRAM, sumSwap, sumDisk float64
	var activeNodeCount int
	for id, m := range h.nodeMetrics {
		if now.Sub(m.UpdatedAt) > 2*time.Minute {
			delete(h.nodeMetrics, id)
			continue
		}
		activeNodeCount++
		sumCPU += m.CPUUsage
		sumRAM += m.RAMUsage
		sumSwap += m.SwapUsage
		sumDisk += m.DiskUsage
		totalRx += m.RxRate
		totalTx += m.TxRate
		totalTCP += m.TCPConnections
		totalUDP += m.UDPConnections
	}

	var avgCPU, avgRAM, avgSwap, avgDisk float64
	if activeNodeCount > 0 {
		div := float64(activeNodeCount)
		avgCPU = sumCPU / div
		avgRAM = sumRAM / div
		avgSwap = sumSwap / div
		avgDisk = sumDisk / div
	}

	totalOnline := h.TotalOnlineClients()
	if totalOnline == 0 {
		for _, m := range h.nodeMetrics {
			totalOnline += m.OnlineClients
		}
	}

	pt := models.TrafficPoint{
		Timestamp:      now.Format(time.RFC3339),
		CPUUsage:       avgCPU,
		RAMUsage:       avgRAM,
		SwapUsage:      avgSwap,
		DiskUsage:      avgDisk,
		RxBytes:        totalRx,
		TxBytes:        totalTx,
		OnlineClients:  totalOnline,
		TCPConnections: totalTCP,
		UDPConnections: totalUDP,
	}
	h.metricsRing = append(h.metricsRing, timedTrafficPoint{Unix: nowUnix, Pt: pt})
	if len(h.metricsRing) > 360 {
		h.metricsRing = h.metricsRing[len(h.metricsRing)-360:]
	}

	shouldPersist := h.store != nil && (h.lastPersistedAt.IsZero() || now.Sub(h.lastPersistedAt) >= 8*time.Second)
	shouldPrune := false
	if shouldPersist {
		h.lastPersistedAt = now
		if h.lastPrunedAt.IsZero() || now.Sub(h.lastPrunedAt) >= 5*time.Minute {
			h.lastPrunedAt = now
			shouldPrune = true
		}
	}
	h.metricsMu.Unlock()

	if shouldPersist {
		_ = h.store.InsertTelemetrySnapshot(ctx, nowUnix, pt)
		if shouldPrune {
			_ = h.store.PruneTelemetrySnapshots(ctx, nowUnix-86400)
		}
	}
}

func (h *Hub) ClusterConnections() (tcp int, udp int) {
	now := time.Now().UTC()
	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	for _, m := range h.nodeMetrics {
		if now.Sub(m.UpdatedAt) <= 2*time.Minute {
			tcp += m.TCPConnections
			udp += m.UDPConnections
		}
	}
	return tcp, udp
}

func (h *Hub) MetricsTimeline(limit int) []models.TrafficPoint {
	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	n := len(h.metricsRing)
	if n == 0 {
		return []models.TrafficPoint{}
	}
	start := 0
	if limit > 0 && n > limit {
		start = n - limit
	}
	out := make([]models.TrafficPoint, n-start)
	for i := start; i < n; i++ {
		out[i-start] = h.metricsRing[i].Pt
	}
	return out
}

func (h *Hub) MetricsTimelineWindow(ctx context.Context, rawWindow string) []models.TrafficPoint {
	_, dur, bucketSec := NormalizeTelemetryWindow(rawWindow)
	sinceUnix := time.Now().UTC().Add(-dur).Unix()

	if h.store != nil {
		if pts, err := h.store.ListTelemetrySnapshotsWindow(ctx, sinceUnix, bucketSec); err == nil && len(pts) > 0 {
			return pts
		}
	}

	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	out := make([]models.TrafficPoint, 0, len(h.metricsRing))
	for _, item := range h.metricsRing {
		if item.Unix >= sinceUnix {
			out = append(out, item.Pt)
		}
	}
	return out
}

func (h *Hub) EnrichInboundsWithLiveMetrics(inbounds []models.Inbound) {
	if len(inbounds) == 0 {
		return
	}
	now := time.Now().UTC()
	h.metricsMu.RLock()
	defer h.metricsMu.RUnlock()
	for i := range inbounds {
		if m, ok := h.inboundMetrics[inbounds[i].ID]; ok && now.Sub(m.UpdatedAt) <= 2*time.Minute {
			inbounds[i].RxRate = m.RxRate
			inbounds[i].TxRate = m.TxRate
		}
	}
}

type clientNodeOnlineEntry struct {
	NodeID      int64
	NodeName    string
	IPs         []string
	DeviceCount int
	UpdatedAt   time.Time
}

func (h *Hub) RecordClientOnline(nodeID int64, nodeName string, clientID int64, online bool, ips []string, deviceCount int) ([]string, int, []models.ClientOnlineIP) {
	now := time.Now().UTC()
	cleanIPs := make([]string, 0, len(ips))
	seenLocal := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seenLocal[ip]; !ok {
			seenLocal[ip] = struct{}{}
			cleanIPs = append(cleanIPs, ip)
		}
	}
	sort.Strings(cleanIPs)
	cnt := deviceCount
	if len(cleanIPs) > cnt {
		cnt = len(cleanIPs)
	}
	if !online {
		cleanIPs = nil
		cnt = 0
	} else if cnt == 0 {
		cnt = 1
	}

	h.clientOnlineMu.Lock()
	byNode, ok := h.clientOnlineByNode[clientID]
	if !ok {
		byNode = make(map[int64]clientNodeOnlineEntry)
		h.clientOnlineByNode[clientID] = byNode
	}
	if !online && cnt == 0 {
		delete(byNode, nodeID)
	} else {
		byNode[nodeID] = clientNodeOnlineEntry{
			NodeID:      nodeID,
			NodeName:    nodeName,
			IPs:         cleanIPs,
			DeviceCount: cnt,
			UpdatedAt:   now,
		}
	}
	mergedIPs, totalCount, ipNodes := aggregateClientOnlineLocked(byNode, now)
	if len(byNode) == 0 {
		delete(h.clientOnlineByNode, clientID)
	}
	h.clientOnlineMu.Unlock()
	return mergedIPs, totalCount, ipNodes
}

func (h *Hub) GetClientOnlineSnapshot(clientID int64) ([]string, int, []models.ClientOnlineIP) {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	byNode, ok := h.clientOnlineByNode[clientID]
	if !ok || len(byNode) == 0 {
		return nil, 0, nil
	}
	ips, total, ipNodes := aggregateClientOnlineLocked(byNode, now)
	if len(byNode) == 0 {
		delete(h.clientOnlineByNode, clientID)
	}
	return ips, total, ipNodes
}

func aggregateClientOnlineLocked(byNode map[int64]clientNodeOnlineEntry, now time.Time) ([]string, int, []models.ClientOnlineIP) {
	seenIP := make(map[string]struct{})
	mergedIPs := make([]string, 0)
	ipNodes := make([]models.ClientOnlineIP, 0)
	fallbackCount := 0
	for nid, entry := range byNode {
		if now.Sub(entry.UpdatedAt) > 90*time.Second {
			delete(byNode, nid)
			continue
		}
		if len(entry.IPs) == 0 && entry.DeviceCount > 0 {
			fallbackCount += entry.DeviceCount
		}
		for _, ip := range entry.IPs {
			ipNodes = append(ipNodes, models.ClientOnlineIP{
				IP:       ip,
				NodeID:   entry.NodeID,
				NodeName: entry.NodeName,
			})
			if _, exists := seenIP[ip]; !exists {
				seenIP[ip] = struct{}{}
				mergedIPs = append(mergedIPs, ip)
			}
		}
	}
	sort.Strings(mergedIPs)
	sort.Slice(ipNodes, func(i, j int) bool {
		if ipNodes[i].IP != ipNodes[j].IP {
			return ipNodes[i].IP < ipNodes[j].IP
		}
		return ipNodes[i].NodeID < ipNodes[j].NodeID
	})
	totalCount := len(mergedIPs) + fallbackCount
	return mergedIPs, totalCount, ipNodes
}

func (h *Hub) OnlineCountByNode() map[int64]int {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	counts := make(map[int64]int)
	for cid, byNode := range h.clientOnlineByNode {
		for nid, entry := range byNode {
			if now.Sub(entry.UpdatedAt) > 90*time.Second {
				delete(byNode, nid)
				continue
			}
			if len(entry.IPs) > 0 || entry.DeviceCount > 0 {
				counts[nid]++
			}
		}
		if len(byNode) == 0 {
			delete(h.clientOnlineByNode, cid)
		}
	}
	return counts
}

func (h *Hub) OnlineCountForNode(nodeID int64) int {
	return h.OnlineCountByNode()[nodeID]
}

func (h *Hub) TotalOnlineClients() int {
	now := time.Now().UTC()
	h.clientOnlineMu.Lock()
	defer h.clientOnlineMu.Unlock()
	total := 0
	for cid, byNode := range h.clientOnlineByNode {
		online := false
		for nid, entry := range byNode {
			if now.Sub(entry.UpdatedAt) > 90*time.Second {
				delete(byNode, nid)
				continue
			}
			if len(entry.IPs) > 0 || entry.DeviceCount > 0 {
				online = true
			}
		}
		if len(byNode) == 0 {
			delete(h.clientOnlineByNode, cid)
			continue
		}
		if online {
			total++
		}
	}
	return total
}

func (h *Hub) EnrichNodesWithOnlineState(nodes []models.Node) {
	counts := h.OnlineCountByNode()
	for i := range nodes {
		if c, ok := counts[nodes[i].ID]; ok {
			nodes[i].ActiveClients = c
		}
	}
}

func (h *Hub) validatePeerStatForNode(ctx context.Context, nodeID int64, clientID, inboundID int64) bool {
	if nodeID <= 0 || clientID <= 0 {
		return false
	}
	client, err := h.store.GetClientByID(ctx, clientID)
	if err != nil || client == nil {
		return false
	}
	attached, err := h.store.ListClientInboundsByClient(ctx, clientID)
	if err != nil {
		return false
	}
	if inboundID > 0 {
		inb, iErr := h.store.GetInboundByID(ctx, inboundID)
		if iErr != nil || inb == nil || inb.NodeID != nodeID {
			return false
		}
		if client.InboundID == inboundID {
			return true
		}
		for _, ci := range attached {
			if ci.InboundID == inboundID {
				return true
			}
		}
		return false
	}
	if client.NodeID == nodeID {
		return true
	}
	for _, ci := range attached {
		ciNodeID := ci.NodeID
		if ciNodeID == 0 {
			inb, iErr := h.store.GetInboundByID(ctx, ci.InboundID)
			if iErr != nil || inb == nil {
				return false
			}
			ciNodeID = inb.NodeID
		}
		if ciNodeID == nodeID {
			return true
		}
	}
	return false
}

func (h *Hub) ProcessHeartbeat(ctx context.Context, nodeID int64, hb HeartbeatPayload) {
	_ = h.processHeartbeat(ctx, nodeID, hb)
}

func (h *Hub) processHeartbeat(ctx context.Context, nodeID int64, hb HeartbeatPayload) bool {
	ackable := true
	skipDelta := false
	if hb.HeartbeatID != "" && h.store != nil {
		first, claimErr := h.store.ClaimTelemetryHeartbeat(ctx, nodeID, hb.HeartbeatID, time.Now().UTC())
		if claimErr != nil {
			log.Printf("telemetry heartbeat claim failed for node %d: %v", nodeID, claimErr)
			skipDelta = true
			ackable = false
		} else if !first {
			skipDelta = true
		}
	}
	if strings.TrimSpace(hb.AgentArch) != "" {
		h.mu.Lock()
		if c, ok := h.conns[nodeID]; ok && c != nil {
			c.arch = strings.TrimSpace(hb.AgentArch)
		}
		h.mu.Unlock()
	}
	if hb.UpdateStatus != nil && hb.UpdateStatus.Status != "" {
		h.updateMu.Lock()
		tr := h.updateTrackers[nodeID]
		if tr == nil {
			tr = &nodeUpdateTracker{targetVersion: hb.UpdateStatus.TargetVersion}
			h.updateTrackers[nodeID] = tr
		}
		tr.status = *hb.UpdateStatus
		h.updateMu.Unlock()
	}
	if strings.TrimSpace(hb.AgentVersion) != "" && strings.TrimSpace(hb.AgentVersion) == h.getMasterVersion() {
		h.updateMu.Lock()
		delete(h.updateTrackers, nodeID)
		h.updateMu.Unlock()
	}

	nodeName := ""
	if n, nErr := h.store.GetNodeByID(ctx, nodeID); nErr == nil && n != nil {
		nodeName = n.Name
	}

	nowHB := time.Now().UTC()
	h.metricsMu.Lock()
	prevHB := h.nodeLastHBAt[nodeID]
	h.nodeLastHBAt[nodeID] = nowHB
	h.metricsMu.Unlock()
	dtSec := 10.0
	if !prevHB.IsZero() {
		if elapsed := nowHB.Sub(prevHB).Seconds(); elapsed >= 1.0 && elapsed <= 120.0 {
			dtSec = elapsed
		}
	}

	peerInboundRxDelta := make(map[int64]int64)
	peerInboundTxDelta := make(map[int64]int64)

	nodesToResync := make(map[int64]bool)
	seenDeltaStats := make(map[string]bool)
	for _, stat := range hb.PeerStats {
		if stat.IsDelta {
			dedupeKey := fmt.Sprintf("%d|%d|%d|%d", stat.ClientID, stat.InboundID, stat.RxBytes, stat.TxBytes)
			if seenDeltaStats[dedupeKey] {
				continue
			}
			seenDeltaStats[dedupeKey] = true
		}
		if skipDelta && stat.IsDelta {
			if h.validatePeerStatForNode(ctx, nodeID, stat.ClientID, stat.InboundID) {
				_, _, _ = h.RecordClientOnline(nodeID, nodeName, stat.ClientID, stat.Online, stat.OnlineIPs, stat.OnlineDeviceCount)
			}
			continue
		}
		if !h.validatePeerStatForNode(ctx, nodeID, stat.ClientID, stat.InboundID) {
			log.Printf("telemetry rejected: client %d inbound %d does not belong to authenticated node %d", stat.ClientID, stat.InboundID, nodeID)
			continue
		}
		var hs *time.Time
		if stat.LastHandshakeUnix > 0 {
			t := time.Unix(stat.LastHandshakeUnix, 0).UTC()
			hs = &t
		}
		mergedIPs, deviceCount, _ := h.RecordClientOnline(nodeID, nodeName, stat.ClientID, stat.Online, stat.OnlineIPs, stat.OnlineDeviceCount)
		effectiveOnline := stat.Online || deviceCount > 0

		var autoDisabled bool
		var reason, clientName string
		var deltaApplied int64
		var err error
		if stat.IsDelta {
			deltaApplied, autoDisabled, reason, clientName, err = h.store.ApplyClientInboundDeltaTelemetry(
				ctx, stat.ClientID, stat.InboundID, stat.RxBytes, stat.TxBytes, effectiveOnline, mergedIPs, hs,
			)
			if stat.InboundID > 0 && deltaApplied > 0 {
				totalRaw := stat.RxBytes + stat.TxBytes
				if totalRaw > 0 {
					rxShare := int64(float64(deltaApplied) * (float64(stat.RxBytes) / float64(totalRaw)))
					peerInboundRxDelta[stat.InboundID] += rxShare
					peerInboundTxDelta[stat.InboundID] += deltaApplied - rxShare
				} else {
					peerInboundRxDelta[stat.InboundID] += deltaApplied
				}
			}
		} else {
			deltaApplied, autoDisabled, reason, clientName, err = h.store.ApplyClientInboundTelemetryDetailed(
				ctx, stat.ClientID, stat.InboundID, stat.RxBytes, stat.TxBytes, effectiveOnline, hs,
			)
			if stat.InboundID > 0 && deltaApplied > 0 {
				totalRaw := stat.RxBytes + stat.TxBytes
				if totalRaw > 0 {
					rxShare := int64(float64(deltaApplied) * (float64(stat.RxBytes) / float64(totalRaw)))
					txShare := deltaApplied - rxShare
					peerInboundRxDelta[stat.InboundID] += rxShare
					peerInboundTxDelta[stat.InboundID] += txShare
				} else {
					peerInboundRxDelta[stat.InboundID] += deltaApplied
				}
			}
		}
		if err != nil && !errors.Is(err, database.ErrNotFound) {
			log.Printf("telemetry apply error for client %d: %v", stat.ClientID, err)
			continue
		}
		if deltaApplied > 0 && h.onTrafficDelta != nil {
			h.onTrafficDelta(ctx, stat.ClientID, clientName, deltaApplied)
		}
		if cl, cErr := h.store.GetClientByID(ctx, stat.ClientID); cErr == nil && cl != nil {
			if cl.MaxDevices > 0 && deviceCount > cl.MaxDevices {
				if !cl.Throttled {
					_ = h.store.SetClientThrottled(ctx, cl.ID, true)
					_ = h.store.InsertAuditLog(ctx, nil, "client.device_limit_exceeded", "client", fmt.Sprintf("%d", cl.ID), "", map[string]any{
						"node_id":             nodeID,
						"online_device_count": deviceCount,
						"max_devices":         cl.MaxDevices,
						"online_ips":          mergedIPs,
					})
				}
			} else if cl.Throttled && (cl.MaxDevices <= 0 || deviceCount <= cl.MaxDevices) {
				_ = h.store.SetClientThrottled(ctx, cl.ID, false)
			}
		}
		if stat.InboundID > 0 && (stat.RxBytes > 0 || stat.TxBytes > 0) {
			if inb, iErr := h.store.GetInboundByID(ctx, stat.InboundID); iErr == nil && inb != nil && !inb.QuotaActive(time.Now().UTC()) {
				nodesToResync[nodeID] = true
			}
		}
		if autoDisabled {
			nodesToResync[nodeID] = true
			if nIDs, nErr := h.store.ListNodeIDsForClient(ctx, stat.ClientID); nErr == nil {
				for _, nid := range nIDs {
					nodesToResync[nid] = true
				}
			}
			if h.events != nil {
				switch reason {
				case "quota_reached":
					h.events.Publish(events.Event{
						Type:    events.ClientQuotaReached,
						Key:     fmt.Sprintf("client-%d", stat.ClientID),
						Title:   "Client quota reached",
						Message: fmt.Sprintf("Client %s exhausted traffic quota", clientName),
						Data:    map[string]any{"client_id": stat.ClientID, "name": clientName, "node_id": nodeID},
					})
				case "expired":
					h.events.Publish(events.Event{
						Type:    events.ClientExpired,
						Key:     fmt.Sprintf("client-%d", stat.ClientID),
						Title:   "Client expired",
						Message: fmt.Sprintf("Client %s expired", clientName),
						Data:    map[string]any{"client_id": stat.ClientID, "name": clientName, "node_id": nodeID},
					})
				}
			}
		}
	}

	effectiveNodeOnline := h.OnlineCountForNode(nodeID)
	if len(hb.PeerStats) == 0 && hb.ActiveConnections > effectiveNodeOnline {
		effectiveNodeOnline = hb.ActiveConnections
	}

	es := hb.EngineStatus
	if es.CPUCores == 0 && hb.CPUCores > 0 {
		es.CPUCores = hb.CPUCores
	}
	if es.CPUThreads == 0 && hb.CPUThreads > 0 {
		es.CPUThreads = hb.CPUThreads
	}
	if es.CPUGHz == 0 && hb.CPUGHz > 0 {
		es.CPUGHz = hb.CPUGHz
	}
	if es.RAMUsedBytes == 0 && hb.RAMUsedBytes > 0 {
		es.RAMUsedBytes = hb.RAMUsedBytes
	}
	if es.RAMTotalBytes == 0 && hb.RAMTotalBytes > 0 {
		es.RAMTotalBytes = hb.RAMTotalBytes
	}
	if es.SwapUsedBytes == 0 && hb.SwapUsedBytes > 0 {
		es.SwapUsedBytes = hb.SwapUsedBytes
	}
	if es.SwapTotalBytes == 0 && hb.SwapTotalBytes > 0 {
		es.SwapTotalBytes = hb.SwapTotalBytes
	}
	if es.SwapPercent == 0 && hb.SwapUsage > 0 {
		es.SwapPercent = hb.SwapUsage
	}
	if es.DiskUsedBytes == 0 && hb.DiskUsedBytes > 0 {
		es.DiskUsedBytes = hb.DiskUsedBytes
	}
	if es.DiskTotalBytes == 0 && hb.DiskTotalBytes > 0 {
		es.DiskTotalBytes = hb.DiskTotalBytes
	}
	if es.DiskFreeBytes == 0 && hb.DiskFreeBytes > 0 {
		es.DiskFreeBytes = hb.DiskFreeBytes
	}
	if es.OSUptimeSec == 0 {
		if hb.OSUptimeSec > 0 {
			es.OSUptimeSec = hb.OSUptimeSec
		} else if es.UptimeSec > 0 {
			es.OSUptimeSec = es.UptimeSec
		}
	}
	if es.UptimeSec == 0 && es.OSUptimeSec > 0 {
		es.UptimeSec = es.OSUptimeSec
	}
	if es.XrayUptimeSec == 0 && hb.XrayUptimeSec > 0 {
		es.XrayUptimeSec = hb.XrayUptimeSec
	}

	h.metricsMu.Lock()
	validatedInboundStats := make([]InboundTrafficStat, 0, len(hb.InboundStats))
	for _, ist := range hb.InboundStats {
		if ist.InboundID <= 0 {
			continue
		}
		inb, iErr := h.store.GetInboundByID(ctx, ist.InboundID)
		if iErr != nil || inb == nil || inb.NodeID != nodeID {
			continue
		}
		validatedInboundStats = append(validatedInboundStats, ist)
	}
	reportedXrayInbound := make(map[int64]bool, len(validatedInboundStats))
	for _, ist := range validatedInboundStats {
		reportedXrayInbound[ist.InboundID] = true
		h.inboundMetrics[ist.InboundID] = inboundLiveMetric{
			RxRate:    ist.RxRate,
			TxRate:    ist.TxRate,
			UpdatedAt: nowHB,
		}
	}
	for inbID, rxDelta := range peerInboundRxDelta {
		if reportedXrayInbound[inbID] {
			continue
		}
		txDelta := peerInboundTxDelta[inbID]
		h.inboundMetrics[inbID] = inboundLiveMetric{
			RxRate:    int64(float64(rxDelta) / dtSec),
			TxRate:    int64(float64(txDelta) / dtSec),
			UpdatedAt: nowHB,
		}
	}
	for inbID, txDelta := range peerInboundTxDelta {
		if reportedXrayInbound[inbID] {
			continue
		}
		if _, already := peerInboundRxDelta[inbID]; already {
			continue
		}
		h.inboundMetrics[inbID] = inboundLiveMetric{
			RxRate:    0,
			TxRate:    int64(float64(txDelta) / dtSec),
			UpdatedAt: nowHB,
		}
	}
	if hb.XrayMetrics != nil {
		snapCopy := *hb.XrayMetrics
		snapCopy.NodeID = nodeID
		snapCopy.NodeName = nodeName
		snapCopy.Source = "heartbeat"
		h.xrayMetricsCache[nodeID] = snapCopy
	}
	h.metricsMu.Unlock()

	h.recordClusterMetrics(ctx, nodeID, hb.CPUUsage, hb.RAMUsage, es.SwapPercent, hb.DiskUsage, hb.NetRxRate, hb.NetTxRate, hb.TCPConnections, hb.UDPConnections, effectiveNodeOnline)

	_ = h.store.UpdateNodeTelemetryFull(
		ctx,
		nodeID,
		hb.AgentVersion,
		hb.CPUUsage,
		hb.RAMUsage,
		hb.DiskUsage,
		hb.NetRxRate,
		hb.NetTxRate,
		effectiveNodeOnline,
		es,
		hb.Errors,
	)

	flappingEvents := hb.FlappingEvents
	if skipDelta {
		flappingEvents = nil
	}
	for _, flap := range flappingEvents {
		if !h.validatePeerStatForNode(ctx, nodeID, flap.ClientID, flap.InboundID) {
			continue
		}
		_ = h.store.RecordClientFlapping(ctx, flap.ClientID, true)
		_ = h.store.InsertAuditLog(ctx, nil, "client.ip_flapping", "client", fmt.Sprintf("%d", flap.ClientID), "", map[string]any{
			"node_id":        nodeID,
			"inbound_id":     flap.InboundID,
			"distinct_ips":   flap.DistinctIPs,
			"window_seconds": flap.WindowSeconds,
		})
	}

	for _, item := range hb.TunnelStats {
		h.applyTunnelTelemetry(ctx, nodeID, item)
	}

	for nid := range nodesToResync {
		_ = h.PushSyncState(ctx, nid)
	}
	if strings.TrimSpace(hb.AgentVersion) != "" && strings.TrimSpace(hb.AgentVersion) != h.getMasterVersion() {
		go h.maybeAutoUpdateNode(nodeID, hb.AgentVersion)
	}
	return ackable
}

func (h *Hub) monitorStaleNodes() {
	defer close(h.monitorStopped)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.monitorStopCh:
			return
		case <-ticker.C:
			h.sweepStaleNodes()
		}
	}
}

func (h *Hub) sweepStaleNodes() {
	if h.staleTimeout <= 0 {
		h.staleTimeout = 30 * time.Second
	}
	ctx := context.Background()
	stale, _ := h.store.ListStaleOnlineNodes(ctx, h.staleTimeout)
	if len(stale) == 0 {
		return
	}
	now := time.Now()
	for _, n := range stale {
		h.mu.RLock()
		ac, connected := h.conns[n.ID]
		h.mu.RUnlock()
		if connected && ac != nil {
			h.metricsMu.RLock()
			lastSeen := h.nodeLastHBSeenAt[n.ID]
			h.metricsMu.RUnlock()
			heartbeatRecent := !lastSeen.IsZero() && now.Sub(lastSeen) <= h.staleTimeout
			connectionRecent := !ac.connectedAt.IsZero() && now.Sub(ac.connectedAt) <= h.staleTimeout
			if heartbeatRecent || connectionRecent {
				continue
			}
			log.Printf("agent hub node %d heartbeat silent past %s on live control connection, closing it to force reconnect", n.ID, h.staleTimeout)
			h.statusMu.Lock()
			h.mu.RLock()
			cur, stillConnected := h.conns[n.ID]
			h.mu.RUnlock()
			if stillConnected && cur == ac {
				_ = h.store.MarkNodeOffline(ctx, n.ID)
			}
			h.statusMu.Unlock()
			ac.close()
			continue
		}
		h.statusMu.Lock()
		if h.IsNodeConnected(n.ID) {
			h.statusMu.Unlock()
			continue
		}
		_ = h.store.MarkNodeOffline(ctx, n.ID)
		h.statusMu.Unlock()
		if h.events != nil {
			h.events.Publish(events.Event{
				Type:    events.NodeOffline,
				Key:     fmt.Sprintf("node-%d", n.ID),
				Title:   "Node offline",
				Message: fmt.Sprintf("Node %s (%s) heartbeat timed out", n.Name, n.Host),
				Data:    map[string]any{"node_id": n.ID, "name": n.Name, "host": n.Host, "role": n.NodeRole},
			})
		}
	}
}

func noisePrivateKeyForRole(role, key string) string {
	if role == "iran" {
		return key
	}
	return ""
}

func tunnelCertUsable(certPEM, keyPEM, fingerprint string) bool {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" || fingerprint == "" {
		return false
	}
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return false
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != fingerprint {
		return false
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || now.AddDate(0, 0, 30).After(leaf.NotAfter) {
		return false
	}
	return true
}
