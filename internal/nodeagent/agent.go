package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/nodeagent/classicvpn"
	"mixgate/internal/nodeagent/mtproto"
	"mixgate/internal/nodeagent/outboundtest"
	"mixgate/internal/nodeagent/telemetry"
	"mixgate/internal/nodeagent/tor"
	"mixgate/internal/nodeagent/wg"
	"mixgate/internal/nodeagent/xray"
	"mixgate/internal/pki"
	"mixgate/internal/selfupdate"
	"mixgate/internal/tunnelengine"
	"mixgate/internal/version"
)

var AgentVersion = version.Version

type Config struct {
	NodeID      int64  `json:"node_id"`
	NodeUUID    string `json:"node_uuid"`
	MasterHost  string `json:"master_host"`
	MasterURL   string `json:"master_url,omitempty"`
	ControlPort int    `json:"control_port"`
	ServerName  string `json:"server_name"`
}

type EnrollRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Host         string `json:"host"`
	AgentVersion string `json:"agent_version"`
}

type EnrollResponse struct {
	NodeID        int64  `json:"node_id"`
	NodeUUID      string `json:"node_uuid"`
	ClientCertPEM string `json:"client_cert_pem"`
	CACertPEM     string `json:"ca_cert_pem"`
	ControlPort   int    `json:"control_port"`
	MasterVersion string `json:"master_version,omitempty"`
}

func Enroll(ctx context.Context, masterURL, token, dataDir, advertiseHost, caCertPath, caPinSHA256 string) (*Config, error) {
	if masterURL == "" || token == "" {
		return nil, errors.New("master URL and enrollment token are required")
	}
	parsedMaster, err := pki.ValidateEnrollURL(masterURL)
	if err != nil {
		return nil, err
	}
	var caPEM []byte
	if strings.TrimSpace(caCertPath) != "" {
		caPEM, err = os.ReadFile(strings.TrimSpace(caCertPath))
		if err != nil {
			return nil, fmt.Errorf("read ca cert %s: %w", caCertPath, err)
		}
	}
	enrollTLS, err := pki.BuildEnrollTLSConfig(caPEM, caPinSHA256)
	if err != nil {
		return nil, fmt.Errorf("init enrollment TLS config: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("node_mix", pki.DefaultRSAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate local key and CSR: %w", err)
	}

	keyPath := filepath.Join(dataDir, "agent.key")
	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write local private key: %w", err)
	}

	if advertiseHost == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			advertiseHost = h
		} else {
			advertiseHost = "127.0.0.1"
		}
	}

	reqBody, _ := json.Marshal(EnrollRequest{
		Token:        token,
		CSRPEM:       string(csrPEM),
		Host:         advertiseHost,
		AgentVersion: AgentVersion,
	})

	httpClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: enrollTLS,
		},
	}

	endpoint := strings.TrimRight(masterURL, "/") + "/api/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact master enrollment endpoint: %w", err)
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("enrollment failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var enrollResp EnrollResponse
	if err := json.Unmarshal(rawResp, &enrollResp); err != nil {
		return nil, fmt.Errorf("decode enrollment response: %w", err)
	}

	if err := atomicWriteFile(filepath.Join(dataDir, "agent.crt"), []byte(enrollResp.ClientCertPEM), 0o644); err != nil {
		return nil, fmt.Errorf("write client cert: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(dataDir, "ca.crt"), []byte(enrollResp.CACertPEM), 0o644); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}

	cfg := &Config{
		NodeID:      enrollResp.NodeID,
		NodeUUID:    enrollResp.NodeUUID,
		MasterHost:  parsedMaster.Hostname(),
		MasterURL:   strings.TrimRight(masterURL, "/"),
		ControlPort: enrollResp.ControlPort,
		ServerName:  "mixgate-master",
	}
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	if err := atomicWriteFile(filepath.Join(dataDir, "agent.json"), cfgBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write agent config: %w", err)
	}
	if strings.TrimSpace(enrollResp.MasterVersion) != "" {
		if err := atomicWriteFile(filepath.Join(dataDir, "master_version"), []byte(strings.TrimSpace(enrollResp.MasterVersion)+"\n"), 0o644); err != nil {
			log.Printf("master_version persist warning: %v", err)
		}
	}
	return cfg, nil
}

type Agent struct {
	dataDir   string
	cfg       *Config
	tlsConfig *tls.Config

	wgMgr          *wg.Manager
	xrayMgr        *xray.Manager
	torMgr         *tor.Manager
	torMgrMu       sync.Mutex
	testSem        chan struct{}
	mtMgr          *mtproto.Manager
	classicMgr     *classicvpn.Manager
	tunnelMgr      *tunnelengine.Manager
	telemetry      *telemetry.Collector
	errMu          sync.Mutex
	recentErrs     []string
	activeInbounds int
	updateMu       sync.Mutex
	updating       bool
	updateStatus   *agenthub.UpdateStatusPayload
	releaseBaseURL string
	exitFn         func(int)
	restartDelay   time.Duration

	reconcileStateFn         func(agenthub.SyncStatePayload) error
	enqueueTunnelReconcileFn func([]agenthub.SyncTunnelItem, func(error))
	persistTunnelStateFn     func(agenthub.SyncTunnelsPayload) error
	activeTunnelCountFn      func() int
	restartXrayFn            func()
	restartTunnelsFn         func() error
	stopEnginesFn            func()
	heartbeatFn              func() agenthub.Envelope
	heartbeatTracker         agenthub.HeartbeatTracker
	ensureEngineFn           func(context.Context)
	connectFn                func(context.Context) (bool, error)

	liveness          agenthub.ControlLiveness
	heartbeatInterval time.Duration
	reconnectBase     time.Duration
	reconnectMax      time.Duration
	syncStateTimeout  time.Duration

	syncMu      sync.Mutex
	syncPending *syncStateJob
	syncSignal  chan struct{}
	syncOnce    sync.Once

	tunnelMu      sync.Mutex
	tunnelPending *syncStateJob
	tunnelSignal  chan struct{}
	tunnelOnce    sync.Once
}

type syncStateWaiter struct {
	env  agenthub.Envelope
	send func(agenthub.Envelope) error
}

type syncStateJob struct {
	env     agenthub.Envelope
	send    func(agenthub.Envelope) error
	waiters []syncStateWaiter
}

func NewAgent(dataDir string) (*Agent, error) {
	cfgRaw, err := os.ReadFile(filepath.Join(dataDir, "agent.json"))
	if err != nil {
		return nil, fmt.Errorf("read agent.json: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent.json: %w", err)
	}

	caPEM, err := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dataDir, "agent.crt"))
	if err != nil {
		return nil, fmt.Errorf("read agent.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dataDir, "agent.key"))
	if err != nil {
		return nil, fmt.Errorf("read agent.key: %w", err)
	}

	tlsCfg, err := pki.ClientTLSConfig(caPEM, certPEM, keyPEM, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("init mTLS client config: %w", err)
	}

	xrayMgr := xray.NewManager(dataDir, xray.StealthBinaryPath(xray.DefaultStealthAlias), 10085)
	tunMgr := tunnelengine.NewManager(dataDir)
	if cfg.ControlPort > 0 {
		tunMgr.SetReservedPorts(cfg.ControlPort)
	}
	if strings.TrimSpace(cfg.MasterHost) != "" && cfg.ControlPort > 0 {
		masterControlBase := fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(cfg.MasterHost), fmt.Sprintf("%d", cfg.ControlPort)))
		xrayMgr.SetMasterRelay(masterControlBase, tlsCfg)
		tunMgr.SetMasterRelay(masterControlBase, tlsCfg)
	}

	agent := &Agent{
		dataDir:           dataDir,
		cfg:               &cfg,
		tlsConfig:         tlsCfg,
		wgMgr:             wg.NewManager(nil),
		xrayMgr:           xrayMgr,
		torMgr:            tor.NewManager(dataDir),
		testSem:           make(chan struct{}, 2),
		mtMgr:             mtproto.NewManager(),
		classicMgr:        classicvpn.NewManager(dataDir, nil),
		tunnelMgr:         tunMgr,
		telemetry:         telemetry.NewCollector(),
		releaseBaseURL:    selfupdate.DefaultReleaseBaseURL,
		exitFn:            os.Exit,
		restartDelay:      200 * time.Millisecond,
		liveness:          agenthub.DefaultControlLiveness(),
		heartbeatInterval: 10 * time.Second,
		reconnectBase:     2 * time.Second,
		reconnectMax:      10 * time.Second,
		syncStateTimeout:  2 * time.Minute,
	}
	agent.protectControlPlaneRoute(context.Background(), nil)
	return agent, nil
}

func (a *Agent) resolveMasterIPs(ctx context.Context) []net.IP {
	if a.cfg == nil {
		return nil
	}
	host := strings.TrimSpace(a.cfg.MasterHost)
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		log.Printf("node_mix master host resolve warning for control route protection: %v", err)
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP != nil {
			ips = append(ips, addr.IP)
		}
	}
	return ips
}

func (a *Agent) protectControlPlaneRoute(ctx context.Context, remote net.Addr) {
	if a.wgMgr == nil {
		return
	}
	var ips []net.IP
	if remote == nil {
		ips = a.resolveMasterIPs(ctx)
	} else if a.cfg != nil {
		if ip := net.ParseIP(strings.TrimSpace(a.cfg.MasterHost)); ip != nil {
			ips = append(ips, ip)
		}
	}
	if remote != nil {
		if tcpAddr, ok := remote.(*net.TCPAddr); ok && tcpAddr.IP != nil {
			ips = append(ips, tcpAddr.IP)
		} else if host, _, err := net.SplitHostPort(remote.String()); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		a.wgMgr.SetProtectedControlIPs(ips)
	}
}

func (a *Agent) controlLiveness() agenthub.ControlLiveness {
	return a.liveness.Normalized()
}

func (a *Agent) heartbeatPeriod() time.Duration {
	if a.heartbeatInterval > 0 {
		return a.heartbeatInterval
	}
	return 10 * time.Second
}

func (a *Agent) Run(ctx context.Context) error {
	go func() {
		if a.ensureEngineFn != nil {
			a.ensureEngineFn(ctx)
			return
		}
		if _, err := xray.EnsureBinary(ctx, ""); err != nil {
			log.Printf("node_mix startup engine check warning: %v", err)
		}
	}()
	if err := a.loadAndApplyPersistedState(); err != nil {
		log.Printf("graceful degradation local state apply warning: %v", err)
	}
	if a.tunnelMgr != nil {
		if err := a.tunnelMgr.LoadPersistedState(); err != nil {
			log.Printf("graceful degradation local tunnel state warning: %v", err)
		}
	}

	base := a.reconnectBase
	if base <= 0 {
		base = 2 * time.Second
	}
	maxBackoff := a.reconnectMax
	if maxBackoff <= 0 {
		maxBackoff = 10 * time.Second
	}
	if base > maxBackoff {
		base = maxBackoff
	}
	backoff := base
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var connected bool
		var err error
		connectStarted := time.Now()
		if a.connectFn != nil {
			connected, err = a.connectFn(ctx)
		} else {
			connected, err = a.connectAndServe(ctx)
		}
		backoff = agenthub.ReconnectDelay(backoff, base, maxBackoff, time.Since(connectStarted), connected)
		if err != nil && ctx.Err() == nil {
			log.Printf("node_mix control connection closed: %s (reconnecting in %s; running tunnels and WireGuard interfaces left untouched)", agenthub.ControlCloseReason(err), backoff)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			backoff = agenthub.NextReconnectBackoff(backoff, maxBackoff)
		}
	}
}

func (a *Agent) Stop() {
	if a.stopEnginesFn != nil {
		a.stopEnginesFn()
		return
	}
	if a.wgMgr != nil {
		a.wgMgr.StopAll()
	}
	if a.torMgr != nil {
		a.torMgr.StopAll()
	}
	if a.xrayMgr != nil {
		a.xrayMgr.StopAll()
	}
	if a.mtMgr != nil {
		a.mtMgr.StopAll()
	}
	if a.classicMgr != nil {
		a.classicMgr.StopAll()
	}
	if a.tunnelMgr != nil {
		a.tunnelMgr.StopAll()
	}
}

func atomicWriteFile(path string, raw []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer dirFile.Close()
	return dirFile.Sync()
}

func (a *Agent) ActiveInbounds() int {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	return a.activeInbounds
}

func (a *Agent) persistTunnelState(payload agenthub.SyncTunnelsPayload) error {
	if a.persistTunnelStateFn != nil {
		return a.persistTunnelStateFn(payload)
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(a.dataDir, "tunnels_state.json"), raw, 0o600)
}

func (a *Agent) enqueueTunnelReconcile(items []agenthub.SyncTunnelItem, onDone func(error)) {
	if a.enqueueTunnelReconcileFn != nil {
		a.enqueueTunnelReconcileFn(items, onDone)
		return
	}
	a.tunnelMgr.EnqueueReconcile(items, onDone)
}

func (a *Agent) activeTunnelCount() int {
	if a.activeTunnelCountFn != nil {
		return a.activeTunnelCountFn()
	}
	if a.tunnelMgr == nil {
		return 0
	}
	return a.tunnelMgr.ActiveCount()
}

func (a *Agent) heartbeatEnvelope() agenthub.Envelope {
	if a.heartbeatFn != nil {
		return a.heartbeatFn()
	}
	return a.heartbeatTracker.Next(a.buildHeartbeatEnvelope)
}

func sendSyncAck(sendEnvelope func(agenthub.Envelope) error, seq int64, ack agenthub.SyncAckPayload) {
	ackRaw, err := json.Marshal(ack)
	if err != nil {
		return
	}
	_ = sendEnvelope(agenthub.Envelope{
		Type:    agenthub.TypeSyncAck,
		Seq:     seq,
		Payload: ackRaw,
	})
}

func (a *Agent) reconcileEngines(state agenthub.SyncStatePayload) error {
	if a.reconcileStateFn != nil {
		return a.reconcileStateFn(state)
	}
	var errs []string
	priority := make(map[int64]bool)
	for _, rule := range state.RoutingRules {
		if !rule.Enabled {
			continue
		}
		if rule.OutboundID != nil {
			priority[*rule.OutboundID] = true
		}
		if rule.WARPOutboundID != nil {
			priority[*rule.WARPOutboundID] = true
		}
	}
	if err := a.torManager().ReconcilePrioritized(state.Outbounds, priority); err != nil {
		errs = append(errs, "tor: "+err.Error())
	}
	if err := a.wgMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "kernel_wg: "+err.Error())
	}
	if err := a.wgMgr.ReconcilePBR(state.Inbounds, state.RoutingRules); err != nil {
		errs = append(errs, "kernel_wg_pbr: "+err.Error())
	}
	antiBan := state.AntiBan
	if antiBan == nil {
		antiBan = &agenthub.AntiBanPolicy{
			BlockPrivate:    true,
			BlockBitTorrent: true,
			BlockAbusePorts: true,
		}
	}
	if err := a.xrayMgr.ReconcileStateWithPolicy(state.Inbounds, state.Outbounds, state.RoutingRules, state.EngineAlias, antiBan); err != nil {
		errs = append(errs, "xray: "+err.Error())
	}
	if err := a.mtMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "mtproto: "+err.Error())
	}
	if err := a.classicMgr.Reconcile(state.Inbounds); err != nil {
		errs = append(errs, "classic_vpn: "+err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (a *Agent) torManager() *tor.Manager {
	a.torMgrMu.Lock()
	defer a.torMgrMu.Unlock()
	if a.torMgr == nil {
		a.torMgr = tor.NewManager(a.dataDir)
	}
	return a.torMgr
}

func (a *Agent) handleTestOutbound(ctx context.Context, req agenthub.TestOutboundRequestPayload) agenthub.TestOutboundResponsePayload {
	testSem := a.testSem
	if testSem == nil {
		testSem = make(chan struct{}, 2)
	}
	select {
	case testSem <- struct{}{}:
		defer func() { <-testSem }()
	case <-ctx.Done():
		return agenthub.TestOutboundResponsePayload{RequestID: req.RequestID, Status: "error", Error: "outbound test cancelled while waiting for a test slot"}
	default:
		return agenthub.TestOutboundResponsePayload{RequestID: req.RequestID, Status: "error", Error: "too many outbound tests already running on this node; retry shortly"}
	}
	timeout := 15 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	var res netprobe.OutboundProbeResult
	if len(req.Settings) > 0 {
		ob := agenthub.SyncOutbound{
			OutboundID: req.OutboundID,
			Tag:        req.Tag,
			Protocol:   req.Protocol,
			Enabled:    true,
			Settings:   req.Settings,
		}
		if strings.EqualFold(strings.TrimSpace(req.Protocol), "tor") {
			torMgr := a.torManager()
			defer torMgr.ReleaseEphemeral(ob.OutboundID)
			if err := torMgr.EnsureOutbound(ob); err != nil {
				res = netprobe.OutboundProbeResult{Status: "error", Error: err.Error()}
			}
		}
		if res.Status == "" {
			binaryPath := ""
			if a.xrayMgr != nil {
				binaryPath = a.xrayMgr.BinaryPath()
			}
			res = outboundtest.Tester{BinaryPath: binaryPath}.Probe(ctx, ob, timeout)
		}
	} else {
		res = netprobe.ProbeOutboundEndpoint(ctx, req.Protocol, req.Endpoint, timeout)
	}
	status := res.Status
	if status == "" {
		if res.Reachable {
			status = "ok"
		} else {
			status = "error"
		}
	}
	latency := res.LatencyMs
	if latency == 0 {
		latency = res.PingMs
	}
	return agenthub.TestOutboundResponsePayload{
		RequestID:   req.RequestID,
		Status:      status,
		LatencyMs:   latency,
		ExitIP:      res.ExitIP,
		CountryCode: res.CountryCode,
		Reachable:   res.Reachable,
		Confirmed:   res.Confirmed,
		PingMs:      res.PingMs,
		Error:       res.Error,
	}
}

func (a *Agent) ApplySyncState(state agenthub.SyncStatePayload) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("sync state panic recovered: %v", rec)
			a.recordError(msg)
			retErr = errors.New(msg)
		}
	}()
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		a.recordError("persist state: " + err.Error())
		return fmt.Errorf("persist state: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(a.dataDir, "state.json"), raw, 0o600); err != nil {
		a.recordError("persist state: " + err.Error())
		return fmt.Errorf("persist state: %w", err)
	}
	if err := a.reconcileEngines(state); err != nil {
		a.recordError(err.Error())
		return err
	}
	enabledInbounds := 0
	for _, inb := range state.Inbounds {
		if inb.Enabled {
			enabledInbounds++
		}
	}
	a.errMu.Lock()
	a.activeInbounds = enabledInbounds
	a.errMu.Unlock()
	return nil
}

func (a *Agent) loadAndApplyPersistedState() error {
	raw, err := os.ReadFile(filepath.Join(a.dataDir, "state.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read persisted state: %w", err)
	}
	var state agenthub.SyncStatePayload
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("parse persisted state: %w", err)
	}
	return a.ApplySyncState(state)
}

func (a *Agent) enqueueSyncState(env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	a.syncOnce.Do(func() {
		a.syncSignal = make(chan struct{}, 1)
		go a.syncStateWorker()
	})
	a.syncMu.Lock()
	if a.syncPending == nil {
		a.syncPending = &syncStateJob{env: env, send: sendEnvelope}
	} else {
		a.syncPending.waiters = append(a.syncPending.waiters, syncStateWaiter{env: a.syncPending.env, send: a.syncPending.send})
		a.syncPending.env = env
		a.syncPending.send = sendEnvelope
	}
	a.syncMu.Unlock()
	select {
	case a.syncSignal <- struct{}{}:
	default:
	}
}

func (a *Agent) syncStateWorker() {
	for range a.syncSignal {
		for {
			a.syncMu.Lock()
			job := a.syncPending
			a.syncPending = nil
			a.syncMu.Unlock()
			if job == nil {
				break
			}
			a.runSyncStateJob(job)
		}
	}
}

func (a *Agent) runSyncStateJob(job *syncStateJob) {
	done := make(chan bool, 1)
	go func() {
		done <- a.handleSyncState(job.env, job.send)
	}()
	timeout := a.syncStateTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	timer := time.NewTimer(timeout)
	var success bool
	select {
	case success = <-done:
		timer.Stop()
	case <-timer.C:
		msg := fmt.Sprintf("sync state reconcile exceeded %s; heartbeat and ping continue, ack still sent only after reconcile completes", timeout)
		log.Printf("node_mix %s", msg)
		a.recordError(msg)
		success = <-done
	}
	for _, waiter := range job.waiters {
		var superseded agenthub.SyncStatePayload
		version := waiter.env.Seq
		if err := json.Unmarshal(waiter.env.Payload, &superseded); err == nil && superseded.Version != 0 {
			version = superseded.Version
		}
		msg := "superseded by newer sync state; latest state applied"
		if !success {
			msg = "superseded by newer sync state; latest state reconcile failed"
		}
		sendSyncAck(waiter.send, version, agenthub.SyncAckPayload{
			Version: version,
			Success: success,
			Message: msg,
		})
	}
}

func (a *Agent) handleSyncState(env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) bool {
	var state agenthub.SyncStatePayload
	if err := json.Unmarshal(env.Payload, &state); err != nil {
		msg := "invalid sync state payload: " + err.Error()
		a.recordError(msg)
		sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
			Version: env.Seq,
			Success: false,
			Message: msg,
		})
		return false
	}
	if mv := strings.TrimSpace(state.MasterVersion); mv != "" {
		if err := atomicWriteFile(filepath.Join(a.dataDir, "master_version"), []byte(mv+"\n"), 0o644); err != nil {
			log.Printf("node_mix master_version persist warning: %v", err)
			a.recordError("persist master_version: " + err.Error())
		}
	}
	applyErr := a.ApplySyncState(state)
	ack := agenthub.SyncAckPayload{
		Version: state.Version,
		Success: applyErr == nil,
	}
	if applyErr != nil {
		ack.Message = fmt.Sprintf("%s active_inbounds=%d", applyErr.Error(), a.ActiveInbounds())
	} else {
		ack.Message = fmt.Sprintf("sync state applied active_inbounds=%d", a.ActiveInbounds())
	}
	sendSyncAck(sendEnvelope, state.Version, ack)
	_ = sendEnvelope(a.heartbeatEnvelope())
	return applyErr == nil
}

func (a *Agent) reconcileTimeout() time.Duration {
	if a.syncStateTimeout > 0 {
		return a.syncStateTimeout
	}
	return 2 * time.Minute
}

func (a *Agent) dispatchSyncTunnels(env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	a.tunnelOnce.Do(func() {
		a.tunnelSignal = make(chan struct{}, 1)
		go a.tunnelDispatchWorker()
	})
	a.tunnelMu.Lock()
	if a.tunnelPending == nil {
		a.tunnelPending = &syncStateJob{env: env, send: sendEnvelope}
	} else {
		a.tunnelPending.waiters = append(a.tunnelPending.waiters, syncStateWaiter{env: a.tunnelPending.env, send: a.tunnelPending.send})
		a.tunnelPending.env = env
		a.tunnelPending.send = sendEnvelope
	}
	a.tunnelMu.Unlock()
	select {
	case a.tunnelSignal <- struct{}{}:
	default:
	}
}

func (a *Agent) tunnelDispatchWorker() {
	for range a.tunnelSignal {
		for {
			a.tunnelMu.Lock()
			job := a.tunnelPending
			a.tunnelPending = nil
			a.tunnelMu.Unlock()
			if job == nil {
				break
			}
			a.handleSyncTunnelsJob(job)
		}
	}
}

func (a *Agent) ackSyncTunnelsJob(job *syncStateJob, version int64, success bool, message string) {
	sendSyncAck(job.send, version, agenthub.SyncAckPayload{
		Version: version,
		Success: success,
		Message: message,
	})
	for _, waiter := range job.waiters {
		var superseded agenthub.SyncTunnelsPayload
		waiterVersion := waiter.env.Seq
		if err := json.Unmarshal(waiter.env.Payload, &superseded); err == nil && superseded.Version != 0 {
			waiterVersion = superseded.Version
		}
		waiterMessage := "superseded by newer sync tunnels; latest tunnels applied"
		if !success {
			waiterMessage = "superseded by newer sync tunnels; latest tunnel reconcile failed: " + message
		}
		sendSyncAck(waiter.send, waiterVersion, agenthub.SyncAckPayload{
			Version: waiterVersion,
			Success: success,
			Message: waiterMessage,
		})
	}
}

func (a *Agent) handleSyncTunnels(env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	a.handleSyncTunnelsJob(&syncStateJob{env: env, send: sendEnvelope})
}

func (a *Agent) handleSyncTunnelsJob(job *syncStateJob) {
	env := job.env
	sendEnvelope := job.send
	var tunState agenthub.SyncTunnelsPayload
	if err := json.Unmarshal(env.Payload, &tunState); err != nil {
		msg := "invalid sync tunnels payload: " + err.Error()
		a.recordError(msg)
		a.ackSyncTunnelsJob(job, env.Seq, false, msg)
		return
	}
	if err := a.persistTunnelState(tunState); err != nil {
		msg := "persist tunnel state: " + err.Error()
		a.recordError(msg)
		a.ackSyncTunnelsJob(job, tunState.Version, false, msg)
		return
	}
	done := make(chan struct{})
	var doneOnce sync.Once
	finish := func() { doneOnce.Do(func() { close(done) }) }
	timeout := a.reconcileTimeout()
	go func() {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			msg := fmt.Sprintf("tunnel reconcile exceeded %s; heartbeat and ping continue, ack still sent only after reconcile completes", timeout)
			log.Printf("node_mix %s", msg)
			a.recordError(msg)
		}
	}()
	a.enqueueTunnelReconcile(tunState.Tunnels, func(applyErr error) {
		finish()
		if applyErr != nil {
			a.recordError("tunnel: " + applyErr.Error())
			a.ackSyncTunnelsJob(job, tunState.Version, false, fmt.Sprintf("tunnel reconcile failed: %s active_tunnels=%d", applyErr.Error(), a.activeTunnelCount()))
		} else {
			a.ackSyncTunnelsJob(job, tunState.Version, true, fmt.Sprintf("tunnel reconcile complete active_tunnels=%d", a.activeTunnelCount()))
		}
		_ = sendEnvelope(a.heartbeatEnvelope())
	})
}

func (a *Agent) restartXray() {
	if a.restartXrayFn != nil {
		a.restartXrayFn()
		return
	}
	a.xrayMgr.ForceRestart()
}

func (a *Agent) restartTunnels() error {
	if a.restartTunnelsFn != nil {
		return a.restartTunnelsFn()
	}
	a.tunnelMgr.StopAll()
	return a.tunnelMgr.LoadPersistedState()
}

func (a *Agent) handleRestartEngine(env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	ackSent := false
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("restart engine panic recovered: %v", rec)
			a.recordError(msg)
			if !ackSent {
				sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
					Version: env.Seq,
					Success: false,
					Message: msg,
				})
			}
		}
	}()
	engine, err := agenthub.ParseRestartEnginePayload(env.Payload)
	if err != nil {
		a.recordError(err.Error())
		sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
			Version: env.Seq,
			Success: false,
			Message: err.Error(),
		})
		return
	}
	if engine == "agent" {
		sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
			Version: env.Seq,
			Success: true,
			Message: "agent restarting",
		})
		ackSent = true
		if a.restartDelay > 0 {
			time.Sleep(a.restartDelay)
		}
		a.Stop()
		if a.exitFn != nil {
			a.exitFn(0)
		}
		return
	}
	var errs []string
	if engine == "all" || engine == "xray" {
		a.restartXray()
	}
	if engine == "all" || engine == "tunnels" {
		if err := a.restartTunnels(); err != nil {
			errs = append(errs, "tunnel restart: "+err.Error())
		}
	}
	if err := a.loadAndApplyPersistedState(); err != nil {
		errs = append(errs, "reapply persisted state: "+err.Error())
	}
	ack := agenthub.SyncAckPayload{
		Version: env.Seq,
		Success: len(errs) == 0,
	}
	if len(errs) > 0 {
		for _, e := range errs {
			a.recordError(e)
		}
		ack.Message = fmt.Sprintf("%s active_inbounds=%d", strings.Join(errs, "; "), a.ActiveInbounds())
	} else {
		ack.Message = fmt.Sprintf("engine restarted active_inbounds=%d", a.ActiveInbounds())
	}
	sendSyncAck(sendEnvelope, env.Seq, ack)
	ackSent = true
	_ = sendEnvelope(a.heartbeatEnvelope())
}

func (a *Agent) connectAndServe(ctx context.Context) (bool, error) {
	wsURL := fmt.Sprintf("wss://%s:%d/agent/ws", a.cfg.MasterHost, a.cfg.ControlPort)
	dialer := websocket.Dialer{
		TLSClientConfig:  a.tlsConfig,
		HandshakeTimeout: 15 * time.Second,
	}
	ws, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return false, err
	}
	defer ws.Close()
	a.protectControlPlaneRoute(ctx, ws.RemoteAddr())
	if resp != nil {
		if mv := strings.TrimSpace(resp.Header.Get("X-MixGate-Master-Version")); mv != "" {
			if err := atomicWriteFile(filepath.Join(a.dataDir, "master_version"), []byte(mv+"\n"), 0o644); err != nil {
				log.Printf("master_version persist warning: %v", err)
				a.recordError("persist master_version: " + err.Error())
			}
		}
	}

	return true, a.serveWS(ctx, ws)
}

func (a *Agent) serveWS(ctx context.Context, ws *websocket.Conn) error {
	defer ws.Close()
	liveness := a.controlLiveness()
	refreshReadDeadline := agenthub.InstallControlLiveness(ws, liveness)

	var writeMu sync.Mutex
	sendEnvelope := func(env agenthub.Envelope) error {
		writeMu.Lock()
		_ = ws.SetWriteDeadline(time.Now().Add(liveness.WriteTimeout))
		err := ws.WriteJSON(env)
		writeMu.Unlock()
		if err != nil {
			log.Printf("node_mix control write failed, closing dead connection for reconnect: %v", err)
			_ = ws.Close()
		}
		return err
	}

	hbStop := make(chan struct{})
	defer close(hbStop)

	go agenthub.RunControlPingLoop(hbStop, ws, liveness, func(err error) {
		log.Printf("node_mix control ping write failed, closing dead connection for reconnect: %v", err)
		_ = ws.Close()
	})
	go func() {
		select {
		case <-ctx.Done():
			_ = ws.Close()
		case <-hbStop:
		}
	}()
	go func() {
		ticker := time.NewTicker(a.heartbeatPeriod())
		defer ticker.Stop()
		if err := sendEnvelope(a.heartbeatEnvelope()); err != nil {
			return
		}
		for {
			select {
			case <-hbStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := sendEnvelope(a.heartbeatEnvelope()); err != nil {
					return
				}
			}
		}
	}()

	for {
		var env agenthub.Envelope
		if err := ws.ReadJSON(&env); err != nil {
			return err
		}
		refreshReadDeadline()
		if !agenthub.IsAllowedMessageType(env.Type) {
			continue
		}
		if env.Type == agenthub.TypeHeartbeatAck {
			var ack agenthub.HeartbeatAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				a.heartbeatTracker.Ack(ack.HeartbeatID)
			}
		} else if env.Type == agenthub.TypeSyncState {
			a.enqueueSyncState(env, sendEnvelope)
		} else if env.Type == agenthub.TypeProbeReality {
			var probeReq agenthub.ProbeRealityRequestPayload
			if err := json.Unmarshal(env.Payload, &probeReq); err != nil {
				continue
			}
			go func(req agenthub.ProbeRealityRequestPayload) {
				timeout := 3 * time.Second
				if req.TimeoutMs > 0 {
					timeout = time.Duration(req.TimeoutMs) * time.Millisecond
				}
				results := netprobe.ProbeRealityTargets(ctx, req.Targets, netprobe.ProbeOptions{
					Xver:    req.Xver,
					Timeout: timeout,
				})
				respRaw, _ := json.Marshal(agenthub.ProbeRealityResponsePayload{
					RequestID: req.RequestID,
					Results:   results,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeProbeRealityResult,
					Payload: respRaw,
				})
			}(probeReq)
		} else if env.Type == agenthub.TypeSyncTunnels {
			a.dispatchSyncTunnels(env, sendEnvelope)
		} else if env.Type == agenthub.TypeInstallEngine {
			var instReq agenthub.InstallEngineRequestPayload
			if err := json.Unmarshal(env.Payload, &instReq); err != nil {
				continue
			}
			go func(req agenthub.InstallEngineRequestPayload) {
				info, err := a.tunnelMgr.InstallEngineWithRelay(ctx, req.Engine, req.Version, req.MasterArtifactURL)
				resp := agenthub.InstallEngineResponsePayload{
					RequestID: req.RequestID,
					Engine:    req.Engine,
					Installed: info.Installed,
					Version:   info.Version,
					Path:      info.Path,
				}
				if err != nil {
					resp.Error = err.Error()
					a.recordError("engine install " + req.Engine + ": " + err.Error())
				}
				respRaw, _ := json.Marshal(resp)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeInstallEngineResult,
					Payload: respRaw,
				})
				_ = sendEnvelope(a.heartbeatEnvelope())
			}(instReq)
		} else if env.Type == agenthub.TypeProbeNetwork {
			var netReq agenthub.ProbeNetworkRequestPayload
			if err := json.Unmarshal(env.Payload, &netReq); err != nil {
				continue
			}
			go func(req agenthub.ProbeNetworkRequestPayload) {
				res := netprobe.ProbeNetwork(ctx, req.Request)
				respRaw, _ := json.Marshal(agenthub.ProbeNetworkResponsePayload{
					RequestID: req.RequestID,
					Result:    res,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeProbeNetworkResult,
					Payload: respRaw,
				})
			}(netReq)
		} else if env.Type == agenthub.TypeTestOutbound {
			var testReq agenthub.TestOutboundRequestPayload
			if err := json.Unmarshal(env.Payload, &testReq); err != nil {
				continue
			}
			go func(req agenthub.TestOutboundRequestPayload) {
				respRaw, _ := json.Marshal(a.handleTestOutbound(ctx, req))
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeTestOutboundResult,
					Payload: respRaw,
				})
			}(testReq)
		} else if env.Type == agenthub.TypeSelfUpdate {
			var upReq agenthub.SelfUpdatePayload
			if err := json.Unmarshal(env.Payload, &upReq); err != nil {
				continue
			}
			go a.handleSelfUpdate(ctx, upReq, sendEnvelope)
		} else if env.Type == agenthub.TypeRestartEngine {
			go a.handleRestartEngine(env, sendEnvelope)
		} else if env.Type == agenthub.TypeSetXrayVersion {
			var xrayReq agenthub.SetXrayVersionPayload
			if err := json.Unmarshal(env.Payload, &xrayReq); err != nil {
				continue
			}
			go func(seq int64, targetVer, masterArtifactURL string) {
				verCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				defer cancel()
				installedVer, err := a.xrayMgr.InstallVersionWithRelay(verCtx, targetVer, masterArtifactURL)
				ack := agenthub.SyncAckPayload{
					Version: seq,
					Success: err == nil,
				}
				if err != nil {
					ack.Message = "set xray version failed: " + err.Error()
					a.recordError(ack.Message)
				} else if applyErr := a.loadAndApplyPersistedState(); applyErr != nil {
					ack.Success = false
					ack.Message = "xray updated to " + installedVer + " but reapply persisted state failed: " + applyErr.Error()
					a.recordError(ack.Message)
				} else {
					ack.Message = "xray updated to " + installedVer
				}
				ackRaw, _ := json.Marshal(ack)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeSyncAck,
					Seq:     seq,
					Payload: ackRaw,
				})
				_ = sendEnvelope(a.heartbeatEnvelope())
			}(env.Seq, xrayReq.Version, xrayReq.MasterArtifactURL)
		} else if env.Type == agenthub.TypeQueryXrayConfig {
			var cfgReq agenthub.QueryXrayConfigRequestPayload
			if err := json.Unmarshal(env.Payload, &cfgReq); err != nil || cfgReq.RequestID == "" {
				continue
			}
			go func(reqID string) {
				st := a.xrayMgr.Status()
				rawCfg := a.xrayMgr.ActiveConfigRaw()
				resp := agenthub.QueryXrayConfigResponsePayload{
					RequestID:   reqID,
					XrayRunning: st.Running,
					XrayVersion: a.xrayMgr.BinaryVersion(),
					ConfigJSON:  string(rawCfg),
				}
				respRaw, _ := json.Marshal(resp)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeQueryXrayConfigRes,
					Payload: respRaw,
				})
			}(cfgReq.RequestID)
		} else if env.Type == agenthub.TypeQueryXrayMetrics {
			var metReq agenthub.QueryXrayMetricsRequestPayload
			if err := json.Unmarshal(env.Payload, &metReq); err != nil || metReq.RequestID == "" {
				continue
			}
			go func(reqID string) {
				snap, _ := a.xrayMgr.CollectEngineMetrics()
				resp := agenthub.QueryXrayMetricsResponsePayload{
					RequestID: reqID,
					Snapshot:  snap,
				}
				respRaw, _ := json.Marshal(resp)
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeQueryXrayMetricsRes,
					Payload: respRaw,
				})
			}(metReq.RequestID)
		}
	}
}

func (a *Agent) handleSelfUpdate(ctx context.Context, req agenthub.SelfUpdatePayload, sendEnvelope func(agenthub.Envelope) error) {
	a.updateMu.Lock()
	if a.updating {
		a.updateMu.Unlock()
		return
	}
	a.updating = true
	a.updateMu.Unlock()
	defer func() {
		a.updateMu.Lock()
		a.updating = false
		a.updateMu.Unlock()
	}()

	reportStatus := func(status, msg string) {
		payload := agenthub.UpdateStatusPayload{
			Status:        status,
			TargetVersion: req.TargetVersion,
			Message:       msg,
			UpdatedAtUnix: time.Now().UTC().Unix(),
		}
		a.updateMu.Lock()
		a.updateStatus = &payload
		a.updateMu.Unlock()
		raw, _ := json.Marshal(payload)
		_ = sendEnvelope(agenthub.Envelope{
			Type:    agenthub.TypeUpdateStatus,
			Payload: raw,
		})
	}

	masterArtifactURL := a.resolveMasterArtifactURL("node_mix", req.TargetVersion, req.MasterArtifactURL)
	var masterClient *http.Client
	if masterArtifactURL != "" && a.tlsConfig != nil {
		masterClient = selfupdate.NewStreamingHTTPClient(a.tlsConfig)
	}

	err := selfupdate.ApplyUpdate(ctx, selfupdate.UpdateOptions{
		BinaryName:        "node_mix",
		TargetVersion:     req.TargetVersion,
		ExpectedSHA256:    req.ExpectedSHA256,
		MenuScriptPath:    "/usr/local/bin/node_mix",
		ReleaseBaseURL:    a.releaseBaseURL,
		MasterArtifactURL: masterArtifactURL,
		MasterHTTPClient:  masterClient,
		OnStatus:          reportStatus,
		VerifyInstalled:   selfupdate.VerifyVersionOutput(req.TargetVersion),
	})
	if err != nil {
		a.recordError("self-update: " + err.Error())
		return
	}
	time.Sleep(250 * time.Millisecond)
	a.Stop()
	if a.exitFn != nil {
		a.exitFn(0)
	}
}

func (a *Agent) resolveMasterArtifactURL(binaryName, targetVersion, providedPath string) string {
	p := strings.TrimSpace(providedPath)
	if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
		return p
	}
	if a.cfg == nil || strings.TrimSpace(a.cfg.MasterHost) == "" || a.cfg.ControlPort <= 0 {
		return ""
	}
	base := fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(a.cfg.MasterHost), fmt.Sprintf("%d", a.cfg.ControlPort)))
	if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return base + p
	}
	mappedArch, err := selfupdate.MapArch(runtime.GOARCH)
	if err != nil {
		mappedArch = "amd64"
	}
	return fmt.Sprintf("%s/agent/artifacts/%s/%s/%s", base, binaryName, strings.TrimSpace(targetVersion), mappedArch)
}

func (a *Agent) buildHeartbeatEnvelope() agenthub.Envelope {
	snap := a.telemetry.Sample()
	wgStats, flaps := a.wgMgr.CollectStats()
	xrayStats := a.xrayMgr.CollectStats()
	mtStats := a.mtMgr.CollectStats()
	allStats := append(append(wgStats, xrayStats...), mtStats...)

	activeConns := a.mtMgr.ActiveConnections()
	onlineClients := make(map[int64]struct{})
	for _, s := range allStats {
		if s.Online {
			if s.ClientID > 0 {
				onlineClients[s.ClientID] = struct{}{}
			} else {
				activeConns++
			}
		}
	}
	activeConns += len(onlineClients)

	xraySt := a.xrayMgr.Status()
	xrayVer := a.xrayMgr.BinaryVersion()
	xrayMetricsSnap, xrayInbStats := a.xrayMgr.CollectEngineMetrics()
	wgSt := a.wgMgr.Status()
	var torSt tor.Status
	if a.torMgr != nil {
		torSt = a.torMgr.Status()
	}
	a.errMu.Lock()
	activeInbounds := a.activeInbounds
	a.errMu.Unlock()

	a.updateMu.Lock()
	var upSt *agenthub.UpdateStatusPayload
	if a.updateStatus != nil {
		cp := *a.updateStatus
		upSt = &cp
	}
	a.updateMu.Unlock()

	xrayUptime := xraySt.UptimeSec
	if xrayMetricsSnap.Core.UptimeSec > xrayUptime {
		xrayUptime = xrayMetricsSnap.Core.UptimeSec
	}

	hb := agenthub.HeartbeatPayload{
		HeartbeatID:       agenthub.NewHeartbeatID(),
		AgentVersion:      AgentVersion,
		AgentArch:         runtime.GOARCH,
		CPUUsage:          snap.CPUUsage,
		CPUCores:          snap.CPUCores,
		CPUThreads:        snap.CPUThreads,
		CPUGHz:            snap.CPUGHz,
		RAMUsage:          snap.RAMUsage,
		RAMUsedBytes:      snap.RAMUsedBytes,
		RAMTotalBytes:     snap.RAMTotalBytes,
		SwapUsage:         snap.SwapUsage,
		SwapUsedBytes:     snap.SwapUsedBytes,
		SwapTotalBytes:    snap.SwapTotalBytes,
		DiskUsage:         snap.DiskUsage,
		DiskUsedBytes:     snap.DiskUsedBytes,
		DiskTotalBytes:    snap.DiskTotalBytes,
		DiskFreeBytes:     snap.DiskFreeBytes,
		OSUptimeSec:       snap.UptimeSec,
		XrayUptimeSec:     xrayUptime,
		NetRxRate:         snap.NetRxRate,
		NetTxRate:         snap.NetTxRate,
		ActiveConnections: activeConns,
		TCPConnections:    snap.TCPConnections,
		UDPConnections:    snap.UDPConnections,
		EngineStatus: models.NodeEngineStatus{
			XrayRunning:    xraySt.Running,
			XrayVersion:    xrayVer,
			XrayError:      xraySt.LastError,
			XrayInbounds:   xraySt.ActiveInbounds,
			XrayUptimeSec:  xrayUptime,
			WGRunning:      wgSt.Running,
			WGInterfaces:   wgSt.Interfaces,
			WGPeers:        wgSt.Peers,
			WGError:        wgSt.LastError,
			MTProtoRunning: a.mtMgr.IsRunning(),
			MTProtoError:   a.mtMgr.LastError(),
			TorRunning:     torSt.Running,
			TorSocksPort:   torSt.SocksPort,
			TorError:       torSt.Error,
			TorInstances:   torSt.Instances,
			TorDesired:     torSt.Desired,
			TorQueued:      torSt.Queued,
			TorCapacity:    torSt.Capacity,
			ActiveInbounds: activeInbounds,
			UptimeSec:      snap.UptimeSec,
			OSUptimeSec:    snap.UptimeSec,
			CPUCores:       snap.CPUCores,
			CPUThreads:     snap.CPUThreads,
			CPUGHz:         snap.CPUGHz,
			RAMUsedBytes:   snap.RAMUsedBytes,
			RAMTotalBytes:  snap.RAMTotalBytes,
			SwapUsedBytes:  snap.SwapUsedBytes,
			SwapTotalBytes: snap.SwapTotalBytes,
			SwapPercent:    snap.SwapUsage,
			DiskUsedBytes:  snap.DiskUsedBytes,
			DiskTotalBytes: snap.DiskTotalBytes,
			DiskFreeBytes:  snap.DiskFreeBytes,
			TunnelEngines:  a.tunnelMgr.DetectEngines(),
		},
		UpdateStatus:   upSt,
		PeerStats:      allStats,
		InboundStats:   xrayInbStats,
		XrayMetrics:    &xrayMetricsSnap,
		TunnelStats:    a.tunnelMgr.CollectTelemetry(),
		FlappingEvents: flaps,
		Errors:         a.drainErrors(),
		TorRunning:     torSt.Running,
		TorError:       torSt.Error,
	}
	raw, _ := json.Marshal(hb)
	return agenthub.Envelope{
		Type:    agenthub.TypeHeartbeatTelemetry,
		Payload: raw,
	}
}

func (a *Agent) recordError(msg string) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	a.recentErrs = append(a.recentErrs, msg)
	if len(a.recentErrs) > 20 {
		a.recentErrs = a.recentErrs[len(a.recentErrs)-20:]
	}
}

func (a *Agent) drainErrors() []string {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	out := make([]string, len(a.recentErrs))
	copy(out, a.recentErrs)
	a.recentErrs = nil
	return out
}
