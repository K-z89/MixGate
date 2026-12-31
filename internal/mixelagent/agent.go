package mixelagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"mixgate/internal/nodeagent/telemetry"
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

type StatusReport struct {
	Running      bool                        `json:"running"`
	AgentVersion string                      `json:"agent_version"`
	NodeID       int64                       `json:"node_id"`
	NodeUUID     string                      `json:"node_uuid"`
	Connected    bool                        `json:"connected"`
	Tunnels      []tunnelengine.TunnelStatus `json:"tunnels"`
	Timestamp    time.Time                   `json:"timestamp"`
}

type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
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

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("mixel", pki.DefaultRSAKeyBits)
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
	tunnelMgr *tunnelengine.Manager
	telemetry *telemetry.Collector

	mu             sync.RWMutex
	connected      bool
	recentErrs     []string
	statusSrv      *http.Server
	statusPath     string
	updateMu       sync.Mutex
	updating       bool
	updateStatus   *agenthub.UpdateStatusPayload
	releaseBaseURL string
	exitFn         func(int)
	restartDelay   time.Duration

	enqueueTunnelReconcileFn func([]agenthub.SyncTunnelItem, func(error))
	persistTunnelStateFn     func(agenthub.SyncTunnelsPayload) error
	activeTunnelCountFn      func() int
	stopTunnelsFn            func()
	loadTunnelsFn            func() error
	probeNowFn               func(context.Context)
	stopFn                   func()
	heartbeatFn              func() agenthub.Envelope
	heartbeatTracker         agenthub.HeartbeatTracker
	connectFn                func(context.Context) (bool, error)

	liveness               agenthub.ControlLiveness
	heartbeatInterval      time.Duration
	reconnectBase          time.Duration
	reconnectMax           time.Duration
	tunnelReconcileTimeout time.Duration

	tunnelMu      sync.Mutex
	tunnelPending *tunnelDispatchJob
	tunnelSignal  chan struct{}
	tunnelOnce    sync.Once
}

type tunnelDispatchJob struct {
	ctx     context.Context
	env     agenthub.Envelope
	send    func(agenthub.Envelope) error
	waiters []tunnelDispatchWaiter
}

type tunnelDispatchWaiter struct {
	env  agenthub.Envelope
	send func(agenthub.Envelope) error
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

	tunMgr := tunnelengine.NewManager(dataDir)
	if cfg.ControlPort > 0 {
		tunMgr.SetReservedPorts(cfg.ControlPort)
	}
	masterControlBase := ""
	if strings.TrimSpace(cfg.MasterHost) != "" && cfg.ControlPort > 0 {
		masterControlBase = fmt.Sprintf("https://%s", net.JoinHostPort(strings.TrimSpace(cfg.MasterHost), fmt.Sprintf("%d", cfg.ControlPort)))
		tunMgr.SetMasterRelay(masterControlBase, tlsCfg)
	}

	return &Agent{
		dataDir:                dataDir,
		cfg:                    &cfg,
		tlsConfig:              tlsCfg,
		tunnelMgr:              tunMgr,
		telemetry:              telemetry.NewCollector(),
		statusPath:             filepath.Join(dataDir, "mixel.sock"),
		releaseBaseURL:         selfupdate.DefaultReleaseBaseURL,
		exitFn:                 os.Exit,
		restartDelay:           200 * time.Millisecond,
		liveness:               agenthub.DefaultControlLiveness(),
		heartbeatInterval:      10 * time.Second,
		reconnectBase:          2 * time.Second,
		reconnectMax:           10 * time.Second,
		tunnelReconcileTimeout: 2 * time.Minute,
	}, nil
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
	if a.tunnelMgr != nil {
		if err := a.tunnelMgr.LoadPersistedState(); err != nil {
			log.Printf("mixel persisted tunnel state warning: %v", err)
		}
		a.tunnelMgr.StartHealthLoop()
	}
	defer a.Stop()

	if err := a.startStatusSocket(); err != nil {
		log.Printf("mixel status socket warning: %v", err)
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
			log.Printf("mixel control connection closed: %s (reconnecting in %s; running tunnels left untouched)", agenthub.ControlCloseReason(err), backoff)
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
	if a.stopFn != nil {
		a.stopFn()
		return
	}
	if a.statusSrv != nil {
		_ = a.statusSrv.Close()
	}
	if a.statusPath != "" {
		_ = os.Remove(a.statusPath)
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

func (a *Agent) probeNow(ctx context.Context) {
	if a.probeNowFn != nil {
		a.probeNowFn(ctx)
		return
	}
	a.tunnelMgr.ProbeNow(ctx)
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

func (a *Agent) reconcileTimeout() time.Duration {
	if a.tunnelReconcileTimeout > 0 {
		return a.tunnelReconcileTimeout
	}
	return 2 * time.Minute
}

func (a *Agent) dispatchSyncTunnels(ctx context.Context, env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	a.tunnelOnce.Do(func() {
		a.tunnelSignal = make(chan struct{}, 1)
		go a.tunnelDispatchWorker()
	})
	a.tunnelMu.Lock()
	if a.tunnelPending == nil {
		a.tunnelPending = &tunnelDispatchJob{ctx: ctx, env: env, send: sendEnvelope}
	} else {
		a.tunnelPending.waiters = append(a.tunnelPending.waiters, tunnelDispatchWaiter{env: a.tunnelPending.env, send: a.tunnelPending.send})
		a.tunnelPending.ctx = ctx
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

func (a *Agent) ackSyncTunnelsJob(job *tunnelDispatchJob, version int64, success bool, message string) {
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

func (a *Agent) handleSyncTunnels(ctx context.Context, env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
	a.handleSyncTunnelsJob(&tunnelDispatchJob{ctx: ctx, env: env, send: sendEnvelope})
}

func (a *Agent) handleSyncTunnelsJob(job *tunnelDispatchJob) {
	ctx := job.ctx
	env := job.env
	sendEnvelope := job.send
	var tunState agenthub.SyncTunnelsPayload
	if err := json.Unmarshal(env.Payload, &tunState); err != nil {
		msg := "invalid sync tunnels payload: " + err.Error()
		a.recordError(msg)
		a.ackSyncTunnelsJob(job, env.Seq, false, msg)
		return
	}
	if mv := strings.TrimSpace(tunState.MasterVersion); mv != "" {
		if err := atomicWriteFile(filepath.Join(a.dataDir, "master_version"), []byte(mv+"\n"), 0o644); err != nil {
			log.Printf("mixel master_version persist warning: %v", err)
			a.recordError("persist master_version: " + err.Error())
		}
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
			log.Printf("mixel %s", msg)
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
		a.probeNow(ctx)
		_ = sendEnvelope(a.heartbeatEnvelope())
	})
}

func (a *Agent) handleRestartEngine(ctx context.Context, env agenthub.Envelope, sendEnvelope func(agenthub.Envelope) error) {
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
	if engine == "xray" {
		msg := "engine xray is not supported on mixel agent"
		a.recordError(msg)
		sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
			Version: env.Seq,
			Success: false,
			Message: msg,
		})
		return
	}
	if engine == "agent" {
		sendSyncAck(sendEnvelope, env.Seq, agenthub.SyncAckPayload{
			Version: env.Seq,
			Success: true,
			Message: "mixel agent restarting",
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
	if a.stopTunnelsFn != nil {
		a.stopTunnelsFn()
	} else {
		a.tunnelMgr.StopAll()
	}
	var loadErr error
	if a.loadTunnelsFn != nil {
		loadErr = a.loadTunnelsFn()
	} else {
		loadErr = a.tunnelMgr.LoadPersistedState()
	}
	ack := agenthub.SyncAckPayload{
		Version: env.Seq,
		Success: loadErr == nil,
	}
	if loadErr != nil {
		a.recordError("restart tunnel reload: " + loadErr.Error())
		ack.Message = fmt.Sprintf("tunnel engine restart failed: %s active_tunnels=%d", loadErr.Error(), a.activeTunnelCount())
	} else {
		ack.Message = fmt.Sprintf("tunnel engine restarted active_tunnels=%d", a.activeTunnelCount())
	}
	sendSyncAck(sendEnvelope, env.Seq, ack)
	ackSent = true
	if loadErr == nil {
		a.probeNow(ctx)
	}
	_ = sendEnvelope(a.heartbeatEnvelope())
}

func (a *Agent) startStatusSocket() error {
	_ = os.Remove(a.statusPath)
	ln, err := net.Listen("unix", a.statusPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(a.statusPath, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		a.mu.RLock()
		conn := a.connected
		a.mu.RUnlock()
		report := StatusReport{
			Running:      true,
			AgentVersion: AgentVersion,
			NodeID:       a.cfg.NodeID,
			NodeUUID:     a.cfg.NodeUUID,
			Connected:    conn,
			Tunnels:      a.tunnelMgr.Snapshot(),
			Timestamp:    time.Now().UTC(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	})
	a.statusSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = a.statusSrv.Serve(ln)
	}()
	return nil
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

	a.mu.Lock()
	a.connected = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.connected = false
		a.mu.Unlock()
	}()

	var writeMu sync.Mutex
	sendEnvelope := func(env agenthub.Envelope) error {
		writeMu.Lock()
		_ = ws.SetWriteDeadline(time.Now().Add(liveness.WriteTimeout))
		err := ws.WriteJSON(env)
		writeMu.Unlock()
		if err != nil {
			log.Printf("mixel control write failed, closing dead connection for reconnect: %v", err)
			_ = ws.Close()
		}
		return err
	}

	hbStop := make(chan struct{})
	defer close(hbStop)

	go agenthub.RunControlPingLoop(hbStop, ws, liveness, func(err error) {
		log.Printf("mixel control ping write failed, closing dead connection for reconnect: %v", err)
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
		switch env.Type {
		case agenthub.TypeHeartbeatAck:
			var ack agenthub.HeartbeatAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil {
				a.heartbeatTracker.Ack(ack.HeartbeatID)
			}
		case agenthub.TypeSyncTunnels:
			a.dispatchSyncTunnels(ctx, env, sendEnvelope)

		case agenthub.TypeInstallEngine:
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

		case agenthub.TypeTestTunnel:
			var testReq agenthub.TestTunnelRequestPayload
			if err := json.Unmarshal(env.Payload, &testReq); err != nil {
				continue
			}
			go func(req agenthub.TestTunnelRequestPayload) {
				timeout := 4 * time.Second
				if req.TimeoutMs > 0 {
					timeout = time.Duration(req.TimeoutMs) * time.Millisecond
				}
				res := a.tunnelMgr.TestTunnel(ctx, req.TunnelID, timeout)
				respRaw, _ := json.Marshal(agenthub.TestTunnelResponsePayload{
					RequestID:      req.RequestID,
					TunnelID:       req.TunnelID,
					Reachable:      res.Reachable,
					TargetPortOpen: res.TargetPortOpen,
					LatencyMs:      res.LatencyMs,
					JitterMs:       res.JitterMs,
					PacketLoss:     res.PacketLoss,
					Error:          res.Error,
					Detail:         res.Detail,
					RequiredPorts:  res.RequiredPorts,
				})
				_ = sendEnvelope(agenthub.Envelope{
					Type:    agenthub.TypeTestTunnelResult,
					Payload: respRaw,
				})
			}(testReq)

		case agenthub.TypeProbeNetwork:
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

		case agenthub.TypeSelfUpdate:
			var upReq agenthub.SelfUpdatePayload
			if err := json.Unmarshal(env.Payload, &upReq); err != nil {
				continue
			}
			go a.handleSelfUpdate(ctx, upReq, sendEnvelope)

		case agenthub.TypeRestartEngine:
			go a.handleRestartEngine(ctx, env, sendEnvelope)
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

	masterArtifactURL := a.resolveMasterArtifactURL("mixel", req.TargetVersion, req.MasterArtifactURL)
	var masterClient *http.Client
	if masterArtifactURL != "" && a.tlsConfig != nil {
		masterClient = selfupdate.NewStreamingHTTPClient(a.tlsConfig)
	}

	err := selfupdate.ApplyUpdate(ctx, selfupdate.UpdateOptions{
		BinaryName:        "mixel",
		TargetVersion:     req.TargetVersion,
		ExpectedSHA256:    req.ExpectedSHA256,
		MenuScriptPath:    "/usr/local/bin/mixel",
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
	tunStats := a.tunnelMgr.CollectTelemetry()
	a.updateMu.Lock()
	var upSt *agenthub.UpdateStatusPayload
	if a.updateStatus != nil {
		cp := *a.updateStatus
		upSt = &cp
	}
	a.updateMu.Unlock()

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
		NetRxRate:         snap.NetRxRate,
		NetTxRate:         snap.NetTxRate,
		ActiveConnections: a.tunnelMgr.ActiveCount(),
		TCPConnections:    snap.TCPConnections + int(a.tunnelMgr.TotalActiveConns()),
		UDPConnections:    snap.UDPConnections,
		EngineStatus: models.NodeEngineStatus{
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
		UpdateStatus: upSt,
		TunnelStats:  tunStats,
		Errors:       a.drainErrors(),
	}
	raw, _ := json.Marshal(hb)
	return agenthub.Envelope{
		Type:    agenthub.TypeHeartbeatTelemetry,
		Payload: raw,
	}
}

func (a *Agent) recordError(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recentErrs = append(a.recentErrs, msg)
	if len(a.recentErrs) > 20 {
		a.recentErrs = a.recentErrs[len(a.recentErrs)-20:]
	}
}

func (a *Agent) drainErrors() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.recentErrs))
	copy(out, a.recentErrs)
	a.recentErrs = nil
	return out
}

func QueryStatus(dataDir string) (*StatusReport, error) {
	sockPath := filepath.Join(dataDir, "mixel.sock")
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	resp, err := client.Get("http://unix/status")
	if err != nil {
		return nil, fmt.Errorf("connect to mixel daemon socket (%s): %w", sockPath, err)
	}
	defer resp.Body.Close()

	var report StatusReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		return nil, err
	}
	return &report, nil
}

func RunDoctor(dataDir string) []DoctorCheck {
	checks := make([]DoctorCheck, 0, 6)

	cfgRaw, err := os.ReadFile(filepath.Join(dataDir, "agent.json"))
	var cfg Config
	if err != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: err.Error()})
	} else if uerr := json.Unmarshal(cfgRaw, &cfg); uerr != nil {
		checks = append(checks, DoctorCheck{Name: "agent.json", OK: false, Detail: uerr.Error()})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "agent.json",
			OK:     true,
			Detail: fmt.Sprintf("node_id=%d master=%s:%d", cfg.NodeID, cfg.MasterHost, cfg.ControlPort),
		})
	}

	certPEM, cerr := os.ReadFile(filepath.Join(dataDir, "agent.crt"))
	if cerr != nil {
		checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: cerr.Error()})
	} else {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: "invalid PEM"})
		} else if cert, perr := x509.ParseCertificate(block.Bytes); perr != nil {
			checks = append(checks, DoctorCheck{Name: "client_certificate", OK: false, Detail: perr.Error()})
		} else {
			now := time.Now().UTC()
			valid := now.After(cert.NotBefore) && now.Before(cert.NotAfter)
			role := pki.ExtractAgentRole(cert)
			checks = append(checks, DoctorCheck{
				Name:   "client_certificate",
				OK:     valid && role == "mixel",
				Detail: fmt.Sprintf("role=%s expires=%s", role, cert.NotAfter.Format(time.RFC3339)),
			})
		}
	}

	if cfg.MasterHost != "" && cfg.ControlPort > 0 {
		caPEM, caErr := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
		keyPEM, keyErr := os.ReadFile(filepath.Join(dataDir, "agent.key"))
		if caErr == nil && cerr == nil && keyErr == nil {
			tlsCfg, tErr := pki.ClientTLSConfig(caPEM, certPEM, keyPEM, cfg.ServerName)
			if tErr != nil {
				checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: tErr.Error()})
			} else {
				addr := net.JoinHostPort(cfg.MasterHost, fmt.Sprintf("%d", cfg.ControlPort))
				dialer := &net.Dialer{Timeout: 4 * time.Second}
				conn, dErr := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
				if dErr != nil {
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: dErr.Error()})
				} else {
					_ = conn.Close()
					checks = append(checks, DoctorCheck{Name: "master_mtls", OK: true, Detail: "TLS 1.3 mTLS handshake OK -> " + addr})
				}
			}
		} else {
			checks = append(checks, DoctorCheck{Name: "master_mtls", OK: false, Detail: "missing key/cert files"})
		}
	}

	if report, sErr := QueryStatus(dataDir); sErr != nil {
		checks = append(checks, DoctorCheck{Name: "daemon_socket", OK: false, Detail: sErr.Error()})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "daemon_socket",
			OK:     report.Running,
			Detail: fmt.Sprintf("connected=%v active_tunnels=%d", report.Connected, len(report.Tunnels)),
		})
	}

	if runtime.GOOS == "linux" {
		rmem := strings.TrimSpace(readFileText("/proc/sys/net/core/rmem_max"))
		wmem := strings.TrimSpace(readFileText("/proc/sys/net/core/wmem_max"))
		checks = append(checks, DoctorCheck{
			Name:   "kernel_socket_buffers",
			OK:     rmem != "" && wmem != "",
			Detail: fmt.Sprintf("rmem_max=%s wmem_max=%s", rmem, wmem),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "kernel_socket_buffers",
			OK:     true,
			Detail: "non-linux host (" + runtime.GOOS + ")",
		})
	}

	return checks
}

func readFileText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
