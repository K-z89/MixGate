package external

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type StatsSink interface {
	SetRxTx(rx, tx int64)
	SetActiveConns(n int64)
	SetError(msg string)
}

type LinkErrorSink interface {
	SetLinkError(inboundID int64, msg string)
}

type ProcessRunner struct {
	cfg        agenthub.SyncTunnelItem
	dataDir    string
	enginesDir string
	sink       StatsSink

	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	httpClient *http.Client

	binPath        string
	configPath     string
	statsPort      int
	allocatedPorts []int
	ppShim     *ProxyProtoShim
	ppShims    []*ProxyProtoShim
	dupShim    *DupShim
	muxShim    *UDPMuxShim

	mu          sync.RWMutex
	running     bool
	lastLog     string
	startErr    string
	activeCmd   *exec.Cmd
	restartCnt  atomic.Int64
	lastRxBytes atomic.Int64
	lastTxBytes atomic.Int64
	lastConns   atomic.Int64
}

func StartProcessRunner(parent context.Context, dataDir, enginesDir string, cfg agenthub.SyncTunnelItem, sink StatsSink) (*ProcessRunner, error) {
	return StartProcessRunnerWithOptions(parent, dataDir, enginesDir, cfg, sink, nil)
}

func StartProcessRunnerWithOptions(parent context.Context, dataDir, enginesDir string, cfg agenthub.SyncTunnelItem, sink StatsSink, installOpts *InstallOptions) (*ProcessRunner, error) {
	ctx, cancel := context.WithCancel(parent)
	r := &ProcessRunner{
		cfg:        cfg,
		dataDir:    dataDir,
		enginesDir: ResolveEnginesDir(enginesDir),
		sink:       sink,
		ctx:        ctx,
		cancel:     cancel,
		httpClient: &http.Client{Timeout: 2 * time.Second},
	}

	if strings.EqualFold(cfg.Engine, "udp2raw") {
		if pErr := CheckUDP2RawPreflight(); pErr != nil {
			cancel()
			return nil, pErr
		}
	}
	binPath, err := EnsureEngineBinary(ctx, r.enginesDir, cfg.Engine, installOpts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("ensure %s binary: %w", cfg.Engine, err)
	}
	r.binPath = binPath

	cfgDir := filepath.Join(dataDir, "engines", "configs")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		cancel()
		return nil, err
	}
	certsDir := filepath.Join(dataDir, "engines", "certs")

	var cfgContent string
	var ext string
	switch strings.ToLower(cfg.Engine) {
	case "backhaul":
		ext = "toml"
		if cfg.Role == "iran" {
			r.statsPort = allocateEphemeralLoopbackPort()
		}
		certPath := cfg.TLSCertPath
		keyPath := cfg.TLSKeyPath
		if cfg.Role == "iran" && (cfg.Mode == "wss" || cfg.Mode == "wssmux") && (certPath == "" || keyPath == "") {
			cPath, kPath, cErr := EnsureSelfSignedPEM(certsDir, fmt.Sprintf("backhaul_%d", cfg.TunnelID), cfg.SNI)
			if cErr != nil {
				cancel()
				return nil, cErr
			}
			certPath, keyPath = cPath, kPath
		}
		cfgContent, err = GenerateBackhaulTOML(cfg, r.statsPort, certPath, keyPath)
	case "rathole":
		ext = "toml"
		certPath := cfg.TLSCertPath
		keyPath := cfg.TLSKeyPath
		if cfg.Mode == "tls" && certPath == "" {
			cPath, kPath, cErr := EnsureSelfSignedPEM(certsDir, fmt.Sprintf("rathole_%d", cfg.TunnelID), cfg.SNI)
			if cErr != nil {
				cancel()
				return nil, cErr
			}
			certPath, keyPath = cPath, kPath
		}
		tcpBindOverrides := make(map[int]string)
		carryTCP := cfg.CarryTCP || (!cfg.CarryTCP && !cfg.CarryUDP)
		if cfg.Role == "iran" && cfg.SendProxyProtocol && carryTCP {
			for _, fwd := range cfg.EffectiveForwards() {
				internalPort := allocateEphemeralLoopbackPort()
				if internalPort <= 0 {
					r.stopShims()
					cancel()
					return nil, fmt.Errorf("allocate rathole proxyproto internal port failed")
				}
				r.allocatedPorts = append(r.allocatedPorts, internalPort)
				bindOverride := fmt.Sprintf("127.0.0.1:%d", internalPort)
				shim, sErr := StartProxyProtoShim(ctx, fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort), bindOverride, cfg.ProxyProtocolVersion)
				if sErr != nil {
					if sink, ok := r.sink.(LinkErrorSink); ok && len(cfg.EffectiveForwards()) > 1 {
						sink.SetLinkError(fwd.InboundID, sErr.Error())
						continue
					}
					r.stopShims()
					cancel()
					return nil, sErr
				}
				tcpBindOverrides[fwd.ListenPort] = bindOverride
				r.ppShims = append(r.ppShims, shim)
				if r.ppShim == nil {
					r.ppShim = shim
				}
			}
		}
		cfgContent, err = GenerateRatholeTOMLWithBindAddrs(cfg, certPath, keyPath, tcpBindOverrides)
	case "gost":
		ext = "yaml"
		r.statsPort = allocateEphemeralLoopbackPort()
		cfgContent, err = GenerateGOSTYAML(cfg, r.statsPort)
	case "udp2raw":
		ext = "conf"
		localPort := cfg.ListenPort
		remotePort := cfg.TargetPort
		if cfg.IsMultiForward() {
			if cfg.Role == "iran" {
				internalPort := allocateEphemeralUDPPort()
				if internalPort <= 0 {
					cancel()
					return nil, fmt.Errorf("allocate udp2raw mux carrier port failed")
				}
				mux, mErr := StartUDPMuxIran(ctx, cfg, internalPort)
				if mErr != nil {
					cancel()
					return nil, mErr
				}
				r.muxShim = mux
				localPort = internalPort
				if sink, ok := r.sink.(LinkErrorSink); ok {
					for inboundID, msg := range mux.LinkErrors() {
						sink.SetLinkError(inboundID, msg)
					}
				}
			} else {
				mux, mErr := StartUDPMuxForeign(ctx, cfg)
				if mErr != nil {
					cancel()
					return nil, mErr
				}
				r.muxShim = mux
				remotePort = mux.EntryPort()
			}
		} else if cfg.GamingStability {
			factor := NormalizeDupFactor(true, cfg.GamingDupFactor)
			if cfg.Role == "iran" {
				internalPort := allocateEphemeralUDPPort()
				if internalPort <= 0 {
					cancel()
					return nil, fmt.Errorf("allocate udp2raw gaming stability internal port failed")
				}
				peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: internalPort}
				shim, sErr := StartDupShim(ctx, fmt.Sprintf("0.0.0.0:%d", cfg.ListenPort), peer, factor, true)
				if sErr != nil {
					cancel()
					return nil, sErr
				}
				r.dupShim = shim
				localPort = internalPort
			} else {
				targetHost := cfg.TargetHost
				if targetHost == "" || targetHost == "0.0.0.0" || targetHost == "::" {
					targetHost = "127.0.0.1"
				}
				targetAddr, rErr := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, fmt.Sprintf("%d", cfg.TargetPort)))
				if rErr != nil {
					cancel()
					return nil, fmt.Errorf("resolve udp2raw gaming stability target: %w", rErr)
				}
				shim, sErr := StartDupShim(ctx, "127.0.0.1:0", targetAddr, factor, false)
				if sErr != nil {
					cancel()
					return nil, sErr
				}
				r.dupShim = shim
				remotePort = shim.EntryPort()
			}
		}
		cfgContent, err = GenerateUDP2RawConf(cfg, localPort, remotePort)
	default:
		cancel()
		return nil, fmt.Errorf("unsupported external engine: %s", cfg.Engine)
	}
	if err != nil {
		r.stopShims()
		cancel()
		return nil, err
	}

	r.configPath = filepath.Join(cfgDir, fmt.Sprintf("%s_%d_%s_%d.%s", cfg.Engine, cfg.TunnelID, cfg.Role, time.Now().UnixNano(), ext))
	if err := os.WriteFile(r.configPath, []byte(cfgContent), 0o600); err != nil {
		r.stopShims()
		cancel()
		return nil, err
	}

	r.wg.Add(1)
	go r.superviseLoop()

	if r.statsPort > 0 || r.dupShim != nil || r.muxShim != nil {
		r.wg.Add(1)
		go r.scrapeStatsLoop()
	}

	return r, nil
}

func (r *ProcessRunner) stopShims() {
	seen := make(map[*ProxyProtoShim]bool)
	for _, shim := range r.ppShims {
		if shim != nil && !seen[shim] {
			seen[shim] = true
			shim.Stop()
		}
	}
	if r.ppShim != nil && !seen[r.ppShim] {
		r.ppShim.Stop()
	}
	if r.dupShim != nil {
		r.dupShim.Stop()
	}
	if r.muxShim != nil {
		r.muxShim.Stop()
	}
}

func (r *ProcessRunner) Stop() {
	r.cancel()
	releaseStatsPort(r.statsPort)
	for _, p := range r.allocatedPorts {
		releaseStatsPort(p)
	}
	r.stopShims()
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		r.mu.RLock()
		cmd := r.activeCmd
		r.mu.RUnlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	if r.configPath != "" {
		_ = os.Remove(r.configPath)
	}
}

func (r *ProcessRunner) superviseLoop() {
	defer r.wg.Done()
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("%s supervisor panic recovered: %v", r.cfg.Engine, rec)
			r.setRunState(false, msg)
			if r.sink != nil {
				r.sink.SetError(msg)
			}
		}
	}()
	backoff := 1 * time.Second
	for {
		if r.ctx.Err() != nil {
			return
		}
		cmd := r.buildCommand()
		stdoutPipe, _ := cmd.StdoutPipe()
		stderrPipe, _ := cmd.StderrPipe()

		if err := cmd.Start(); err != nil {
			msg := fmt.Sprintf("%s start failed: %v", r.cfg.Engine, err)
			r.setRunState(false, msg)
			if r.sink != nil {
				r.sink.SetError(msg)
			}
			if !sleepContext(r.ctx, backoff) {
				return
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}

		r.mu.Lock()
		r.activeCmd = cmd
		r.mu.Unlock()

		r.setRunState(true, "")
		if r.sink != nil {
			r.sink.SetError("")
		}
		startedAt := time.Now()

		var logWG sync.WaitGroup
		capturePipe := func(pipe io.ReadCloser) {
			if pipe == nil {
				return
			}
			logWG.Add(1)
			go func() {
				defer logWG.Done()
				defer func() {
					_ = recover()
				}()
				consumeLogPipe(pipe, r.recordLogLine)
			}()
		}
		capturePipe(stdoutPipe)
		capturePipe(stderrPipe)

		waitErr := cmd.Wait()
		logWG.Wait()
		r.mu.Lock()
		if r.activeCmd == cmd {
			r.activeCmd = nil
		}
		r.mu.Unlock()
		r.setRunState(false, "")

		if r.ctx.Err() != nil {
			return
		}
		if time.Since(startedAt) > 30*time.Second {
			backoff = 1 * time.Second
		}
		r.restartCnt.Add(1)
		tail := r.getLastLog()
		if strings.EqualFold(r.cfg.Engine, "udp2raw") && tail != "" {
			tail = ClassifyUDP2RawError(tail)
		}
		errMsg := fmt.Sprintf("%s exited unexpectedly", r.cfg.Engine)
		if waitErr != nil {
			errMsg = fmt.Sprintf("%s exited: %v", r.cfg.Engine, waitErr)
		}
		if tail != "" {
			errMsg = errMsg + " (" + tail + ")"
		}
		if r.sink != nil {
			r.sink.SetError(errMsg)
		}
		if !sleepContext(r.ctx, backoff) {
			return
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

const maxLogLineBytes = 4096

func consumeLogPipe(pipe io.Reader, record func(string)) {
	reader := bufio.NewReaderSize(pipe, 8192)
	var line []byte
	emit := func() {
		if len(line) == 0 {
			return
		}
		text := strings.TrimSpace(string(line))
		line = line[:0]
		if text != "" && record != nil {
			record(text)
		}
	}
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > 0 {
			segment := chunk
			complete := segment[len(segment)-1] == '\n'
			if complete {
				segment = segment[:len(segment)-1]
			}
			if room := maxLogLineBytes - len(line); room > 0 {
				if len(segment) > room {
					segment = segment[:room]
				}
				line = append(line, segment...)
			}
			if complete {
				emit()
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			emit()
			return
		}
	}
}

func (r *ProcessRunner) buildCommand() *exec.Cmd {
	switch strings.ToLower(r.cfg.Engine) {
	case "backhaul":
		return exec.CommandContext(r.ctx, r.binPath, "-c", r.configPath)
	case "rathole":
		cmd := exec.CommandContext(r.ctx, r.binPath, r.configPath)
		cmd.Env = append(os.Environ(), "RUST_LOG=info")
		return cmd
	case "gost":
		return exec.CommandContext(r.ctx, r.binPath, "-C", r.configPath)
	case "udp2raw":
		return exec.CommandContext(r.ctx, r.binPath, "--conf-file", r.configPath)
	default:
		return exec.CommandContext(r.ctx, r.binPath, r.configPath)
	}
}

func (r *ProcessRunner) setRunState(running bool, errMsg string) {
	r.mu.Lock()
	r.running = running
	if errMsg != "" {
		r.startErr = errMsg
	}
	r.mu.Unlock()
}

func (r *ProcessRunner) recordLogLine(line string) {
	if len(line) > 240 {
		line = line[:240]
	}
	r.mu.Lock()
	r.lastLog = line
	running := r.running
	r.mu.Unlock()
	if r.sink != nil && strings.EqualFold(r.cfg.Engine, "udp2raw") {
		classified := ClassifyUDP2RawError(line)
		if classified != line {
			r.sink.SetError(classified)
			return
		}
	}
	if !running && r.sink != nil {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "refused") || strings.Contains(lower, "timeout") {
			r.sink.SetError(fmt.Sprintf("%s: %s", r.cfg.Engine, line))
		}
	}
}

func (r *ProcessRunner) getLastLog() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastLog
}

func (r *ProcessRunner) IsRunning() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running
}

func (r *ProcessRunner) scrapeStatsLoop() {
	defer r.wg.Done()
	defer func() {
		if rec := recover(); rec != nil && r.sink != nil {
			r.sink.SetError(fmt.Sprintf("%s stats panic recovered: %v", r.cfg.Engine, rec))
		}
	}()
	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.scrapeOnce()
		}
	}
}

func (r *ProcessRunner) scrapeOnce() {
	if !r.IsRunning() || r.sink == nil {
		return
	}
	if r.muxShim != nil {
		rx, tx, sessions := r.muxShim.Stats()
		r.lastRxBytes.Store(rx)
		r.lastTxBytes.Store(tx)
		r.lastConns.Store(int64(sessions))
		r.sink.SetRxTx(rx, tx)
		r.sink.SetActiveConns(int64(sessions))
		if rx > 0 || tx > 0 {
			r.sink.SetError("")
		}
		return
	}
	if r.dupShim != nil {
		rx, tx, sessions := r.dupShim.Stats()
		r.lastRxBytes.Store(rx)
		r.lastTxBytes.Store(tx)
		r.lastConns.Store(int64(sessions))
		r.sink.SetRxTx(rx, tx)
		r.sink.SetActiveConns(int64(sessions))
		if rx > 0 || tx > 0 {
			r.sink.SetError("")
		}
		return
	}
	if r.statsPort <= 0 {
		return
	}
	switch strings.ToLower(r.cfg.Engine) {
	case "gost":
		rx, tx, conns, err := r.scrapeGOSTMetrics()
		if err == nil {
			r.lastRxBytes.Store(rx)
			r.lastTxBytes.Store(tx)
			r.lastConns.Store(conns)
			r.sink.SetRxTx(rx, tx)
			r.sink.SetActiveConns(conns)
			if rx > 0 || tx > 0 || conns > 0 {
				r.sink.SetError("")
			}
		}
	case "backhaul":
		rx, tx, conns, err := r.scrapeBackhaulStats()
		if err == nil {
			r.lastRxBytes.Store(rx)
			r.lastTxBytes.Store(tx)
			r.lastConns.Store(conns)
			r.sink.SetRxTx(rx, tx)
			r.sink.SetActiveConns(conns)
			if rx > 0 || tx > 0 || conns > 0 {
				r.sink.SetError("")
			}
		}
	}
}

func (r *ProcessRunner) scrapeGOSTMetrics() (rx, tx, conns int64, err error) {
	resp, err := r.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", r.statsPort))
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("gost metrics status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return 0, 0, 0, err
	}
	return ParseGOSTPrometheusMetrics(string(body)), ParseGOSTPrometheusOutputMetrics(string(body)), ParseGOSTPrometheusInFlight(string(body)), nil
}

func ParseGOSTPrometheusMetrics(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_transfer_input_bytes_total")
}

func ParseGOSTPrometheusOutputMetrics(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_transfer_output_bytes_total")
}

func ParseGOSTPrometheusInFlight(text string) int64 {
	return sumPrometheusMetric(text, "gost_service_requests_in_flight")
}

func sumPrometheusMetric(text, metricPrefix string) int64 {
	var total int64
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, metricPrefix) {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil && v > 0 && !math.IsInf(v, 0) && !math.IsNaN(v) {
			if v >= float64(math.MaxInt64) {
				return math.MaxInt64
			}
			total += int64(v)
			if total < 0 {
				return math.MaxInt64
			}
		}
	}
	return total
}

func (r *ProcessRunner) scrapeBackhaulStats() (rx, tx, conns int64, err error) {
	resp, err := r.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/stats", r.statsPort))
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("backhaul stats status %d", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return 0, 0, 0, err
	}
	rx = extractInt64Any(payload["rx_bytes"], payload["total_rx"], payload["bytes_received"])
	tx = extractInt64Any(payload["tx_bytes"], payload["total_tx"], payload["bytes_sent"])
	conns = extractInt64Any(payload["active_connections"], payload["connections"], payload["pool_size"])
	return rx, tx, conns, nil
}

func extractInt64Any(vals ...any) int64 {
	for _, v := range vals {
		switch n := v.(type) {
		case float64:
			if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
				return 0
			}
			if n >= float64(math.MaxInt64) {
				return math.MaxInt64
			}
			return int64(n)
		case int64:
			return n
		case int:
			return int64(n)
		}
	}
	return 0
}

func udpPortBound(port int) bool {
	if port <= 0 {
		return false
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return true
	}
	_ = ln.Close()
	return false
}

func (r *ProcessRunner) Probe(ctx context.Context, count int, timeout time.Duration) (latencyMs float64, jitterMs float64, packetLoss float64, err error) {
	if !r.IsRunning() {
		tail := r.getLastLog()
		if tail != "" {
			return 0, 0, 100, fmt.Errorf("%s process not running (%s)", r.cfg.Engine, tail)
		}
		return 0, 0, 100, fmt.Errorf("%s process not running", r.cfg.Engine)
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	if count <= 0 {
		count = 3
	}

	carryTCP := r.cfg.CarryTCP || (!r.cfg.CarryTCP && !r.cfg.CarryUDP)
	if !carryTCP {
		if r.lastRxBytes.Load() > 0 || r.lastTxBytes.Load() > 0 || r.lastConns.Load() > 0 {
			if r.sink != nil {
				r.sink.SetError("")
			}
			return 1.0, 0, 0, nil
		}
		if r.cfg.Role == "iran" {
			bound := 0
			forwards := r.cfg.EffectiveForwards()
			for _, fwd := range forwards {
				if udpPortBound(fwd.ListenPort) {
					bound++
				} else if sink, ok := r.sink.(LinkErrorSink); ok && len(forwards) > 1 {
					sink.SetLinkError(fwd.InboundID, fmt.Sprintf("UDP forward port %d is not bound on Iran yet", fwd.ListenPort))
				}
			}
			if bound == len(forwards) {
				if r.sink != nil {
					r.sink.SetError("")
				}
				return 1.0, 0, 0, nil
			}
			if bound > 0 {
				return 1.0, 0, float64(len(forwards)-bound) / float64(len(forwards)) * 100.0, nil
			}
		}
		msg := fmt.Sprintf("%s UDP forward port %d is not bound on Iran yet (waiting for kharej carrier/bind)", r.cfg.Engine, r.cfg.ListenPort)
		if r.sink != nil {
			r.sink.SetError(msg)
		}
		return 0, 0, 100, fmt.Errorf("%s", msg)
	}

	if r.cfg.ListenPort <= 0 {
		return 0, 0, 100, fmt.Errorf("%s tunnel has no listen_port to probe", r.cfg.Engine)
	}
	forwards := r.cfg.EffectiveForwards()
	target := fmt.Sprintf("127.0.0.1:%d", r.cfg.ListenPort)
	samples := make([]float64, 0, count)
	attempts := 0
	for i := 0; i < count; i++ {
		for _, fwd := range forwards {
			if ctx.Err() != nil {
				break
			}
			attempts++
			start := time.Now()
			d := &net.Dialer{Timeout: timeout}
			c, dErr := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", fwd.ListenPort))
			if dErr == nil {
				_ = c.Close()
				samples = append(samples, float64(time.Since(start).Microseconds())/1000.0)
				if sink, ok := r.sink.(LinkErrorSink); ok && len(forwards) > 1 {
					sink.SetLinkError(fwd.InboundID, "")
				}
			} else if sink, ok := r.sink.(LinkErrorSink); ok && len(forwards) > 1 && r.cfg.Role == "iran" {
				sink.SetLinkError(fwd.InboundID, fmt.Sprintf("TCP forward port %d unreachable: %v", fwd.ListenPort, dErr))
			}
		}
	}
	if attempts > count {
		count = attempts
	}
	if len(samples) == 0 {
		if r.lastRxBytes.Load() > 0 || r.lastTxBytes.Load() > 0 || r.lastConns.Load() > 0 {
			if r.sink != nil {
				r.sink.SetError("")
			}
			return 1.0, 0, 0, nil
		}
		return 0, 0, 100, fmt.Errorf("%s forward port %s unreachable (kharej carrier not bound yet or target down)", r.cfg.Engine, target)
	}
	if r.sink != nil {
		r.sink.SetError("")
	}
	var sum float64
	for _, sample := range samples {
		sum += sample
	}
	avg := sum / float64(len(samples))
	loss := float64(count-len(samples)) / float64(count) * 100.0
	return math.Round(avg*100) / 100, 0, math.Round(loss*100) / 100, nil
}

func (r *ProcessRunner) TestLink(ctx context.Context, timeout time.Duration) (reachable bool, targetOpen bool, latencyMs float64, packetLoss float64, errMsg string, detail string) {
	if !r.IsRunning() {
		msg := fmt.Sprintf("%s process is not running", r.cfg.Engine)
		if tail := r.getLastLog(); tail != "" {
			msg += ": " + tail
		}
		return false, false, 0, 100, msg, msg
	}
	lat, _, loss, err := r.Probe(ctx, 3, timeout)
	if err != nil {
		return false, false, 0, 100, err.Error(), err.Error()
	}
	if strings.EqualFold(r.cfg.Engine, "udp2raw") {
		return true, true, lat, loss, "", fmt.Sprintf("udp2raw FakeTCP client running, UDP listen :%d bound toward kharej %s:%d/TCP; verify the WireGuard handshake in the client to confirm end-to-end reachability", r.cfg.ListenPort, r.cfg.PeerHost, r.cfg.TransportPort)
	}
	return true, true, lat, loss, "", fmt.Sprintf("%s engine (%s) active on :%d (RTT %.1f ms)", r.cfg.Engine, r.cfg.Mode, r.cfg.ListenPort, lat)
}

func allocateEphemeralUDPPort() int {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return 0
	}
	port := ln.LocalAddr().(*net.UDPAddr).Port
	_ = ln.Close()
	return port
}

var statsPortRegistry = struct {
	mu    sync.Mutex
	ports map[int]bool
}{ports: make(map[int]bool)}

func allocateEphemeralLoopbackPort() int {
	for attempt := 0; attempt < 16; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		statsPortRegistry.mu.Lock()
		if !statsPortRegistry.ports[port] {
			statsPortRegistry.ports[port] = true
			statsPortRegistry.mu.Unlock()
			return port
		}
		statsPortRegistry.mu.Unlock()
	}
	return 0
}

func releaseStatsPort(port int) {
	if port <= 0 {
		return
	}
	statsPortRegistry.mu.Lock()
	delete(statsPortRegistry.ports, port)
	statsPortRegistry.mu.Unlock()
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
