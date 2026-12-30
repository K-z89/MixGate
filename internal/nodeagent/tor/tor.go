package tor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/torexit"
)

const MissingBinaryError = "tor binary not installed on node; install tor package (for example: apt install tor) and retry"

type Status struct {
	Running       bool
	Error         string
	MissingBinary bool
	Instances     int
	SocksPort     int
}

type instance struct {
	port        int
	exitCountry string
	refs        map[int64]bool
	cancel      context.CancelFunc
	cmd         *exec.Cmd
	done        chan error
	stderr      *boundedBuffer
	stopping    bool
	exited      bool
	configPath  string
	dataDir     string
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

type Manager struct {
	mu             sync.Mutex
	dataDir        string
	lookPath       func(string) (string, error)
	commandFactory func(ctx context.Context, name string, args ...string) *exec.Cmd
	waitTimeout    time.Duration
	procs          map[int64]*instance
	synced         map[int64]desiredInstance
	lastError      string
	missingBinary  bool
}

func NewManager(dataDir string) *Manager {
	return &Manager{
		dataDir:        dataDir,
		lookPath:       exec.LookPath,
		commandFactory: exec.CommandContext,
		waitTimeout:    5 * time.Second,
		procs:          make(map[int64]*instance),
	}
}

func buildTorConfig(port int, dataDir string, exitCountry string) string {
	lines := []string{
		"SocksPort 127.0.0.1:" + strconv.Itoa(port),
		"DataDirectory " + dataDir,
		"ClientOnly 1",
		"AvoidDiskWrites 1",
		"SafeLogging 1",
		"Log notice stderr",
	}
	if code, ok := torexit.Normalize(exitCountry); ok && code != "" {
		lines = append(lines, "ExitNodes {"+strings.ToLower(code)+"}", "StrictNodes 1")
	}
	return strings.Join(lines, "\n") + "\n"
}

type desiredInstance struct {
	port        int
	exitCountry string
}

func desiredForOutbound(ob agenthub.SyncOutbound) (desiredInstance, error) {
	var cfg struct {
		SocksPort   int    `json:"socksPort"`
		ExitCountry string `json:"exitCountry"`
	}
	if len(ob.Settings) > 0 {
		if err := json.Unmarshal(ob.Settings, &cfg); err != nil {
			return desiredInstance{}, fmt.Errorf("tor outbound %d: invalid tor settings", ob.OutboundID)
		}
	}
	code, ok := torexit.Normalize(cfg.ExitCountry)
	if !ok {
		return desiredInstance{}, fmt.Errorf("tor outbound %d: invalid tor exitCountry", ob.OutboundID)
	}
	return desiredInstance{
		port:        agenthub.TorSocksPort(ob.OutboundID, cfg.SocksPort),
		exitCountry: code,
	}, nil
}

func desiredInstances(outbounds []agenthub.SyncOutbound) (map[int64]desiredInstance, []string) {
	desired := make(map[int64]desiredInstance)
	var errs []string
	for _, ob := range outbounds {
		if !ob.Enabled || !strings.EqualFold(strings.TrimSpace(ob.Protocol), "tor") {
			continue
		}
		want, err := desiredForOutbound(ob)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		desired[ob.OutboundID] = want
	}
	return desired, errs
}

func (m *Manager) Reconcile(outbounds []agenthub.SyncOutbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	desired, errs := desiredInstances(outbounds)
	m.synced = desired
	if err := m.reconcileLocked(desired, true); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		m.lastError = strings.Join(errs, "; ")
		return errors.New(m.lastError)
	}
	return nil
}

func (m *Manager) ReleaseEphemeral(outboundID int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.synced[outboundID]; ok {
		return
	}
	if _, ok := m.procs[outboundID]; ok {
		m.detachLocked(outboundID)
	}
}

func (m *Manager) EnsureOutbound(ob agenthub.SyncOutbound) error {
	if !strings.EqualFold(strings.TrimSpace(ob.Protocol), "tor") {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	want, err := desiredForOutbound(ob)
	if err != nil {
		m.lastError = err.Error()
		return err
	}
	desired := map[int64]desiredInstance{ob.OutboundID: want}
	return m.reconcileLocked(desired, false)
}

func (m *Manager) reconcileLocked(desired map[int64]desiredInstance, prune bool) error {
	if m.procs == nil {
		m.procs = make(map[int64]*instance)
	}
	if prune {
		for id, inst := range m.procs {
			want, ok := desired[id]
			if !ok || want.port != inst.port || want.exitCountry != inst.exitCountry {
				m.detachLocked(id)
			}
		}
	} else {
		for id, want := range desired {
			if inst, ok := m.procs[id]; ok && (inst.port != want.port || inst.exitCountry != want.exitCountry) {
				m.detachLocked(id)
			}
		}
	}
	if len(desired) == 0 {
		if len(m.procs) == 0 {
			m.lastError = ""
			m.missingBinary = false
		}
		return nil
	}
	ids := make([]int64, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	needsStart := false
	for _, id := range ids {
		if inst, ok := m.procs[id]; !ok || inst.exited {
			needsStart = true
			break
		}
	}
	binaryPath := ""
	if needsStart {
		lookPath := m.lookPath
		if lookPath == nil {
			lookPath = exec.LookPath
		}
		resolved, err := lookPath("tor")
		if err != nil || strings.TrimSpace(resolved) == "" {
			m.missingBinary = true
			m.lastError = MissingBinaryError
			return errors.New(MissingBinaryError)
		}
		binaryPath = resolved
		m.missingBinary = false
	}

	var errs []string
	for _, id := range ids {
		want := desired[id]
		if inst, ok := m.procs[id]; ok && !inst.exited && inst.port == want.port && inst.exitCountry == want.exitCountry {
			continue
		}
		if existing := m.instanceForPortLocked(want.port); existing != nil && !existing.exited {
			if existing.exitCountry != want.exitCountry {
				errs = append(errs, fmt.Sprintf("tor outbound %d: socks port %d is already used by a tor outbound with a different exit country", id, want.port))
				continue
			}
			existing.refs[id] = true
			m.procs[id] = existing
			continue
		}
		inst, err := m.startLocked(binaryPath, id, want)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		m.procs[id] = inst
	}
	if len(errs) > 0 {
		m.lastError = strings.Join(errs, "; ")
		return errors.New(m.lastError)
	}
	m.lastError = ""
	m.missingBinary = false
	return nil
}

func (m *Manager) instanceForPortLocked(port int) *instance {
	for _, inst := range m.procs {
		if inst.port == port {
			return inst
		}
	}
	return nil
}

func (m *Manager) startLocked(binaryPath string, outboundID int64, want desiredInstance) (*instance, error) {
	baseDir := filepath.Join(m.dataDir, "tor", strconv.FormatInt(outboundID, 10))
	dataDir := filepath.Join(baseDir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("tor outbound %d: create data directory: %w", outboundID, err)
	}
	configPath := filepath.Join(baseDir, "torrc")
	if err := os.WriteFile(configPath, []byte(buildTorConfig(want.port, dataDir, want.exitCountry)), 0o600); err != nil {
		return nil, fmt.Errorf("tor outbound %d: write config: %w", outboundID, err)
	}
	_ = os.Chmod(configPath, 0o600)

	factory := m.commandFactory
	if factory == nil {
		factory = exec.CommandContext
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := factory(ctx, binaryPath, "-f", configPath)
	stderr := &boundedBuffer{max: 4096}
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			m.missingBinary = true
			return nil, errors.New(MissingBinaryError)
		}
		return nil, fmt.Errorf("tor outbound %d: start tor: %w", outboundID, err)
	}
	inst := &instance{
		port:        want.port,
		exitCountry: want.exitCountry,
		refs:        map[int64]bool{outboundID: true},
		cancel:      cancel,
		cmd:         cmd,
		done:        make(chan error, 1),
		stderr:      stderr,
		configPath:  configPath,
		dataDir:     dataDir,
	}
	go m.monitor(inst)
	if err := m.waitForPortLocked(inst); err != nil {
		m.stopInstanceLocked(inst)
		return nil, err
	}
	return inst, nil
}

func (m *Manager) monitor(inst *instance) {
	err := inst.cmd.Wait()
	inst.done <- err
	m.mu.Lock()
	defer m.mu.Unlock()
	inst.exited = true
	for id, current := range m.procs {
		if current == inst {
			delete(m.procs, id)
		}
	}
	if !inst.stopping {
		msg := "tor process exited"
		if err != nil {
			msg += ": " + err.Error()
		}
		if tail := inst.stderr.String(); tail != "" {
			msg += ": " + tail
		}
		m.lastError = msg
	}
}

func (m *Manager) waitForPortLocked(inst *instance) error {
	timeout := m.waitTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(inst.port))
	exitedErr := func(err error) error {
		inst.done <- err
		msg := fmt.Sprintf("tor outbound on socks port %d exited before listening", inst.port)
		if err != nil {
			msg += ": " + err.Error()
		}
		if tail := inst.stderr.String(); tail != "" {
			msg += ": " + tail
		}
		return errors.New(msg)
	}
	for {
		select {
		case err := <-inst.done:
			return exitedErr(err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			select {
			case err := <-inst.done:
				return exitedErr(err)
			default:
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tor socks port %d did not start listening within %s", inst.port, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *Manager) detachLocked(id int64) {
	inst, ok := m.procs[id]
	if !ok {
		return
	}
	delete(m.procs, id)
	delete(inst.refs, id)
	if len(inst.refs) == 0 {
		m.stopInstanceLocked(inst)
	}
}

func (m *Manager) stopInstanceLocked(inst *instance) {
	inst.stopping = true
	if inst.cancel != nil {
		inst.cancel()
	}
	select {
	case <-inst.done:
	case <-time.After(5 * time.Second):
		if inst.cmd != nil && inst.cmd.Process != nil {
			_ = inst.cmd.Process.Kill()
		}
		select {
		case <-inst.done:
		case <-time.After(2 * time.Second):
		}
	}
	inst.exited = true
}

func (m *Manager) StopAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := make(map[*instance]bool)
	for id, inst := range m.procs {
		delete(m.procs, id)
		if !seen[inst] {
			seen[inst] = true
			inst.refs = make(map[int64]bool)
			m.stopInstanceLocked(inst)
		}
	}
	m.lastError = ""
	m.missingBinary = false
}

func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := make(map[*instance]bool)
	running := false
	port := 0
	for _, inst := range m.procs {
		if seen[inst] {
			continue
		}
		seen[inst] = true
		if !inst.exited {
			running = true
			if port == 0 || inst.port < port {
				port = inst.port
			}
		}
	}
	return Status{
		Running:       running,
		Error:         m.lastError,
		MissingBinary: m.missingBinary,
		Instances:     len(seen),
		SocksPort:     port,
	}
}
