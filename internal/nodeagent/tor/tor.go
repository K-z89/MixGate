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

const (
	DefaultMaxInstances        = 32
	DefaultMaxConcurrentStarts = 4
	maxInstancesCeiling        = 512
	maxConcurrentStartsCeiling = 16
)

type Status struct {
	Running          bool
	Error            string
	MissingBinary    bool
	Instances        int
	SocksPort        int
	Desired          int
	Queued           int
	Starting         int
	Capacity         int
	CapacityExceeded bool
}

type startFailure struct {
	count     int
	nextRetry time.Time
	lastErr   string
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
	mu                  sync.Mutex
	dataDir             string
	lookPath            func(string) (string, error)
	commandFactory      func(ctx context.Context, name string, args ...string) *exec.Cmd
	waitTimeout         time.Duration
	maxInstances        int
	maxConcurrentStarts int
	startStagger        time.Duration
	retryBase           time.Duration
	procs               map[int64]*instance
	synced              map[int64]desiredInstance
	priority            map[int64]bool
	queue               []int64
	queued              map[int64]bool
	starting            map[int64]bool
	failures            map[int64]*startFailure
	workerRunning       bool
	workerGen           int64
	stopped             bool
	generation          int64
	notify              chan struct{}
	lastError           string
	missingBinary       bool
}

func envBoundedInt(name string, fallback int, ceiling int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return fallback
	}
	if value > ceiling {
		return ceiling
	}
	return value
}

func NewManager(dataDir string) *Manager {
	return &Manager{
		dataDir:             dataDir,
		lookPath:            exec.LookPath,
		commandFactory:      exec.CommandContext,
		waitTimeout:         5 * time.Second,
		maxInstances:        envBoundedInt("MIXGATE_TOR_MAX_INSTANCES", DefaultMaxInstances, maxInstancesCeiling),
		maxConcurrentStarts: envBoundedInt("MIXGATE_TOR_MAX_CONCURRENT_STARTS", DefaultMaxConcurrentStarts, maxConcurrentStartsCeiling),
		startStagger:        200 * time.Millisecond,
		retryBase:           time.Second,
		procs:               make(map[int64]*instance),
		queued:              make(map[int64]bool),
		starting:            make(map[int64]bool),
		failures:            make(map[int64]*startFailure),
		notify:              make(chan struct{}, 1),
	}
}

func (m *Manager) limitsLocked() (int, int) {
	maxInstances := m.maxInstances
	if maxInstances < 1 {
		maxInstances = DefaultMaxInstances
	}
	if maxInstances > maxInstancesCeiling {
		maxInstances = maxInstancesCeiling
	}
	maxStarts := m.maxConcurrentStarts
	if maxStarts < 1 {
		maxStarts = DefaultMaxConcurrentStarts
	}
	if maxStarts > maxConcurrentStartsCeiling {
		maxStarts = maxConcurrentStartsCeiling
	}
	return maxInstances, maxStarts
}

func (m *Manager) ensureMapsLocked() {
	if m.procs == nil {
		m.procs = make(map[int64]*instance)
	}
	if m.queued == nil {
		m.queued = make(map[int64]bool)
	}
	if m.starting == nil {
		m.starting = make(map[int64]bool)
	}
	if m.failures == nil {
		m.failures = make(map[int64]*startFailure)
	}
	if m.notify == nil {
		m.notify = make(chan struct{}, 1)
	}
}

func (m *Manager) runningCountLocked() int {
	seen := make(map[*instance]bool)
	count := 0
	for _, inst := range m.procs {
		if seen[inst] {
			continue
		}
		seen[inst] = true
		if !inst.exited {
			count++
		}
	}
	return count
}

func (m *Manager) capacityErrorLocked() string {
	maxInstances, _ := m.limitsLocked()
	return fmt.Sprintf("tor capacity reached on this node: %d/%d instances running, %d queued; queued locations start automatically when a slot frees, routed locations take priority, or raise MIXGATE_TOR_MAX_INSTANCES on the node if it has enough RAM (each tor instance needs roughly 30-80 MB)", m.runningCountLocked(), maxInstances, len(m.queue))
}

func (m *Manager) refreshLastErrorLocked() {
	if m.missingBinary {
		m.lastError = MissingBinaryError
		return
	}
	maxInstances, _ := m.limitsLocked()
	if len(m.queue) > 0 && m.runningCountLocked()+len(m.starting) >= maxInstances {
		m.lastError = m.capacityErrorLocked()
		return
	}
	for _, failure := range m.failures {
		if failure != nil && failure.lastErr != "" {
			m.lastError = failure.lastErr
			return
		}
	}
	m.lastError = ""
}

func boundedJoinErrors(errs []string) string {
	if len(errs) <= 8 {
		return strings.Join(errs, "; ")
	}
	return strings.Join(errs[:8], "; ") + fmt.Sprintf("; and %d more tor errors", len(errs)-8)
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
	return m.ReconcilePrioritized(outbounds, nil)
}

func (m *Manager) orderedIDsLocked(desired map[int64]desiredInstance) []int64 {
	ids := make([]int64, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		pi, pj := m.priority[ids[i]], m.priority[ids[j]]
		if pi != pj {
			return pi
		}
		return ids[i] < ids[j]
	})
	return ids
}

func (m *Manager) resolveBinaryLocked() (string, error) {
	lookPath := m.lookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	resolved, err := lookPath("tor")
	if err != nil || strings.TrimSpace(resolved) == "" {
		m.missingBinary = true
		m.lastError = MissingBinaryError
		return "", errors.New(MissingBinaryError)
	}
	m.missingBinary = false
	return resolved, nil
}

func (m *Manager) dequeueLocked(id int64) {
	if !m.queued[id] {
		return
	}
	delete(m.queued, id)
	for i, queuedID := range m.queue {
		if queuedID == id {
			m.queue = append(m.queue[:i], m.queue[i+1:]...)
			break
		}
	}
}

func (m *Manager) enqueueLocked(id int64) {
	m.ensureMapsLocked()
	if m.queued[id] || m.starting[id] {
		return
	}
	if inst, ok := m.procs[id]; ok && !inst.exited {
		return
	}
	m.queued[id] = true
	m.queue = append(m.queue, id)
}

func (m *Manager) kickWorkerLocked() {
	m.ensureMapsLocked()
	select {
	case m.notify <- struct{}{}:
	default:
	}
	if !m.workerRunning && len(m.queue) > 0 {
		m.workerRunning = true
		m.workerGen = m.generation
		go m.worker(m.generation)
	}
}

func (m *Manager) pruneLocked(desired map[int64]desiredInstance, pruneAll bool) {
	var stops []*instance
	seen := make(map[*instance]bool)
	for id, inst := range m.procs {
		want, ok := desired[id]
		if pruneAll && !ok {
			delete(m.procs, id)
			delete(inst.refs, id)
			if len(inst.refs) == 0 && !seen[inst] {
				seen[inst] = true
				stops = append(stops, inst)
			}
			continue
		}
		if ok && (want.port != inst.port || want.exitCountry != inst.exitCountry) {
			delete(m.procs, id)
			delete(inst.refs, id)
			if len(inst.refs) == 0 && !seen[inst] {
				seen[inst] = true
				stops = append(stops, inst)
			}
		}
	}
	m.stopInstancesLocked(stops)
}

func (m *Manager) stopInstancesLocked(stops []*instance) {
	if len(stops) == 0 {
		return
	}
	for _, inst := range stops {
		inst.stopping = true
	}
	var wg sync.WaitGroup
	for _, inst := range stops {
		wg.Add(1)
		go func(inst *instance) {
			defer wg.Done()
			m.stopInstance(inst)
		}(inst)
	}
	wg.Wait()
}

func (m *Manager) attachSharedLocked(id int64, want desiredInstance) (bool, error) {
	existing := m.instanceForPortLocked(want.port)
	if existing == nil || existing.exited {
		return false, nil
	}
	if existing.exitCountry != want.exitCountry {
		return false, fmt.Errorf("tor outbound %d: socks port %d is already used by a tor outbound with a different exit country", id, want.port)
	}
	existing.refs[id] = true
	m.procs[id] = existing
	m.dequeueLocked(id)
	delete(m.failures, id)
	return true, nil
}

func (m *Manager) evictableLocked() *instance {
	seen := make(map[*instance]bool)
	var candidates []*instance
	for _, inst := range m.procs {
		if seen[inst] || inst.exited {
			continue
		}
		seen[inst] = true
		evictable := true
		for ref := range inst.refs {
			if m.priority[ref] {
				evictable = false
				break
			}
		}
		if evictable {
			candidates = append(candidates, inst)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].port > candidates[j].port })
	return candidates[0]
}

func (m *Manager) evictOneLocked() bool {
	inst := m.evictableLocked()
	if inst == nil {
		return false
	}
	refs := make([]int64, 0, len(inst.refs))
	for ref := range inst.refs {
		refs = append(refs, ref)
		delete(m.procs, ref)
	}
	inst.refs = make(map[int64]bool)
	m.stopInstancesLocked([]*instance{inst})
	for _, ref := range refs {
		if _, desired := m.synced[ref]; desired {
			m.enqueueLocked(ref)
		}
	}
	return true
}

func (m *Manager) evictForPriorityLocked(desired map[int64]desiredInstance) {
	maxInstances, _ := m.limitsLocked()
	for m.runningCountLocked()+len(m.starting) >= maxInstances {
		needsSlot := false
		for id, want := range desired {
			if !m.priority[id] || m.starting[id] {
				continue
			}
			if inst, ok := m.procs[id]; ok && !inst.exited {
				continue
			}
			if existing := m.instanceForPortLocked(want.port); existing != nil && !existing.exited && existing.exitCountry == want.exitCountry {
				continue
			}
			needsSlot = true
			break
		}
		if !needsSlot || !m.evictOneLocked() {
			return
		}
	}
}

func (m *Manager) ReconcilePrioritized(outbounds []agenthub.SyncOutbound, priorityIDs map[int64]bool) error {
	m.mu.Lock()
	m.ensureMapsLocked()
	m.stopped = false
	desired, errs := desiredInstances(outbounds)
	m.synced = desired
	m.priority = make(map[int64]bool, len(priorityIDs))
	for id, value := range priorityIDs {
		if value {
			m.priority[id] = true
		}
	}
	m.pruneLocked(desired, true)
	for id := range m.failures {
		if _, ok := desired[id]; !ok {
			delete(m.failures, id)
		}
	}
	keptQueue := m.queue[:0]
	for _, id := range m.queue {
		if _, ok := desired[id]; ok {
			keptQueue = append(keptQueue, id)
		} else {
			delete(m.queued, id)
		}
	}
	m.queue = keptQueue
	m.evictForPriorityLocked(desired)
	if len(desired) == 0 {
		m.queue = nil
		m.queued = make(map[int64]bool)
		if len(m.procs) == 0 {
			m.lastError = ""
			m.missingBinary = false
		}
		m.mu.Unlock()
		if len(errs) > 0 {
			return errors.New(boundedJoinErrors(errs))
		}
		return nil
	}
	var toStart []int64
	for _, id := range m.orderedIDsLocked(desired) {
		want := desired[id]
		if inst, ok := m.procs[id]; ok && !inst.exited && inst.port == want.port && inst.exitCountry == want.exitCountry {
			m.dequeueLocked(id)
			continue
		}
		if m.starting[id] {
			continue
		}
		attached, attachErr := m.attachSharedLocked(id, want)
		if attachErr != nil {
			errs = append(errs, attachErr.Error())
			m.dequeueLocked(id)
			continue
		}
		if attached {
			continue
		}
		if failure := m.failures[id]; failure != nil && !m.priority[id] && time.Now().Before(failure.nextRetry) {
			m.enqueueLocked(id)
			continue
		}
		toStart = append(toStart, id)
	}
	if len(toStart) == 0 {
		m.refreshLastErrorLocked()
		if len(errs) > 0 {
			m.lastError = boundedJoinErrors(errs)
		}
		m.kickWorkerLocked()
		m.mu.Unlock()
		if len(errs) > 0 {
			return errors.New(boundedJoinErrors(errs))
		}
		return nil
	}
	binaryPath, binaryErr := m.resolveBinaryLocked()
	if binaryErr != nil {
		m.queue = nil
		m.queued = make(map[int64]bool)
		m.mu.Unlock()
		return binaryErr
	}
	maxInstances, maxStarts := m.limitsLocked()
	if len(toStart) > maxStarts || m.runningCountLocked()+len(m.starting)+len(toStart) > maxInstances || len(m.queue) > 0 {
		for _, id := range toStart {
			m.enqueueLocked(id)
		}
		m.refreshLastErrorLocked()
		m.kickWorkerLocked()
		m.mu.Unlock()
		if len(errs) > 0 {
			return errors.New(boundedJoinErrors(errs))
		}
		return nil
	}
	generation := m.generation
	wants := make(map[int64]desiredInstance, len(toStart))
	for _, id := range toStart {
		m.starting[id] = true
		m.dequeueLocked(id)
		wants[id] = desired[id]
	}
	m.mu.Unlock()
	results := m.startBatch(toStart, wants, binaryPath)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, result := range results {
		delete(m.starting, result.id)
		want, stillDesired := m.synced[result.id]
		if result.err != nil {
			if stillDesired {
				m.recordFailureLocked(result.id, result.err)
				errs = append(errs, result.err.Error())
			}
			continue
		}
		if m.stopped || generation != m.generation || !stillDesired || want != wants[result.id] {
			m.stopInstancesLocked([]*instance{result.inst})
			continue
		}
		if err := m.registerLocked(result.id, wants[result.id], result.inst); err != nil {
			errs = append(errs, err.Error())
		}
	}
	m.refreshLastErrorLocked()
	if len(errs) > 0 {
		m.lastError = boundedJoinErrors(errs)
		return errors.New(m.lastError)
	}
	m.kickWorkerLocked()
	return nil
}

type startResult struct {
	id   int64
	inst *instance
	err  error
}

func (m *Manager) startBatch(ids []int64, wants map[int64]desiredInstance, binaryPath string) []startResult {
	results := make([]startResult, len(ids))
	_, maxStarts := m.limitsLocked()
	sem := make(chan struct{}, maxStarts)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id int64) {
			defer wg.Done()
			if m.startStagger > 0 && i > 0 {
				time.Sleep(time.Duration(i) * m.startStagger)
			}
			sem <- struct{}{}
			inst, err := m.startInstance(binaryPath, id, wants[id])
			<-sem
			results[i] = startResult{id: id, inst: inst, err: err}
		}(i, id)
	}
	wg.Wait()
	return results
}

func (m *Manager) registerLocked(id int64, want desiredInstance, inst *instance) error {
	if inst.exited {
		msg := fmt.Sprintf("tor outbound %d exited before registration", id)
		if tail := inst.stderr.String(); tail != "" {
			msg += ": " + tail
		}
		err := errors.New(msg)
		m.recordFailureLocked(id, err)
		return err
	}
	if attached, err := m.attachSharedLocked(id, want); err != nil {
		m.stopInstancesLocked([]*instance{inst})
		m.recordFailureLocked(id, err)
		return err
	} else if attached {
		m.stopInstancesLocked([]*instance{inst})
		return nil
	}
	inst.refs[id] = true
	m.procs[id] = inst
	m.dequeueLocked(id)
	delete(m.failures, id)
	return nil
}

func (m *Manager) recordFailureLocked(id int64, err error) {
	m.ensureMapsLocked()
	failure := m.failures[id]
	if failure == nil {
		failure = &startFailure{}
		m.failures[id] = failure
	}
	failure.count++
	failure.lastErr = err.Error()
	base := m.retryBase
	if base <= 0 {
		base = time.Second
	}
	delay := base << min(failure.count-1, 6)
	if delay > time.Minute {
		delay = time.Minute
	}
	failure.nextRetry = time.Now().Add(delay)
}

func (m *Manager) worker(generation int64) {
	for {
		m.mu.Lock()
		m.ensureMapsLocked()
		if m.stopped || generation != m.generation {
			if m.workerGen == generation {
				m.workerRunning = false
			}
			m.mu.Unlock()
			return
		}
		maxInstances, maxStarts := m.limitsLocked()
		slots := maxInstances - m.runningCountLocked() - len(m.starting)
		var batch []int64
		wants := make(map[int64]desiredInstance)
		var immediateErrs []string
		if slots > 0 {
			ordered := append([]int64(nil), m.queue...)
			sort.SliceStable(ordered, func(i, j int) bool {
				pi, pj := m.priority[ordered[i]], m.priority[ordered[j]]
				if pi != pj {
					return pi
				}
				return ordered[i] < ordered[j]
			})
			now := time.Now()
			for _, id := range ordered {
				if len(batch) >= maxStarts || len(batch) >= slots {
					break
				}
				want, desired := m.synced[id]
				if !desired {
					m.dequeueLocked(id)
					continue
				}
				if inst, ok := m.procs[id]; ok && !inst.exited {
					m.dequeueLocked(id)
					continue
				}
				if m.starting[id] {
					continue
				}
				if attached, attachErr := m.attachSharedLocked(id, want); attachErr != nil {
					m.dequeueLocked(id)
					m.recordFailureLocked(id, attachErr)
					immediateErrs = append(immediateErrs, attachErr.Error())
					continue
				} else if attached {
					continue
				}
				if failure := m.failures[id]; failure != nil && now.Before(failure.nextRetry) {
					continue
				}
				m.dequeueLocked(id)
				m.starting[id] = true
				batch = append(batch, id)
				wants[id] = want
			}
		}
		if len(batch) == 0 {
			m.refreshLastErrorLocked()
			if len(immediateErrs) > 0 {
				m.lastError = boundedJoinErrors(immediateErrs)
			}
			if len(m.queue) == 0 {
				if m.workerGen == generation {
					m.workerRunning = false
				}
				m.mu.Unlock()
				return
			}
			wait := 5 * time.Second
			now := time.Now()
			for _, id := range m.queue {
				if failure := m.failures[id]; failure != nil && failure.nextRetry.After(now) {
					if until := time.Until(failure.nextRetry); until < wait {
						wait = until
					}
				}
			}
			if wait < 50*time.Millisecond {
				wait = 50 * time.Millisecond
			}
			notify := m.notify
			m.mu.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-notify:
				timer.Stop()
			}
			continue
		}
		binaryPath, binaryErr := m.resolveBinaryLocked()
		if binaryErr != nil {
			for _, id := range batch {
				delete(m.starting, id)
			}
			m.queue = nil
			m.queued = make(map[int64]bool)
			if m.workerGen == generation {
				m.workerRunning = false
			}
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		results := m.startBatch(batch, wants, binaryPath)
		m.mu.Lock()
		for _, result := range results {
			delete(m.starting, result.id)
			want, stillDesired := m.synced[result.id]
			if result.err != nil {
				if stillDesired && !m.stopped {
					m.recordFailureLocked(result.id, result.err)
					m.enqueueLocked(result.id)
				}
				continue
			}
			if m.stopped || generation != m.generation || !stillDesired || want != wants[result.id] {
				m.stopInstancesLocked([]*instance{result.inst})
				continue
			}
			if err := m.registerLocked(result.id, wants[result.id], result.inst); err != nil {
				m.enqueueLocked(result.id)
			}
		}
		m.refreshLastErrorLocked()
		m.mu.Unlock()
	}
}

func (m *Manager) ReleaseEphemeral(outboundID int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	if _, ok := m.synced[outboundID]; ok {
		return
	}
	if _, ok := m.procs[outboundID]; ok {
		m.detachLocked(outboundID)
	}
	m.dequeueLocked(outboundID)
	m.refreshLastErrorLocked()
	m.kickWorkerLocked()
}

func (m *Manager) EnsureOutbound(ob agenthub.SyncOutbound) error {
	if !strings.EqualFold(strings.TrimSpace(ob.Protocol), "tor") {
		return nil
	}
	want, err := desiredForOutbound(ob)
	if err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	m.ensureMapsLocked()
	m.stopped = false
	if inst, ok := m.procs[ob.OutboundID]; ok && !inst.exited && inst.port == want.port && inst.exitCountry == want.exitCountry {
		m.mu.Unlock()
		return nil
	}
	m.pruneLocked(map[int64]desiredInstance{ob.OutboundID: want}, false)
	if attached, attachErr := m.attachSharedLocked(ob.OutboundID, want); attachErr != nil {
		m.lastError = attachErr.Error()
		m.mu.Unlock()
		return attachErr
	} else if attached {
		m.mu.Unlock()
		return nil
	}
	if m.starting[ob.OutboundID] {
		m.mu.Unlock()
		return fmt.Errorf("tor outbound %d is already starting; retry shortly", ob.OutboundID)
	}
	maxInstances, _ := m.limitsLocked()
	for m.runningCountLocked()+len(m.starting) >= maxInstances {
		if !m.evictOneLocked() {
			err := errors.New(m.capacityErrorLocked())
			m.lastError = err.Error()
			m.mu.Unlock()
			return err
		}
	}
	binaryPath, binaryErr := m.resolveBinaryLocked()
	if binaryErr != nil {
		m.mu.Unlock()
		return binaryErr
	}
	m.dequeueLocked(ob.OutboundID)
	m.starting[ob.OutboundID] = true
	generation := m.generation
	m.mu.Unlock()
	inst, startErr := m.startInstance(binaryPath, ob.OutboundID, want)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.starting, ob.OutboundID)
	if startErr != nil {
		m.recordFailureLocked(ob.OutboundID, startErr)
		m.lastError = startErr.Error()
		m.kickWorkerLocked()
		return startErr
	}
	if m.stopped || generation != m.generation {
		m.stopInstancesLocked([]*instance{inst})
		return errors.New("tor manager stopped while starting outbound")
	}
	if err := m.registerLocked(ob.OutboundID, want, inst); err != nil {
		m.lastError = err.Error()
		m.kickWorkerLocked()
		return err
	}
	m.refreshLastErrorLocked()
	m.kickWorkerLocked()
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

func (m *Manager) startInstance(binaryPath string, outboundID int64, want desiredInstance) (*instance, error) {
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
	if err := m.waitForPort(inst); err != nil {
		inst.stopping = true
		m.stopInstance(inst)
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
	var refs []int64
	for id, current := range m.procs {
		if current == inst {
			delete(m.procs, id)
			refs = append(refs, id)
		}
	}
	if !inst.stopping && !m.stopped {
		msg := "tor process exited"
		if err != nil {
			msg += ": " + err.Error()
		}
		if tail := inst.stderr.String(); tail != "" {
			msg += ": " + tail
		}
		m.lastError = msg
		for _, id := range refs {
			if _, desired := m.synced[id]; desired {
				m.recordFailureLocked(id, errors.New(msg))
				m.enqueueLocked(id)
			}
		}
		m.kickWorkerLocked()
	}
}

func (m *Manager) waitForPort(inst *instance) error {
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
		m.stopInstancesLocked([]*instance{inst})
	}
}

func (m *Manager) stopInstance(inst *instance) {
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
	m.ensureMapsLocked()
	m.generation++
	m.stopped = true
	m.queue = nil
	m.queued = make(map[int64]bool)
	m.failures = make(map[int64]*startFailure)
	seen := make(map[*instance]bool)
	var stops []*instance
	for id, inst := range m.procs {
		delete(m.procs, id)
		if !seen[inst] {
			seen[inst] = true
			inst.refs = make(map[int64]bool)
			stops = append(stops, inst)
		}
	}
	m.stopInstancesLocked(stops)
	m.lastError = ""
	m.missingBinary = false
	select {
	case m.notify <- struct{}{}:
	default:
	}
}

func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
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
	maxInstances, _ := m.limitsLocked()
	instances := 0
	for inst := range seen {
		if !inst.exited {
			instances++
		}
	}
	return Status{
		Running:          running,
		Error:            m.lastError,
		MissingBinary:    m.missingBinary,
		Instances:        instances,
		SocksPort:        port,
		Desired:          len(m.synced),
		Queued:           len(m.queue),
		Starting:         len(m.starting),
		Capacity:         maxInstances,
		CapacityExceeded: len(m.queue) > 0 && instances+len(m.starting) >= maxInstances,
	}
}
