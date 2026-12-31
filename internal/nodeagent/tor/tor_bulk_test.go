package tor

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/torexit"
)

func reservePorts(t *testing.T, count int) []int {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	for i := 0; i < count; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	return ports
}

func bulkTorOutbounds(count int, ports []int) []agenthub.SyncOutbound {
	codes := torexit.Codes()
	outbounds := make([]agenthub.SyncOutbound, 0, count)
	for i := 0; i < count; i++ {
		outbounds = append(outbounds, torOutboundCountry(int64(i+1), ports[i], true, codes[i%len(codes)]))
	}
	return outbounds
}

func waitTorStatus(t *testing.T, m *Manager, timeout time.Duration, match func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := m.Status()
		if match(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("tor status did not converge: %+v", st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTorBulk249CapsInstancesAndQueuesRest(t *testing.T) {
	m := helperManager(t)
	m.maxInstances = 8
	m.maxConcurrentStarts = 4
	m.startStagger = 0
	outbounds := bulkTorOutbounds(249, reservePorts(t, 249))
	started := time.Now()
	if err := m.Reconcile(outbounds); err != nil {
		t.Fatalf("bulk reconcile: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("bulk reconcile blocked for %s; large batches must queue asynchronously", elapsed)
	}
	st := waitTorStatus(t, m, 30*time.Second, func(st Status) bool {
		return st.Instances == 8 && st.Queued == 241 && st.Starting == 0
	})
	if st.Desired != 249 || st.Capacity != 8 || !st.CapacityExceeded {
		t.Fatalf("unexpected bulk status: %+v", st)
	}
	if !strings.Contains(st.Error, "tor capacity reached") || !strings.Contains(st.Error, "MIXGATE_TOR_MAX_INSTANCES") {
		t.Fatalf("capacity status must be actionable: %+v", st)
	}
	if err := m.Reconcile(outbounds); err != nil {
		t.Fatalf("idempotent bulk reconcile: %v", err)
	}
	st = waitTorStatus(t, m, 10*time.Second, func(st Status) bool {
		return st.Instances == 8 && st.Queued == 241
	})
	priorityID := int64(249)
	if err := m.ReconcilePrioritized(outbounds, map[int64]bool{priorityID: true}); err != nil {
		t.Fatalf("priority reconcile: %v", err)
	}
	waitTorStatus(t, m, 30*time.Second, func(st Status) bool {
		if st.Instances != 8 {
			return false
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		inst, ok := m.procs[priorityID]
		return ok && !inst.exited
	})
	m.StopAll()
	if st := m.Status(); st.Instances != 0 || st.Queued != 0 {
		t.Fatalf("stop all must clear instances and queue: %+v", st)
	}
}

func TestTorConcurrentReconcileAndStatus(t *testing.T) {
	m := helperManager(t)
	m.maxInstances = 4
	m.maxConcurrentStarts = 2
	m.startStagger = 0
	outbounds := bulkTorOutbounds(40, reservePorts(t, 40))
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				errs <- m.Reconcile(outbounds)
			} else {
				errs <- m.ReconcilePrioritized(outbounds, map[int64]bool{40: true})
			}
			_ = m.Status()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent reconcile: %v", err)
		}
	}
	st := waitTorStatus(t, m, 30*time.Second, func(st Status) bool {
		return st.Instances == 4 && st.Starting == 0
	})
	if st.Desired != 40 || st.Queued != 36 {
		t.Fatalf("unexpected concurrent status: %+v", st)
	}
}

func TestTorEnsureOutboundEvictsNonPriorityAtCapacity(t *testing.T) {
	m := helperManager(t)
	m.maxInstances = 2
	m.maxConcurrentStarts = 2
	m.startStagger = 0
	ports := reservePorts(t, 3)
	outbounds := []agenthub.SyncOutbound{
		torOutboundCountry(1, ports[0], true, "DE"),
		torOutboundCountry(2, ports[1], true, "NL"),
	}
	if err := m.Reconcile(outbounds); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureOutbound(torOutboundCountry(3, ports[2], true, "JP")); err != nil {
		t.Fatalf("ensure at capacity must evict a non-priority instance: %v", err)
	}
	st := m.Status()
	if st.Instances != 2 {
		t.Fatalf("instances = %d, want cap 2 (%+v)", st.Instances, st)
	}
	m.mu.Lock()
	_, ensured := m.procs[3]
	m.mu.Unlock()
	if !ensured {
		t.Fatal("ensured outbound must be running")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[2])), time.Second)
	if err != nil {
		t.Fatalf("ensured socks port not listening: %v", err)
	}
	_ = conn.Close()
}
