package wg

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

type recordingDriver struct {
	mu          sync.Mutex
	specs       map[string]InterfaceSpec
	peers       map[string][]PeerObservation
	removeErr   error
	reconcileFn func(InterfaceSpec) error
}

func newRecordingDriver() *recordingDriver {
	return &recordingDriver{
		specs: make(map[string]InterfaceSpec),
		peers: make(map[string][]PeerObservation),
	}
}

func (d *recordingDriver) ReconcileInterface(spec InterfaceSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.reconcileFn != nil {
		if err := d.reconcileFn(spec); err != nil {
			return err
		}
	}
	d.specs[spec.InterfaceName] = spec
	return nil
}

func (d *recordingDriver) RemoveInterface(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.removeErr != nil {
		return d.removeErr
	}
	delete(d.specs, name)
	return nil
}

func (d *recordingDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]PeerObservation(nil), d.peers[ifaceName]...), nil
}

func wgInbound(id int64, iface string, clients []agenthub.SyncClient) agenthub.SyncInbound {
	settings, _ := json.Marshal(InboundSettings{
		InterfaceName: iface,
		PrivateKey:    "priv",
		AddressCIDR:   "10.66.66.1/24",
		MTU:           1420,
	})
	return agenthub.SyncInbound{
		InboundID:  id,
		Tag:        iface,
		Engine:     "kernel_wg",
		ListenPort: 51820,
		Enabled:    true,
		Settings:   settings,
		Clients:    clients,
	}
}

func wgClient(id int64, pubKey, ip string) agenthub.SyncClient {
	cfg, _ := json.Marshal(ClientConfig{PublicKey: pubKey, AssignedIP: ip})
	return agenthub.SyncClient{ClientID: id, Enabled: true, Config: cfg}
}

func TestReconcileCorruptPeerPreservesHealthyPeers(t *testing.T) {
	drv := newRecordingDriver()
	mgr := NewManager(drv)
	clients := []agenthub.SyncClient{
		wgClient(1, "healthy-key", "10.66.66.2/32"),
		{ClientID: 2, Enabled: true, Config: json.RawMessage(`{"public_key":`)},
		{ClientID: 3, Enabled: true, Config: json.RawMessage(`{"assigned_ip":"10.66.66.4/32"}`)},
		wgClient(4, "dup-ip-key", "10.66.66.2"),
		wgClient(5, "second-healthy", "10.66.66.5/32"),
	}
	err := mgr.Reconcile([]agenthub.SyncInbound{wgInbound(1, "wg0", clients)})
	if err == nil {
		t.Fatalf("expected explicit error for corrupt peers")
	}
	for _, want := range []string{"client 2", "client 3", "client 4"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error to mention %s, got %v", want, err)
		}
	}
	spec, ok := drv.specs["wg0"]
	if !ok {
		t.Fatalf("expected healthy interface to be reconciled")
	}
	if len(spec.Peers) != 2 || spec.Peers[0].PublicKey != "healthy-key" || spec.Peers[1].PublicKey != "second-healthy" {
		t.Fatalf("expected both healthy peers preserved, got %+v", spec.Peers)
	}
	if mgr.Status().LastError == "" {
		t.Fatalf("expected last error to be recorded")
	}
}

func TestReconcileCorruptInboundPreservesPreviousAndAppliesOthers(t *testing.T) {
	drv := newRecordingDriver()
	mgr := NewManager(drv)
	good := wgInbound(1, "wg0", []agenthub.SyncClient{wgClient(1, "key-1", "10.66.66.2/32")})
	if err := mgr.Reconcile([]agenthub.SyncInbound{good}); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	corrupt := good
	corrupt.Settings = json.RawMessage(`{"interface_name":`)
	other := wgInbound(2, "wg1", []agenthub.SyncClient{wgClient(2, "key-2", "10.66.66.3/32")})
	err := mgr.Reconcile([]agenthub.SyncInbound{corrupt, other})
	if err == nil {
		t.Fatalf("expected corrupt settings error")
	}
	if _, ok := drv.specs["wg0"]; !ok {
		t.Fatalf("expected previous wg0 spec to be preserved")
	}
	if _, ok := drv.specs["wg1"]; !ok {
		t.Fatalf("expected other inbound to still be applied")
	}
	if status := mgr.Status(); status.Interfaces != 2 {
		t.Fatalf("expected 2 tracked interfaces, got %+v", status)
	}
}

func TestReconcileRemovalFailureRetainsTracking(t *testing.T) {
	drv := newRecordingDriver()
	mgr := NewManager(drv)
	inb := wgInbound(1, "wg0", []agenthub.SyncClient{wgClient(1, "key-1", "10.66.66.2/32")})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	drv.removeErr = errors.New("netlink busy")
	if err := mgr.Reconcile(nil); err == nil {
		t.Fatalf("expected removal error to surface")
	}
	if status := mgr.Status(); status.Interfaces != 1 {
		t.Fatalf("expected failed removal to stay tracked, got %+v", status)
	}
	drv.removeErr = nil
	if err := mgr.Reconcile(nil); err != nil {
		t.Fatalf("retry removal: %v", err)
	}
	if status := mgr.Status(); status.Interfaces != 0 {
		t.Fatalf("expected tracking cleared after successful removal, got %+v", status)
	}
}

func TestReconcileFailureRetainsPreviousSpec(t *testing.T) {
	drv := newRecordingDriver()
	mgr := NewManager(drv)
	inb := wgInbound(1, "wg0", []agenthub.SyncClient{wgClient(1, "key-1", "10.66.66.2/32")})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	drv.reconcileFn = func(spec InterfaceSpec) error {
		return errors.New("configure failed")
	}
	updated := wgInbound(1, "wg0", []agenthub.SyncClient{
		wgClient(1, "key-1", "10.66.66.2/32"),
		wgClient(2, "key-2", "10.66.66.3/32"),
	})
	if err := mgr.Reconcile([]agenthub.SyncInbound{updated}); err == nil {
		t.Fatalf("expected reconcile error")
	}
	mgr.mu.Lock()
	active := mgr.active["wg0"]
	mgr.mu.Unlock()
	if len(active.Peers) != 1 {
		t.Fatalf("expected previous spec retained after failure, got %+v", active)
	}
}

func TestCollectStatsReloadAndConcurrentNoDoubleCount(t *testing.T) {
	drv := newRecordingDriver()
	mgr := NewManager(drv)
	inb := wgInbound(1, "wg0", []agenthub.SyncClient{wgClient(1, "key-1", "10.66.66.2/32")})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	now := time.Now().UTC()
	drv.peers["wg0"] = []PeerObservation{{PublicKey: "key-1", RxBytes: 1000, TxBytes: 500, LastHandshake: now}}
	stats, _ := mgr.CollectStats()
	if len(stats) != 1 || stats[0].RxBytes != 1000 || stats[0].TxBytes != 500 {
		t.Fatalf("first poll: %+v", stats)
	}
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatalf("reload reconcile: %v", err)
	}
	stats, _ = mgr.CollectStats()
	if len(stats) != 1 || stats[0].RxBytes != 0 || stats[0].TxBytes != 0 {
		t.Fatalf("poll after reload must not double count: %+v", stats)
	}

	drv.peers["wg0"] = []PeerObservation{{PublicKey: "key-1", RxBytes: 3000, TxBytes: 1500, LastHandshake: now}}
	var wg sync.WaitGroup
	totals := make([]int64, 8)
	for i := range totals {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			collected, _ := mgr.CollectStats()
			for _, stat := range collected {
				totals[idx] += stat.RxBytes + stat.TxBytes
			}
		}(i)
	}
	wg.Wait()
	var sum int64
	for _, total := range totals {
		sum += total
	}
	if sum != 3000 {
		t.Fatalf("concurrent collects must report the 2000+1000 delta exactly once, got %d", sum)
	}

	drv.peers["wg0"] = []PeerObservation{{PublicKey: "key-1", RxBytes: -50, TxBytes: -50, LastHandshake: now}}
	stats, _ = mgr.CollectStats()
	if len(stats) != 1 || stats[0].RxBytes != 0 || stats[0].TxBytes != 0 {
		t.Fatalf("negative counters must clamp to zero delta: %+v", stats)
	}
	drv.peers["wg0"] = []PeerObservation{{PublicKey: "key-1", RxBytes: 100, TxBytes: 40, LastHandshake: now}}
	stats, _ = mgr.CollectStats()
	if len(stats) != 1 || stats[0].RxBytes != 100 || stats[0].TxBytes != 40 {
		t.Fatalf("poll after negative counters must not overcount: %+v", stats)
	}
}
