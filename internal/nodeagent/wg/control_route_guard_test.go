package wg

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func guardInbound(id int64, iface, cidr string, clients []agenthub.SyncClient) agenthub.SyncInbound {
	settings, _ := json.Marshal(map[string]any{
		"interface_name": iface,
		"private_key":    "priv",
		"address_cidr":   cidr,
		"mtu":            1420,
	})
	return agenthub.SyncInbound{
		InboundID:  id,
		Tag:        iface,
		Protocol:   "wireguard",
		Engine:     "kernel_wg",
		ListenPort: 51820,
		Enabled:    true,
		Settings:   settings,
		Clients:    clients,
	}
}

func TestControlRouteGuardRefusesSubnetContainingMasterIP(t *testing.T) {
	drv := &stubWGDriver{}
	mgr := NewManager(drv)
	mgr.SetPBRDriver(NewMemoryPBRDriver())
	mgr.SetProtectedControlIPs([]net.IP{net.ParseIP("203.0.113.10")})

	err := mgr.Reconcile([]agenthub.SyncInbound{guardInbound(1, "wg1", "203.0.113.1/24", nil)})
	if err == nil || !strings.Contains(err.Error(), "protected master control IP") {
		t.Fatalf("expected control route guard error, got %v", err)
	}
	if len(drv.specs) != 0 {
		t.Fatalf("conflicting interface must not be applied, got %v", drv.specs)
	}
}

func TestControlRouteGuardRemovesPreviouslyAppliedConflictingInterface(t *testing.T) {
	drv := &stubWGDriver{}
	mgr := NewManager(drv)
	mgr.SetPBRDriver(NewMemoryPBRDriver())
	inbounds := []agenthub.SyncInbound{guardInbound(2, "wg2", "10.66.2.1/24", nil)}
	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	if len(drv.specs) != 1 {
		t.Fatalf("expected interface applied, got %v", drv.specs)
	}
	mgr.SetProtectedControlIPs([]net.IP{net.ParseIP("10.66.2.99")})
	err := mgr.Reconcile(inbounds)
	if err == nil || !strings.Contains(err.Error(), "protected master control IP") {
		t.Fatalf("expected guard error after master IP moved into subnet, got %v", err)
	}
	if len(drv.specs) != 0 {
		t.Fatalf("conflicting interface must be removed to restore control route, got %v", drv.specs)
	}
}

func TestControlRouteGuardRefusesPeerAssignedMasterIPAndPBRBridge(t *testing.T) {
	drv := &stubWGDriver{}
	pbr := NewMemoryPBRDriver()
	mgr := NewManager(drv)
	mgr.SetPBRDriver(pbr)
	mgr.SetProtectedControlIPs([]net.IP{net.ParseIP("198.51.100.7")})

	clients := []agenthub.SyncClient{
		{ClientID: 5, Enabled: true, Config: json.RawMessage(`{"public_key":"pk5","assigned_ip":"198.51.100.7"}`)},
		{ClientID: 6, Enabled: true, Config: json.RawMessage(`{"public_key":"pk6","assigned_ip":"10.66.3.6"}`)},
	}
	inbounds := []agenthub.SyncInbound{guardInbound(3, "wg3", "10.66.3.1/24", clients)}
	err := mgr.Reconcile(inbounds)
	if err == nil || !strings.Contains(err.Error(), "protected master control IP") {
		t.Fatalf("expected peer guard error, got %v", err)
	}
	spec, ok := drv.specs["wg3"]
	if !ok {
		t.Fatalf("non-conflicting interface must still apply")
	}
	if len(spec.Peers) != 1 || spec.Peers[0].ClientID != 6 {
		t.Fatalf("only non-conflicting peer must apply, got %+v", spec.Peers)
	}

	mgr.SetProtectedControlIPs([]net.IP{net.ParseIP("10.66.3.200")})
	outID := int64(9)
	rules := []agenthub.SyncRoutingRule{{RuleID: 1, InboundID: 3, Enabled: true, OutboundID: &outID}}
	if err := mgr.ReconcilePBR(inbounds, rules); err == nil || !strings.Contains(err.Error(), "protected master control IP") {
		t.Fatalf("expected pbr guard error, got %v", err)
	}
	if len(pbr.ActiveBridges()) != 0 {
		t.Fatalf("conflicting pbr bridge must not apply, got %v", pbr.ActiveBridges())
	}
}
