package wg

import (
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func validWGKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func driverWithTrackedNAT(runner CommandRunner) *LinuxDriver {
	rules, _, _ := BuildNATRules("wg9", "10.66.9.1/24", "eth0")
	return &LinuxDriver{
		appliedNAT: map[string]trackedNAT{"wg9": {bin: "iptables", rules: rules}},
		runner:     runner,
	}
}

func TestRemoveInterfaceDistinguishesLinkNotFoundFromTransient(t *testing.T) {
	drv := driverWithTrackedNAT(newMockNATRunner())
	drv.linkByName = func(string) (netlink.Link, error) {
		return nil, errors.New("netlink socket timeout")
	}
	if err := drv.RemoveInterface("wg9"); err == nil {
		t.Fatalf("expected transient lookup error to surface")
	}
	if _, tracked := drv.appliedNAT["wg9"]; !tracked {
		t.Fatalf("expected NAT tracking retained after transient lookup failure")
	}

	drv.linkByName = func(string) (netlink.Link, error) {
		return nil, netlink.LinkNotFoundError{}
	}
	if err := drv.RemoveInterface("wg9"); err != nil {
		t.Fatalf("expected link-not-found to be a clean removal, got %v", err)
	}
	if _, tracked := drv.appliedNAT["wg9"]; tracked {
		t.Fatalf("expected NAT tracking cleared after confirmed absence")
	}
}

func TestRemoveInterfaceKeepsTrackingUntilDeletionSucceeds(t *testing.T) {
	runner := &failingCheckRunner{checkErr: errors.New("permission denied")}
	drv := driverWithTrackedNAT(runner)
	linkLookups := 0
	drv.linkByName = func(string) (netlink.Link, error) {
		linkLookups++
		return &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg9"}}, nil
	}
	if err := drv.RemoveInterface("wg9"); err == nil {
		t.Fatalf("expected NAT removal error to surface")
	}
	if _, tracked := drv.appliedNAT["wg9"]; !tracked {
		t.Fatalf("expected NAT tracking retained after NAT removal failure")
	}
	if linkLookups != 0 {
		t.Fatalf("expected link deletion not attempted before NAT removal succeeds")
	}

	drv2 := driverWithTrackedNAT(newMockNATRunner())
	drv2.linkByName = func(string) (netlink.Link, error) {
		return &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg9"}}, nil
	}
	drv2.linkDel = func(netlink.Link) error {
		return errors.New("device busy")
	}
	if err := drv2.RemoveInterface("wg9"); err == nil {
		t.Fatalf("expected link deletion error to surface")
	}
	if _, tracked := drv2.appliedNAT["wg9"]; !tracked {
		t.Fatalf("expected tracking retained after link deletion failure")
	}
	drv2.linkDel = func(netlink.Link) error { return nil }
	if err := drv2.RemoveInterface("wg9"); err != nil {
		t.Fatalf("retry removal: %v", err)
	}
	if _, tracked := drv2.appliedNAT["wg9"]; tracked {
		t.Fatalf("expected tracking cleared after successful deletion")
	}
}

func TestReconcileInterfaceInvalidPeerKeyFailsBeforeOSMutation(t *testing.T) {
	drv := &LinuxDriver{appliedNAT: make(map[string]trackedNAT)}
	lookups := 0
	drv.linkByName = func(string) (netlink.Link, error) {
		lookups++
		return nil, netlink.LinkNotFoundError{}
	}
	spec := InterfaceSpec{
		InterfaceName: "wg9",
		PrivateKey:    validWGKey(1),
		AddressCIDR:   "10.66.9.1/24",
		ListenPort:    51820,
		Peers: []PeerSpec{
			{ClientID: 1, PublicKey: validWGKey(2), AllowedIPs: []string{"10.66.9.2/32"}},
			{ClientID: 2, PublicKey: "not-a-key", AllowedIPs: []string{"10.66.9.3/32"}},
		},
	}
	err := drv.ReconcileInterface(spec)
	if err == nil || !strings.Contains(err.Error(), "client 2") {
		t.Fatalf("expected explicit invalid peer error, got %v", err)
	}
	if lookups != 0 {
		t.Fatalf("expected validation before any OS mutation, got %d link lookups", lookups)
	}

	spec.Peers[1].PublicKey = validWGKey(3)
	spec.Peers[1].PresharedKey = "bad-psk"
	if err := drv.ReconcileInterface(spec); err == nil || !strings.Contains(err.Error(), "preshared") {
		t.Fatalf("expected explicit invalid preshared key error, got %v", err)
	}
	if lookups != 0 {
		t.Fatalf("expected preshared validation before OS mutation")
	}
}

func TestConfigureNATIPv6ForwardingErrorSurfaces(t *testing.T) {
	drv := &LinuxDriver{
		appliedNAT:   make(map[string]trackedNAT),
		runner:       newMockNATRunner(),
		detectEgress: func(bool) (string, error) { return "eth0", nil },
		writeFile: func(path string, data []byte, perm os.FileMode) error {
			if strings.Contains(path, "ipv6") {
				return errors.New("read-only file system")
			}
			return nil
		},
	}
	spec := InterfaceSpec{InterfaceName: "wg9", AddressCIDR: "fd66:66::1/64"}
	err := drv.configureNATAndForwarding(spec)
	if err == nil || !strings.Contains(err.Error(), "ipv6 forwarding") {
		t.Fatalf("expected ipv6 forwarding error to surface, got %v", err)
	}
	if _, tracked := drv.appliedNAT["wg9"]; tracked {
		t.Fatalf("expected no NAT tracking when forwarding setup failed")
	}
}

func TestConfigureNATPreviousRuleRemovalFailureKeepsTracking(t *testing.T) {
	rules, _, err := BuildNATRules("wg9", "10.66.9.1/24", "eth0")
	if err != nil {
		t.Fatalf("BuildNATRules: %v", err)
	}
	drv := &LinuxDriver{
		appliedNAT:   map[string]trackedNAT{"wg9": {bin: "iptables", rules: rules}},
		runner:       &failingCheckRunner{checkErr: errors.New("permission denied")},
		detectEgress: func(bool) (string, error) { return "eth1", nil },
		writeFile:    func(string, []byte, os.FileMode) error { return nil },
	}
	spec := InterfaceSpec{InterfaceName: "wg9", AddressCIDR: "10.66.9.1/24"}
	if err := drv.configureNATAndForwarding(spec); err == nil {
		t.Fatalf("expected previous NAT removal error to surface")
	}
	prev, tracked := drv.appliedNAT["wg9"]
	if !tracked || !natRulesEqual(prev.rules, rules) {
		t.Fatalf("expected previous NAT tracking retained, got %+v", drv.appliedNAT)
	}
}
