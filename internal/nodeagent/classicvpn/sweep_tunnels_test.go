package classicvpn

import (
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func TestSweepClassicVPNProvisionedCertValidation(t *testing.T) {
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), NewMemoryDriver())
	bad := wave3bInbound(11, "ikev2", IKEv2Settings{
		ServerID: "vpn.example.com", CAPEM: "ca-pem", CertPEM: "cert-pem", KeyPEM: "key-pem",
	}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{bad}); err == nil {
		t.Fatal("invalid provisioned certificate material accepted")
	}
	ca, cert, key, err := generateServerCerts("other.example.com")
	if err != nil {
		t.Fatal(err)
	}
	mismatch := wave3bInbound(11, "ikev2", IKEv2Settings{
		ServerID: "vpn.example.com", CAPEM: ca, CertPEM: cert, KeyPEM: key,
	}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{mismatch}); err == nil {
		t.Fatal("IKEv2 certificate identity mismatch accepted")
	}
}

func TestSweepClassicVPNCorruptExistingCertRegeneratedAndValidReused(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	caPath := filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem")
	certPath := filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-cert.pem")
	keyPath := filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-key.pem")
	if err := drv.ApplyFiles([]RenderedFile{
		{Path: caPath, Content: []byte("corrupt\n"), Perm: 0o644},
		{Path: certPath, Content: []byte("corrupt\n"), Perm: 0o644},
		{Path: keyPath, Content: []byte("corrupt\n"), Perm: 0o600},
	}); err != nil {
		t.Fatal(err)
	}
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	inb := wave3bInbound(12, "openvpn", OpenVPNSettings{Transport: "udp", MTU: 1300}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	files := drv.Files()
	if string(files[caPath].Content) == "corrupt\n" || !strings.Contains(string(files[caPath].Content), "BEGIN CERTIFICATE") {
		t.Fatalf("corrupt existing CA was not regenerated: %q", files[caPath].Content)
	}
	conf := string(files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.conf")].Content)
	if !strings.Contains(conf, "tun-mtu 1300\n") {
		t.Fatalf("openvpn MTU not rendered:\n%s", conf)
	}
	caBefore := string(files[caPath].Content)
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	if string(drv.Files()[caPath].Content) != caBefore {
		t.Fatal("valid existing CA rotated on reconcile")
	}
}

func TestSweepClassicVPNPortCollisions(t *testing.T) {
	client := ClientConfig{Username: "alice", Password: "secret1"}
	ovpnA := wave3bInbound(12, "openvpn", OpenVPNSettings{Transport: "udp"}, client)
	ovpnB := wave3bInbound(13, "openvpn", OpenVPNSettings{Transport: "udp"}, client)
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), NewMemoryDriver())
	if err := mgr.Reconcile([]agenthub.SyncInbound{ovpnA, ovpnB}); err == nil {
		t.Fatal("duplicate OpenVPN UDP binding accepted")
	}
	ovpnIKEPort := wave3bInbound(12, "openvpn", OpenVPNSettings{Transport: "udp"}, client)
	ovpnIKEPort.ListenPort = 500
	ike := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, client)
	if err := mgr.Reconcile([]agenthub.SyncInbound{ike, ovpnIKEPort}); err == nil {
		t.Fatal("OpenVPN UDP 500 conflict with IKEv2 accepted")
	}
	l2tpA := wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, client)
	l2tpB := wave3bInbound(14, "l2tp_ipsec", L2TPSettings{PSK: "psk456"}, client)
	if err := mgr.Reconcile([]agenthub.SyncInbound{l2tpA, l2tpB}); err == nil {
		t.Fatal("multiple L2TP inbounds accepted despite fixed xl2tpd/IPsec ports")
	}
}
