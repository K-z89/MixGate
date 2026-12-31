package classicvpn

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func TestWave1ClassicVPNDaemonPathsAndPerms(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	l2tpSettings, _ := json.Marshal(L2TPSettings{PSK: "psk123", SubnetCIDR: "10.77.0.0/24", DNS: "1.1.1.1", MTU: 1400})
	ikeCA, ikeCert, ikeKey, err := generateServerCerts("vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ikeSettings, _ := json.Marshal(IKEv2Settings{
		ServerID: "vpn.example.com", SubnetCIDR: "10.78.0.0/24", DNS: "1.1.1.1",
		CAPEM: ikeCA, CertPEM: ikeCert, KeyPEM: ikeKey,
	})
	tlsKey, err := GenerateTLSCryptKey()
	if err != nil {
		t.Fatal(err)
	}
	ovpnCA, ovpnCert, ovpnKey, err := generateServerCerts("mixgate-12.mixgate.local")
	if err != nil {
		t.Fatal(err)
	}
	ovpnSettings, _ := json.Marshal(OpenVPNSettings{
		Transport: "udp", Cipher: "AES-256-GCM", AuthDigest: "SHA256", SubnetCIDR: "10.79.0.0/24",
		DNS: "1.1.1.1", TLSCryptKey: tlsKey, CAPEM: ovpnCA, ServerCertPEM: ovpnCert, ServerKeyPEM: ovpnKey,
	})
	clCfg, _ := json.Marshal(ClientConfig{Username: "alice", Password: "secretpassword"})
	err = mgr.Reconcile([]agenthub.SyncInbound{
		{InboundID: 10, Protocol: "l2tp_ipsec", Engine: "classic_vpn", ListenPort: 1701, Enabled: true, Settings: l2tpSettings, Clients: []agenthub.SyncClient{{ClientID: 1, Enabled: true, Config: clCfg}}},
		{InboundID: 11, Protocol: "ikev2", Engine: "classic_vpn", ListenPort: 500, Enabled: true, Settings: ikeSettings, Clients: []agenthub.SyncClient{{ClientID: 2, Enabled: true, Config: clCfg}}},
		{InboundID: 12, Protocol: "openvpn", Engine: "classic_vpn", ListenPort: 1194, Enabled: true, Settings: ovpnSettings, Clients: []agenthub.SyncClient{{ClientID: 3, Enabled: true, Config: clCfg}}},
	})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	files := drv.Files()
	expect := map[string]struct {
		perm     int
		contains string
	}{
		filepath.Join(root, "etc", "xl2tpd", "xl2tpd.conf"):                      {0o644, "pppoptfile = " + filepath.Join(root, "etc", "ppp", "options.xl2tpd.10")},
		filepath.Join(root, "etc", "ppp", "options.xl2tpd.10"):                   {0o644, "ms-dns 1.1.1.1"},
		filepath.Join(root, "etc", "ppp", "chap-secrets"):                        {0o600, "alice * secretpassword *"},
		filepath.Join(root, "etc", "ipsec.conf"):                                 {0o644, "conn l2tp-10"},
		filepath.Join(root, "etc", "ipsec.secrets"):                              {0o600, "psk123"},
		filepath.Join(root, "etc", "swanctl", "conf.d", "mixgate-ikev2-11.conf"): {0o600, "certs = mixgate-11-cert.pem"},
		filepath.Join(root, "etc", "swanctl", "x509ca", "mixgate-11-ca.pem"):     {0o644, ikeCA},
		filepath.Join(root, "etc", "swanctl", "x509", "mixgate-11-cert.pem"):     {0o644, ikeCert},
		filepath.Join(root, "etc", "swanctl", "private", "mixgate-11-key.pem"):   {0o600, ikeKey},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.conf"):       {0o600, "auth-user-pass-verify " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-auth.sh") + " via-env"},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem"):     {0o644, ovpnCA},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-cert.pem"):   {0o644, ovpnCert},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-key.pem"):    {0o600, ovpnKey},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ta.key"):     {0o600, "OpenVPN Static key"},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.users"):      {0o600, "alice:secretpassword"},
		filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-auth.sh"):    {0o700, "mixgate-12.users"},
	}
	for path, want := range expect {
		f, ok := files[path]
		if !ok {
			t.Fatalf("missing rendered file %s (have %v)", path, files)
		}
		if int(f.Perm) != want.perm {
			t.Fatalf("%s perm = %o, want %o", path, f.Perm, want.perm)
		}
		if !strings.Contains(string(f.Content), want.contains) {
			t.Fatalf("%s content missing %q:\n%s", path, want.contains, string(f.Content))
		}
	}
	ovpnConf := string(files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.conf")].Content)
	for _, ref := range []string{"ca " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem"), "tls-crypt " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ta.key")} {
		if !strings.Contains(ovpnConf, ref) {
			t.Fatalf("openvpn conf missing reference %q", ref)
		}
	}
	reloaded := strings.Join(drv.Reloaded(), ",")
	for _, svc := range []string{"strongswan", "swanctl", "xl2tpd", "openvpn-server@mixgate-12"} {
		if !strings.Contains(reloaded, svc) {
			t.Fatalf("service %s not reloaded, got %s", svc, reloaded)
		}
	}
	if err := mgr.Reconcile(nil); err != nil {
		t.Fatalf("Reconcile empty: %v", err)
	}
	if len(drv.Files()) != 0 {
		t.Fatalf("stale classicvpn files not removed: %v", drv.Files())
	}
}

func TestWave1ClassicVPNReloadFailurePropagates(t *testing.T) {
	drv := NewMemoryDriver()
	drv.ReloadErr = errors.New("daemon refused reload")
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), drv)
	settings, _ := json.Marshal(L2TPSettings{PSK: "psk123"})
	err := mgr.Reconcile([]agenthub.SyncInbound{
		{InboundID: 10, Protocol: "l2tp_ipsec", Engine: "classic_vpn", ListenPort: 1701, Enabled: true, Settings: settings},
	})
	if err == nil || !strings.Contains(err.Error(), "daemon refused reload") {
		t.Fatalf("reload failure swallowed: %v", err)
	}
}
