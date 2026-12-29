package classicvpn

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func wave3bInbound(id int64, protocol string, settings any, clients ...ClientConfig) agenthub.SyncInbound {
	rawSettings, _ := json.Marshal(settings)
	inb := agenthub.SyncInbound{
		InboundID: id, Protocol: protocol, Engine: "classic_vpn", ListenPort: 1194, Enabled: true, Settings: rawSettings,
	}
	for i, cc := range clients {
		rawClient, _ := json.Marshal(cc)
		inb.Clients = append(inb.Clients, agenthub.SyncClient{ClientID: int64(i + 1), Enabled: true, Config: rawClient})
	}
	return inb
}

func TestWave3BInjectionRejectedAndLastKnownGoodPreserved(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	good := wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123", SubnetCIDR: "10.77.0.0/24"}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{good}); err != nil {
		t.Fatal(err)
	}
	before := drv.Files()
	bad := []agenthub.SyncInbound{
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk\nconn evil"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: `psk"evil`}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice\nbob * pass *", Password: "secret1"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice", Password: "secret\r\nmallory * pass *"}),
		wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "x\"\n}\nsecrets {\n eap-evil { secret = \"y"}),
		wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com\n}\nsecrets { eap-x { secret = \"y\" }"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(12, "openvpn", OpenVPNSettings{Cipher: "AES-256-GCM\nup /tmp/evil"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(12, "openvpn", OpenVPNSettings{DNS: "1.1.1.1\"\npush \"dhcp-option DNS 6.6.6.6"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk\x00evil"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice", Password: "pass word"}),
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: ""}, ClientConfig{Username: "alice", Password: "secret1"}),
	}
	for i, inb := range bad {
		if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err == nil {
			t.Fatalf("case %d: injection accepted", i)
		}
		after := drv.Files()
		if len(after) != len(before) {
			t.Fatalf("case %d: last-known-good files changed: %v", i, after)
		}
		for path, f := range before {
			if string(after[path].Content) != string(f.Content) {
				t.Fatalf("case %d: file %s mutated on rejected reconcile", i, path)
			}
		}
		if mgr.ActiveInbounds()[10] != "l2tp_ipsec" {
			t.Fatalf("case %d: active state lost on rejected reconcile: %v", i, mgr.ActiveInbounds())
		}
	}
}

func TestWave3BMobileConfigXMLEscaped(t *testing.T) {
	profile := BuildIKEv2MobileConfig(`vpn"><evil`, IKEv2Settings{ServerID: `id</string><key>X</key>`}, ClientConfig{
		Username: `a<&>"'b`,
		Password: `p</string><string>injected&<>`,
	})
	if strings.Contains(profile, "<evil") || strings.Contains(profile, "<string>injected") {
		t.Fatalf("xml injection not escaped:\n%s", profile)
	}
	for _, want := range []string{"&lt;", "&gt;", "&amp;", "&#34;", "&#39;"} {
		if !strings.Contains(profile, want) {
			t.Fatalf("mobileconfig missing escape %q:\n%s", want, profile)
		}
	}
	decoder := xml.NewDecoder(strings.NewReader(profile))
	for {
		_, err := decoder.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("mobileconfig is not well-formed xml: %v", err)
		}
	}
}

func TestWave3BOpenVPNProfileInjectionStripped(t *testing.T) {
	profile := BuildOpenVPNClientProfile("203.0.113.10\nup /tmp/evil", 1194, OpenVPNSettings{
		Cipher: "AES-256-GCM\nscript-security 2\nup /tmp/evil",
		CAPEM:  "-----BEGIN CERTIFICATE-----\nabcDEF123+/=\n</ca>\nup /tmp/evil\n-----END CERTIFICATE-----",
	}, ClientConfig{Username: "alice\nup /tmp/evil", Password: "secret\n</auth-user-pass>\nup /tmp/evil"})
	for _, line := range strings.Split(profile, "\n") {
		if strings.HasPrefix(line, "up ") || strings.HasPrefix(line, "script-security") {
			t.Fatalf("injected directive in profile line %q:\n%s", line, profile)
		}
	}
	if strings.Count(profile, "</auth-user-pass>") != 1 || strings.Count(profile, "</ca>") != 1 {
		t.Fatalf("profile block structure broken:\n%s", profile)
	}
}

func TestWave3BL2TPSubnetMath(t *testing.T) {
	cases := []struct {
		cidr string
		gw   string
		from string
		to   string
	}{
		{"10.77.0.0/24", "10.77.0.1", "10.77.0.10", "10.77.0.250"},
		{"10.77.0.128/25", "10.77.0.129", "10.77.0.138", "10.77.0.254"},
		{"10.77.0.64/26", "10.77.0.65", "10.77.0.66", "10.77.0.126"},
		{"10.77.0.0/29", "10.77.0.1", "10.77.0.2", "10.77.0.6"},
		{"10.77.0.0/30", "10.77.0.1", "10.77.0.2", "10.77.0.2"},
	}
	for _, tc := range cases {
		prefix, err := parseSubnet(tc.cidr, "")
		if err != nil {
			t.Fatal(err)
		}
		gw, from, to := subnetRange(prefix)
		if gw != tc.gw || from != tc.from || to != tc.to {
			t.Fatalf("%s range = %s %s-%s, want %s %s-%s", tc.cidr, gw, from, to, tc.gw, tc.from, tc.to)
		}
		for _, raw := range []string{gw, from, to} {
			if !prefix.Contains(netip.MustParseAddr(raw)) {
				t.Fatalf("%s address %s outside prefix", tc.cidr, raw)
			}
		}
	}
	prefix, err := parseSubnet("10.77.0.0/16", "")
	if err != nil {
		t.Fatal(err)
	}
	gw, from, to := subnetRange(prefix)
	if gw != "10.77.0.1" || from != "10.77.0.10" || !prefix.Contains(netip.MustParseAddr(to)) || to == "10.77.255.254" {
		t.Fatalf("/16 range = %s %s-%s", gw, from, to)
	}
	for _, bad := range []string{"10.77.0.0/31", "10.77.0.0/32", "not-a-cidr", "fd00::/64", "0.0.0.0/0"} {
		if _, err := parseSubnet(bad, ""); err == nil {
			t.Fatalf("subnet %q accepted", bad)
		}
	}
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), NewMemoryDriver())
	inb := wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123", SubnetCIDR: "10.77.0.128/25"}, ClientConfig{Username: "alice", Password: "secret1"})
	drv := mgr.driver.(*MemoryDriver)
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range drv.Files() {
		if strings.HasSuffix(f.Path, "xl2tpd.conf") && strings.Contains(string(f.Content), "ip range = 10.77.0.138-10.77.0.254") && strings.Contains(string(f.Content), "local ip = 10.77.0.129") {
			found = true
		}
	}
	if !found {
		t.Fatalf("xl2tpd.conf missing /25 range: %v", drv.Files())
	}
}

func TestWave3BOpenVPNAuthEnforcedAndCertsGenerated(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	inb := wave3bInbound(12, "openvpn", OpenVPNSettings{Transport: "udp"}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	files := drv.Files()
	conf := string(files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.conf")].Content)
	for _, want := range []string{
		"script-security 2",
		"auth-user-pass-verify " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-auth.sh") + " via-env",
		"verify-client-cert none",
		"username-as-common-name",
		"ca " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem"),
		"cert " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-cert.pem"),
		"key " + filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-key.pem"),
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("openvpn conf missing %q:\n%s", want, conf)
		}
	}
	caPEM := files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem")].Content
	certPEM := files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-cert.pem")].Content
	caBlock, _ := pem.Decode(caPEM)
	certBlock, _ := pem.Decode(certPEM)
	if caBlock == nil || certBlock == nil {
		t.Fatal("generated PEM does not decode")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !caCert.IsCA {
		t.Fatalf("generated CA invalid: %v", err)
	}
	serverCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := serverCert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("server cert not signed by generated CA: %v", err)
	}
	authScript := string(files[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-auth.sh")].Content)
	if !strings.Contains(authScript, `if [ -z "${username:-}" ]`) || !strings.Contains(authScript, "exit 1") {
		t.Fatalf("auth script does not fail closed:\n%s", authScript)
	}
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	caAgain := drv.Files()[filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-ca.pem")].Content
	if string(caAgain) != string(caPEM) {
		t.Fatal("generated CA rotated on second reconcile")
	}
}

func TestWave3BIKEv2CertGeneratedWithServerIDSAN(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	inb := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	files := drv.Files()
	conf := string(files[filepath.Join(root, "etc", "swanctl", "conf.d", "mixgate-ikev2-11.conf")].Content)
	if !strings.Contains(conf, "auth = pubkey") || !strings.Contains(conf, "certs = mixgate-11-cert.pem") || !strings.Contains(conf, "auth = eap-mschapv2") {
		t.Fatalf("ikev2 conf missing auth directives:\n%s", conf)
	}
	certBlock, _ := pem.Decode(files[filepath.Join(root, "etc", "swanctl", "x509", "mixgate-11-cert.pem")].Content)
	if certBlock == nil {
		t.Fatal("generated ikev2 cert does not decode")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "vpn.example.com" {
		t.Fatalf("ikev2 cert SAN = %v", cert.DNSNames)
	}
}

func TestWave3BStopAllStopsServices(t *testing.T) {
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), drv)
	inbounds := []agenthub.SyncInbound{
		wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"}),
		wave3bInbound(12, "openvpn", OpenVPNSettings{}, ClientConfig{Username: "alice", Password: "secret1"}),
	}
	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StopAllWithError(); err != nil {
		t.Fatal(err)
	}
	stopped := strings.Join(drv.Stopped(), ",")
	for _, svc := range []string{"openvpn-server@mixgate-12", "strongswan", "swanctl", "xl2tpd"} {
		if !strings.Contains(stopped, svc) {
			t.Fatalf("StopAll did not stop %s, stopped %s", svc, stopped)
		}
	}
	if len(mgr.ActiveInbounds()) != 0 {
		t.Fatalf("active not cleared after StopAll: %v", mgr.ActiveInbounds())
	}
	if err := mgr.Reconcile(inbounds); err != nil {
		t.Fatal(err)
	}
	drv.StopErr = errors.New("systemctl refused")
	if err := mgr.StopAllWithError(); err == nil {
		t.Fatal("StopAll swallowed stop failure")
	}
	if len(mgr.ActiveInbounds()) != 3 {
		t.Fatalf("active cleared despite stop failure: %v", mgr.ActiveInbounds())
	}
}

func TestWave3BDeleteInboundCleansFilesAndStopsService(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	l2tp := wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice", Password: "secret1"})
	ike := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"})
	ovpn := wave3bInbound(12, "openvpn", OpenVPNSettings{}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{l2tp, ike, ovpn}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reconcile([]agenthub.SyncInbound{l2tp}); err != nil {
		t.Fatal(err)
	}
	for path := range drv.Files() {
		if strings.Contains(path, "mixgate-12") || strings.Contains(path, "mixgate-11") || strings.Contains(path, "mixgate-ikev2-11") {
			t.Fatalf("deleted inbound file remains: %s", path)
		}
	}
	stopped := strings.Join(drv.Stopped(), ",")
	if !strings.Contains(stopped, "openvpn-server@mixgate-12") {
		t.Fatalf("deleted openvpn service not stopped: %s", stopped)
	}
	if strings.Contains(stopped, "strongswan") || strings.Contains(stopped, "xl2tpd") {
		t.Fatalf("still-active l2tp services stopped: %s", stopped)
	}
	if err := mgr.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	if len(drv.Files()) != 0 {
		t.Fatalf("files remain after deleting all inbounds: %v", drv.Files())
	}
	stopped = strings.Join(drv.Stopped(), ",")
	if !strings.Contains(stopped, "strongswan") || !strings.Contains(stopped, "xl2tpd") {
		t.Fatalf("l2tp services not stopped after delete: %s", stopped)
	}
}

func TestWave3BOrphanCleanupAfterRestart(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	seed := []RenderedFile{
		{Path: filepath.Join(root, "etc", "openvpn", "server", "mixgate-99.conf"), Content: []byte("port 1194\n"), Perm: 0o600},
		{Path: filepath.Join(root, "etc", "openvpn", "server", "mixgate-99.users"), Content: []byte("alice:secret1\n"), Perm: 0o600},
		{Path: filepath.Join(root, "etc", "openvpn", "server", "other.conf"), Content: []byte("port 1195\n"), Perm: 0o600},
		{Path: filepath.Join(root, "etc", "swanctl", "private", "mixgate-98-key.pem"), Content: []byte("key"), Perm: 0o600},
		{Path: filepath.Join(root, "etc", "ppp", "chap-secrets"), Content: []byte(managedMarker + "\nalice * secret1 *\n"), Perm: 0o600},
		{Path: filepath.Join(root, "etc", "ppp", "options.xl2tpd.97"), Content: []byte("auth\n"), Perm: 0o644},
	}
	if err := drv.ApplyFiles(seed); err != nil {
		t.Fatal(err)
	}
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	if err := mgr.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	files := drv.Files()
	if len(files) != 1 {
		t.Fatalf("orphan cleanup left %v", files)
	}
	if _, ok := files[filepath.Join(root, "etc", "openvpn", "server", "other.conf")]; !ok {
		t.Fatalf("unmanaged file removed: %v", files)
	}
	adminChap := []RenderedFile{{Path: filepath.Join(root, "etc", "ppp", "chap-secrets"), Content: []byte("bob * secret2 *\n"), Perm: 0o600}}
	if err := drv.ApplyFiles(adminChap); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := drv.Files()[filepath.Join(root, "etc", "ppp", "chap-secrets")]; !ok {
		t.Fatal("admin chap-secrets without mixgate marker removed")
	}
}

func TestWave3BCorruptJSONPreservesPeers(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	good := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{good}); err != nil {
		t.Fatal(err)
	}
	before := drv.Files()
	corruptClient := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"})
	corruptClient.Clients = append(corruptClient.Clients, agenthub.SyncClient{ClientID: 99, Enabled: true, Config: json.RawMessage(`{"username":`)})
	if err := mgr.Reconcile([]agenthub.SyncInbound{corruptClient}); err == nil || !strings.Contains(err.Error(), "client 99") {
		t.Fatalf("corrupt client config not reported: %v", err)
	}
	corruptSettings := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: "secret1"})
	corruptSettings.Settings = json.RawMessage(`{"server_id":`)
	if err := mgr.Reconcile([]agenthub.SyncInbound{corruptSettings}); err == nil {
		t.Fatal("corrupt settings accepted")
	}
	emptyPassword := wave3bInbound(11, "ikev2", IKEv2Settings{ServerID: "vpn.example.com"}, ClientConfig{Username: "alice", Password: ""})
	if err := mgr.Reconcile([]agenthub.SyncInbound{emptyPassword}); err == nil {
		t.Fatal("enabled client with empty password silently dropped")
	}
	unknown := wave3bInbound(11, "wireguard", IKEv2Settings{}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{unknown}); err == nil {
		t.Fatal("unknown classic protocol silently ignored")
	}
	after := drv.Files()
	if len(after) != len(before) {
		t.Fatalf("last-known-good files changed: %v", after)
	}
	for path, f := range before {
		if string(after[path].Content) != string(f.Content) {
			t.Fatalf("file %s mutated by corrupt reconcile", path)
		}
	}
	conf := string(after[filepath.Join(root, "etc", "swanctl", "conf.d", "mixgate-ikev2-11.conf")].Content)
	if !strings.Contains(conf, `id = "alice"`) {
		t.Fatalf("existing peer dropped after corrupt sync:\n%s", conf)
	}
	if mgr.ActiveInbounds()[11] != "ikev2" {
		t.Fatalf("active state lost: %v", mgr.ActiveInbounds())
	}
}

func TestWave3BApplyAndReloadFailureDoNotMarkActive(t *testing.T) {
	drv := NewMemoryDriver()
	drv.ApplyErr = errors.New("disk full")
	mgr := NewManagerWithRoot(t.TempDir(), t.TempDir(), drv)
	inb := wave3bInbound(10, "l2tp_ipsec", L2TPSettings{PSK: "psk123"}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("apply failure swallowed: %v", err)
	}
	if len(mgr.ActiveInbounds()) != 0 {
		t.Fatalf("inbound marked active after apply failure: %v", mgr.ActiveInbounds())
	}
	drv.ApplyErr = nil
	drv.ReloadErr = errors.New("daemon refused reload")
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err == nil || !strings.Contains(err.Error(), "daemon refused reload") {
		t.Fatalf("reload failure swallowed: %v", err)
	}
	if len(mgr.ActiveInbounds()) != 0 {
		t.Fatalf("inbound marked active after reload failure: %v", mgr.ActiveInbounds())
	}
	drv.ReloadErr = nil
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	if mgr.ActiveInbounds()[10] != "l2tp_ipsec" {
		t.Fatalf("inbound not active after successful retry: %v", mgr.ActiveInbounds())
	}
}

func TestWave3BOpenVPNAuthScriptExecutes(t *testing.T) {
	root := t.TempDir()
	drv := NewMemoryDriver()
	mgr := NewManagerWithRoot(t.TempDir(), root, drv)
	inb := wave3bInbound(12, "openvpn", OpenVPNSettings{}, ClientConfig{Username: "alice", Password: "secret1"})
	if err := mgr.Reconcile([]agenthub.SyncInbound{inb}); err != nil {
		t.Fatal(err)
	}
	files := drv.Files()
	usersPath := filepath.Join(root, "etc", "openvpn", "server", "mixgate-12.users")
	authPath := filepath.Join(root, "etc", "openvpn", "server", "mixgate-12-auth.sh")
	for _, path := range []string{usersPath, authPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, files[path].Content, files[path].Perm); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		username string
		password string
		allowed  bool
	}{
		{"alice", "secret1", true},
		{"alice", "wrong", false},
		{"mallory", "secret1", false},
		{"", "", false},
		{"alice", "", false},
	}
	for _, tc := range cases {
		cmd := exec.Command("/bin/sh", authPath)
		cmd.Env = append(os.Environ(), "username="+tc.username, "password="+tc.password)
		err := cmd.Run()
		if tc.allowed && err != nil {
			t.Fatalf("valid credentials rejected: %v", err)
		}
		if !tc.allowed && err == nil {
			t.Fatalf("credentials %q/%q accepted", tc.username, tc.password)
		}
	}
}
