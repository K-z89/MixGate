package xray

import (
	"encoding/json"
	"testing"

	"mixgate/internal/agenthub"
)

func buildEntry(t *testing.T, id int64, protocol, settings string) map[string]any {
	t.Helper()
	entry, ok := BuildOutboundEntry(agenthub.SyncOutbound{
		OutboundID: id,
		Protocol:   protocol,
		Enabled:    true,
		Settings:   json.RawMessage(settings),
	})
	if !ok {
		t.Fatalf("BuildOutboundEntry(%s) not ok", protocol)
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func settingsOf(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	settings, ok := entry["settings"].(map[string]any)
	if !ok {
		t.Fatalf("settings missing in %+v", entry)
	}
	return settings
}

func firstServer(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	servers, ok := settingsOf(t, entry)["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("servers missing in %+v", entry)
	}
	server, ok := servers[0].(map[string]any)
	if !ok {
		t.Fatalf("server malformed in %+v", entry)
	}
	return server
}

func TestBuildOutboundEntryWireGuardMTUAndPresharedKey(t *testing.T) {
	entry := buildEntry(t, 5, "wireguard", `{"secretKey":"secret","publicKey":"public","presharedKey":"psk","endpoint":"vpn.example.com:51820","localAddresses":["10.0.0.2/32"],"provider":"nordvpn","countryCode":"NL"}`)
	if entry["protocol"] != "wireguard" || entry["tag"] != "out_5" {
		t.Fatalf("entry = %+v", entry)
	}
	settings := settingsOf(t, entry)
	if settings["mtu"] != float64(1280) {
		t.Fatalf("mtu = %v, want 1280", settings["mtu"])
	}
	peers, ok := settings["peers"].([]any)
	if !ok || len(peers) != 1 {
		t.Fatalf("peers = %+v", settings["peers"])
	}
	peer := peers[0].(map[string]any)
	if peer["preSharedKey"] != "psk" || peer["publicKey"] != "public" {
		t.Fatalf("peer = %+v", peer)
	}
}

func TestBuildOutboundEntryTorRendersLoopbackSocks(t *testing.T) {
	entry := buildEntry(t, 12, "tor", `{"provider":"tor"}`)
	if entry["protocol"] != "socks" {
		t.Fatalf("tor protocol = %v, want socks", entry["protocol"])
	}
	server := firstServer(t, entry)
	if server["address"] != "127.0.0.1" || server["port"] != float64(agenthub.TorSocksPort(12, 0)) {
		t.Fatalf("tor server = %+v", server)
	}
	custom := buildEntry(t, 12, "tor", `{"socksPort":19999,"provider":"tor"}`)
	if got := firstServer(t, custom)["port"]; got != float64(19999) {
		t.Fatalf("custom tor port = %v", got)
	}
}

func TestBuildOutboundEntryFreedomAndBlackhole(t *testing.T) {
	freedom := buildEntry(t, 1, "freedom", `{"domainStrategy":"IPIfNonMatch"}`)
	if freedom["protocol"] != "freedom" || settingsOf(t, freedom)["domainStrategy"] != "IPIfNonMatch" {
		t.Fatalf("freedom = %+v", freedom)
	}
	blackhole := buildEntry(t, 2, "blackhole", `{}`)
	if blackhole["protocol"] != "blackhole" {
		t.Fatalf("blackhole = %+v", blackhole)
	}
}

func TestBuildOutboundEntrySocksAndHTTP(t *testing.T) {
	for _, protocol := range []string{"socks", "http"} {
		entry := buildEntry(t, 3, protocol, `{"address":"proxy.example.com","port":8080,"username":"user","password":"pass"}`)
		if entry["protocol"] != protocol {
			t.Fatalf("%s protocol = %v", protocol, entry["protocol"])
		}
		server := firstServer(t, entry)
		if server["address"] != "proxy.example.com" || server["port"] != float64(8080) {
			t.Fatalf("%s server = %+v", protocol, server)
		}
		users, ok := server["users"].([]any)
		if !ok || len(users) != 1 {
			t.Fatalf("%s users = %+v", protocol, server["users"])
		}
		user := users[0].(map[string]any)
		if user["user"] != "user" || user["pass"] != "pass" {
			t.Fatalf("%s user = %+v", protocol, user)
		}
	}
}

func TestBuildOutboundEntryTrojan(t *testing.T) {
	entry := buildEntry(t, 4, "trojan", `{"address":"trojan.example.com","port":443,"password":"secret","transport":"ws","security":"tls","sni":"trojan.example.com","path":"/ws","host":"cdn.example.com","alpn":"h2,http/1.1","fingerprint":"chrome"}`)
	if entry["protocol"] != "trojan" {
		t.Fatalf("trojan = %+v", entry)
	}
	server := firstServer(t, entry)
	if server["address"] != "trojan.example.com" || server["password"] != "secret" {
		t.Fatalf("trojan server = %+v", server)
	}
	stream, ok := entry["streamSettings"].(map[string]any)
	if !ok || stream["network"] != "ws" || stream["security"] != "tls" {
		t.Fatalf("trojan stream = %+v", entry["streamSettings"])
	}
	tlsSettings, ok := stream["tlsSettings"].(map[string]any)
	if !ok || tlsSettings["serverName"] != "trojan.example.com" {
		t.Fatalf("trojan tls = %+v", stream["tlsSettings"])
	}
	alpn, ok := tlsSettings["alpn"].([]any)
	if !ok || len(alpn) != 2 {
		t.Fatalf("trojan alpn = %+v", tlsSettings["alpn"])
	}
	defaults := buildEntry(t, 4, "trojan", `{"address":"trojan.example.com","port":443,"password":"secret"}`)
	stream = defaults["streamSettings"].(map[string]any)
	if stream["network"] != "raw" || stream["security"] != "tls" {
		t.Fatalf("trojan defaults stream = %+v", stream)
	}
}

func TestBuildOutboundEntryShadowsocks(t *testing.T) {
	entry := buildEntry(t, 6, "shadowsocks", `{"address":"ss.example.com","port":8388,"method":"aes-256-gcm","password":"secret"}`)
	if entry["protocol"] != "shadowsocks" {
		t.Fatalf("shadowsocks = %+v", entry)
	}
	server := firstServer(t, entry)
	if server["method"] != "aes-256-gcm" || server["password"] != "secret" || server["port"] != float64(8388) {
		t.Fatalf("shadowsocks server = %+v", server)
	}
}

func TestBuildOutboundEntryRejectsInvalid(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		settings string
	}{
		{"socks", `{"address":"","port":1080}`},
		{"trojan", `{"address":"x.example.com","port":443}`},
		{"shadowsocks", `{"address":"x.example.com","port":8388,"method":"aes-256-gcm"}`},
		{"unknown", `{}`},
	} {
		if _, ok := BuildOutboundEntry(agenthub.SyncOutbound{OutboundID: 9, Protocol: tc.protocol, Enabled: true, Settings: json.RawMessage(tc.settings)}); ok {
			t.Fatalf("%s invalid settings must not render", tc.protocol)
		}
	}
}

func TestBuildOutboundEntryWireGuardIPv4SafeAndReservedValidation(t *testing.T) {
	entry := buildEntry(t, 6, "wireguard", `{"secretKey":"secret","publicKey":"public","endpoint":"vpn.example.com:51820","localAddresses":["fd00::2/128","10.0.0.2/32"],"reserved":[1,2,3],"mtu":99999}`)
	settings := settingsOf(t, entry)
	addresses, ok := settings["address"].([]any)
	if !ok || len(addresses) != 1 || addresses[0] != "10.0.0.2/32" {
		t.Fatalf("address = %+v, want IPv4 only", settings["address"])
	}
	if settings["mtu"] != float64(9000) {
		t.Fatalf("mtu = %v, want clamped 9000", settings["mtu"])
	}
	if _, ok := BuildOutboundEntry(agenthub.SyncOutbound{OutboundID: 7, Protocol: "wireguard", Enabled: true, Settings: json.RawMessage(`{"secretKey":"s","publicKey":"p","endpoint":"vpn.example.com:51820","localAddresses":["fd00::2/128"]}`)}); ok {
		t.Fatal("IPv6-only wireguard outbound must not render")
	}
	if _, ok := BuildOutboundEntry(agenthub.SyncOutbound{OutboundID: 8, Protocol: "wireguard", Enabled: true, Settings: json.RawMessage(`{"secretKey":"s","publicKey":"p","endpoint":"vpn.example.com:51820","localAddresses":["10.0.0.2/32"],"reserved":[1,2]}`)}); ok {
		t.Fatal("invalid reserved length must not render")
	}
}
