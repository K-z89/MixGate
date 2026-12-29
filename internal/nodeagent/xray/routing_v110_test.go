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

func flatSettings(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	settings := settingsOf(t, entry)
	for _, removed := range []string{"servers", "vnext", "users"} {
		if _, ok := settings[removed]; ok {
			t.Fatalf("settings must not contain %q in %+v", removed, entry)
		}
	}
	if _, ok := settings["address"]; !ok {
		t.Fatalf("settings.address missing in %+v", entry)
	}
	if _, ok := settings["port"]; !ok {
		t.Fatalf("settings.port missing in %+v", entry)
	}
	return settings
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
	settings := flatSettings(t, entry)
	if settings["address"] != "127.0.0.1" || settings["port"] != float64(agenthub.TorSocksPort(12, 0)) {
		t.Fatalf("tor settings = %+v", settings)
	}
	if _, ok := settings["user"]; ok {
		t.Fatalf("tor settings must not contain user: %+v", settings)
	}
	if _, ok := settings["pass"]; ok {
		t.Fatalf("tor settings must not contain pass: %+v", settings)
	}
	custom := buildEntry(t, 12, "tor", `{"socksPort":19999,"provider":"tor"}`)
	if got := flatSettings(t, custom)["port"]; got != float64(19999) {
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
		settings := flatSettings(t, entry)
		if settings["address"] != "proxy.example.com" || settings["port"] != float64(8080) {
			t.Fatalf("%s settings = %+v", protocol, settings)
		}
		if settings["user"] != "user" || settings["pass"] != "pass" {
			t.Fatalf("%s auth = %+v", protocol, settings)
		}
	}
}

func TestBuildOutboundEntrySocksAndHTTPNoAuthAndHTTPHeaders(t *testing.T) {
	for _, protocol := range []string{"socks", "http"} {
		entry := buildEntry(t, 3, protocol, `{"address":"proxy.example.com","port":8080}`)
		settings := flatSettings(t, entry)
		if _, ok := settings["user"]; ok {
			t.Fatalf("%s settings must not contain user without auth: %+v", protocol, settings)
		}
		if _, ok := settings["pass"]; ok {
			t.Fatalf("%s settings must not contain pass without auth: %+v", protocol, settings)
		}
		if _, ok := settings["headers"]; ok {
			t.Fatalf("%s settings must not contain headers when unset: %+v", protocol, settings)
		}
	}
	partial := buildEntry(t, 3, "socks", `{"address":"proxy.example.com","port":1080,"username":"only-user","udp":true}`)
	settings := flatSettings(t, partial)
	if settings["user"] != "only-user" || settings["udp"] != true {
		t.Fatalf("socks partial auth settings = %+v", settings)
	}
	if _, ok := settings["pass"]; ok {
		t.Fatalf("socks settings must not contain pass when unset: %+v", settings)
	}
	withHeaders := buildEntry(t, 3, "http", `{"address":"proxy.example.com","port":8080,"username":"user","password":"pass","headers":{"X-Custom":"value","Proxy-Authorization":"Basic abc"}}`)
	settings = flatSettings(t, withHeaders)
	headers, ok := settings["headers"].(map[string]any)
	if !ok || headers["X-Custom"] != "value" || headers["Proxy-Authorization"] != "Basic abc" {
		t.Fatalf("http headers = %+v", settings["headers"])
	}
	if settings["user"] != "user" || settings["pass"] != "pass" {
		t.Fatalf("http auth with headers = %+v", settings)
	}
}

func TestBuildOutboundEntryVLESSAndVMessFlat(t *testing.T) {
	vless := buildEntry(t, 10, "vless", `{"address":"vless.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","encryption":"none","transport":"raw","security":"reality","sni":"vless.example.com","publicKey":"pub","shortId":"abcd"}`)
	settings := flatSettings(t, vless)
	if settings["address"] != "vless.example.com" || settings["port"] != float64(443) || settings["id"] != "11111111-2222-3333-4444-555555555555" || settings["flow"] != "xtls-rprx-vision" || settings["encryption"] != "none" {
		t.Fatalf("vless settings = %+v", settings)
	}
	vmess := buildEntry(t, 11, "vmess", `{"address":"vmess.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","alterId":0,"security":"auto","transport":"ws","path":"/ws","tls":true,"sni":"vmess.example.com"}`)
	settings = flatSettings(t, vmess)
	if settings["address"] != "vmess.example.com" || settings["port"] != float64(443) || settings["id"] != "11111111-2222-3333-4444-555555555555" || settings["alterId"] != float64(0) || settings["security"] != "auto" {
		t.Fatalf("vmess settings = %+v", settings)
	}
}

func TestBuildOutboundEntryTrojan(t *testing.T) {
	entry := buildEntry(t, 4, "trojan", `{"address":"trojan.example.com","port":443,"password":"secret","transport":"ws","security":"tls","sni":"trojan.example.com","path":"/ws","host":"cdn.example.com","alpn":"h2,http/1.1","fingerprint":"chrome"}`)
	if entry["protocol"] != "trojan" {
		t.Fatalf("trojan = %+v", entry)
	}
	settings := flatSettings(t, entry)
	if settings["address"] != "trojan.example.com" || settings["port"] != float64(443) || settings["password"] != "secret" {
		t.Fatalf("trojan settings = %+v", settings)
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
	entry := buildEntry(t, 6, "shadowsocks", `{"address":"ss.example.com","port":8388,"method":"aes-256-gcm","password":"secret","udp":true}`)
	if entry["protocol"] != "shadowsocks" {
		t.Fatalf("shadowsocks = %+v", entry)
	}
	settings := flatSettings(t, entry)
	if settings["address"] != "ss.example.com" || settings["method"] != "aes-256-gcm" || settings["password"] != "secret" || settings["port"] != float64(8388) || settings["network"] != "tcp,udp" {
		t.Fatalf("shadowsocks settings = %+v", settings)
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
