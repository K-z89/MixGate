package external

import (
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func multiForwardItem(engine, role string) agenthub.SyncTunnelItem {
	return agenthub.SyncTunnelItem{
		TunnelID: 42, Name: "multi", Engine: engine, Mode: "tcp", Role: role,
		ListenPort: 31001, TargetPort: 443, TransportPort: 41001,
		PeerHost: "198.51.100.55", MTU: 1280, PSK: "abcdef0123456789",
		CarryTCP: true, CarryUDP: true,
		Forwards: []agenthub.SyncTunnelForward{
			{InboundID: 11, InboundTag: "in-a", InboundProtocol: "vless", Domain: "a.example.com", ListenPort: 31001, TargetHost: "127.0.0.1", TargetPort: 443},
			{InboundID: 12, InboundTag: "in-b", InboundProtocol: "wireguard", Domain: "b.example.com", ListenPort: 31002, TargetHost: "127.0.0.1", TargetPort: 51820},
		},
	}
}

func TestMultiForwardBackhaulConfig(t *testing.T) {
	conf, err := GenerateBackhaulTOML(multiForwardItem("backhaul", "iran"), 0, "", "")
	if err != nil {
		t.Fatalf("backhaul conf: %v", err)
	}
	for _, want := range []string{"31001=443", "31002=51820"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("backhaul conf missing %q:\n%s", want, conf)
		}
	}
}

func TestMultiForwardRatholeConfig(t *testing.T) {
	iran, err := GenerateRatholeTOML(multiForwardItem("rathole", "iran"), "", "")
	if err != nil {
		t.Fatalf("rathole iran conf: %v", err)
	}
	for _, want := range []string{"_11_tcp", "_12_tcp", "_11_udp", "_12_udp", "31001", "31002"} {
		if !strings.Contains(iran, want) {
			t.Fatalf("rathole iran conf missing %q:\n%s", want, iran)
		}
	}
	foreign, err := GenerateRatholeTOML(multiForwardItem("rathole", "foreign"), "", "")
	if err != nil {
		t.Fatalf("rathole foreign conf: %v", err)
	}
	for _, want := range []string{"_11_tcp", "_12_tcp", "443", "51820"} {
		if !strings.Contains(foreign, want) {
			t.Fatalf("rathole foreign conf missing %q:\n%s", want, foreign)
		}
	}
}

func TestMultiForwardGOSTConfig(t *testing.T) {
	directItem := multiForwardItem("gost", "iran")
	directItem.Mode = "direct"
	direct, err := GenerateGOSTYAML(directItem, 0)
	if err != nil {
		t.Fatalf("gost direct conf: %v", err)
	}
	for _, want := range []string{"31001", "31002", "443", "51820"} {
		if !strings.Contains(direct, want) {
			t.Fatalf("gost direct conf missing %q:\n%s", want, direct)
		}
	}
	relayItem := multiForwardItem("gost", "foreign")
	relayItem.Mode = "relay+tcp"
	relay, err := GenerateGOSTYAML(relayItem, 0)
	if err != nil {
		t.Fatalf("gost relay conf: %v", err)
	}
	for _, want := range []string{"rtcp", "rudp", "443", "51820"} {
		if !strings.Contains(relay, want) {
			t.Fatalf("gost relay conf missing %q:\n%s", want, relay)
		}
	}
}

func TestUDPMuxFrameRoundTrip(t *testing.T) {
	frame := encodeMuxFrame(1, 777, 99, []byte("hello"))
	linkIdx, sessionID, seq, payload, ok := decodeMuxFrame(frame)
	if !ok || linkIdx != 1 || sessionID != 777 || seq != 99 || string(payload) != "hello" {
		t.Fatalf("round trip = %d %d %d %q %v", linkIdx, sessionID, seq, payload, ok)
	}
	if _, _, _, _, ok := decodeMuxFrame([]byte{1, 2, 3}); ok {
		t.Fatalf("short frame accepted")
	}
}

func TestSingleForwardConfigsUnchangedShape(t *testing.T) {
	item := multiForwardItem("rathole", "iran")
	item.Forwards = item.Forwards[:1]
	conf, err := GenerateRatholeTOML(item, "", "")
	if err != nil {
		t.Fatalf("rathole single conf: %v", err)
	}
	if strings.Contains(conf, "_11_tcp") {
		t.Fatalf("single-forward rathole gained multi suffix:\n%s", conf)
	}
}
