package tunnelengine

import (
	"bytes"
	"context"
	"testing"

	"mixgate/internal/agenthub"
)

func TestWave1UDPDataFrameAuthentication(t *testing.T) {
	psk := "wave1-tunnel-psk"
	payload := []byte("hello-udp")
	frame := encodeUDPDataFrame(psk, udpDataToIran, 424242, payload)
	sid, got, ok := decodeUDPDataFrame(psk, frame, udpDataToIran)
	if !ok || sid != 424242 || !bytes.Equal(got, payload) {
		t.Fatalf("valid frame rejected: ok=%v sid=%d payload=%q", ok, sid, got)
	}
	if _, _, ok := decodeUDPDataFrame("wrong-psk", frame, udpDataToIran); ok {
		t.Fatal("frame with wrong PSK accepted")
	}
	forged := append([]byte(nil), frame...)
	forged[8] ^= 0xff
	if _, _, ok := decodeUDPDataFrame(psk, forged, udpDataToIran); ok {
		t.Fatal("forged payload frame accepted")
	}
	forgedTag := append([]byte(nil), frame...)
	forgedTag[len(forgedTag)-1] ^= 0xff
	if _, _, ok := decodeUDPDataFrame(psk, forgedTag, udpDataToIran); ok {
		t.Fatal("forged tag frame accepted")
	}
	if _, _, ok := decodeUDPDataFrame(psk, frame, udpDataToKharej); ok {
		t.Fatal("frame accepted for wrong direction type")
	}
	legacy := append([]byte(nil), frame[:8+len(payload)]...)
	if _, _, ok := decodeUDPDataFrame(psk, legacy, udpDataToIran); ok {
		t.Fatal("legacy unauthenticated frame accepted")
	}
}

func TestWave1UDPSessionIDsRandomNonzeroUnique(t *testing.T) {
	existing := make(map[uint32]*rawUDPClientEntry)
	seen := make(map[uint32]bool)
	sequential := 0
	var prev uint32
	for i := 0; i < 256; i++ {
		id, err := randomUDPSessionID(existing)
		if err != nil {
			t.Fatal(err)
		}
		if id == 0 {
			t.Fatal("session id 0 allocated")
		}
		if seen[id] {
			t.Fatalf("duplicate session id %d", id)
		}
		if i > 0 && id == prev+1 {
			sequential++
		}
		seen[id] = true
		existing[id] = &rawUDPClientEntry{}
		prev = id
	}
	if sequential > 2 {
		t.Fatalf("session ids look sequential: %d consecutive increments", sequential)
	}
}

func TestWave1UDPReverseEmptyPSKFailsClosed(t *testing.T) {
	_, err := startRawUDPReverseTunnel(context.Background(), agenthub.SyncTunnelItem{Protocol: "udp_reverse", Role: "iran", ListenPort: 0}, &tunnelRuntimeStats{})
	if err == nil {
		t.Fatal("reverse UDP tunnel started without PSK, want fail-closed error")
	}
}
