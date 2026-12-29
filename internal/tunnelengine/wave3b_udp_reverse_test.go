package tunnelengine

import (
	"net"
	"testing"
	"time"
)

func TestWave3BUDPKeepaliveAuthentication(t *testing.T) {
	psk := "wave3b-tunnel-psk"
	frame := encodeUDPKeepalive(psk, udpKeepaliveToKharej, 777)
	sid, ok := decodeUDPKeepalive(psk, frame, udpKeepaliveToKharej)
	if !ok || sid != 777 {
		t.Fatalf("valid keepalive rejected: ok=%v sid=%d", ok, sid)
	}
	if _, ok := decodeUDPKeepalive("wrong-psk", frame, udpKeepaliveToKharej); ok {
		t.Fatal("keepalive with wrong PSK accepted")
	}
	forged := append([]byte(nil), frame...)
	forged[len(forged)-1] ^= 0xff
	if _, ok := decodeUDPKeepalive(psk, forged, udpKeepaliveToKharej); ok {
		t.Fatal("forged keepalive accepted")
	}
	if _, ok := decodeUDPKeepalive(psk, frame, udpKeepaliveToIran); ok {
		t.Fatal("keepalive accepted for wrong direction type")
	}
	dataFrame := encodeUDPDataFrame(psk, udpKeepaliveToKharej, 777, []byte("payload"))
	if _, ok := decodeUDPKeepalive(psk, dataFrame, udpKeepaliveToKharej); ok {
		t.Fatal("keepalive with payload accepted")
	}
	legacy := append([]byte(nil), frame[:8]...)
	if _, ok := decodeUDPKeepalive(psk, legacy, udpKeepaliveToKharej); ok {
		t.Fatal("legacy unauthenticated keepalive accepted")
	}
}

func TestWave3BUDPActivityRefreshPastIdleThreshold(t *testing.T) {
	start := time.Unix(1700000000, 0)
	sess := &rawUDPForeignSess{}
	touchUDPForeignSess(sess, start)
	ingressAt := start.Add(90 * time.Second)
	touchUDPForeignSess(sess, ingressAt)
	egressCheckAt := start.Add(3 * time.Minute)
	if udpSessionExpired(sess.lastActive.Load(), egressCheckAt, udpSessionIdleTTL) {
		t.Fatal("session expired despite ingress refresh inside idle TTL")
	}
	sessions := map[uint32]*rawUDPForeignSess{11: sess}
	if reaped := reapExpiredForeignSessions(sessions, egressCheckAt); reaped != 0 || len(sessions) != 1 {
		t.Fatalf("active session reaped: reaped=%d remaining=%d", reaped, len(sessions))
	}
	egressAt := egressCheckAt
	touchUDPForeignSess(sess, egressAt)
	if udpSessionExpired(sess.lastActive.Load(), egressAt.Add(90*time.Second), udpSessionIdleTTL) {
		t.Fatal("session expired despite egress refresh inside idle TTL")
	}
	deadAt := egressAt.Add(udpSessionIdleTTL + time.Second)
	if reaped := reapExpiredForeignSessions(sessions, deadAt); reaped != 1 || len(sessions) != 0 {
		t.Fatalf("dead session not reaped: reaped=%d remaining=%d", reaped, len(sessions))
	}
}

func TestWave3BUDPKeepaliveRefreshesKnownSessionOnly(t *testing.T) {
	psk := "wave3b-tunnel-psk"
	start := time.Unix(1700000000, 0)
	sess := &rawUDPForeignSess{}
	touchUDPForeignSess(sess, start)
	sessions := map[uint32]*rawUDPForeignSess{22: sess}
	keepaliveAt := start.Add(100 * time.Second)
	ack, ok := handleForeignKeepalive(sessions, psk, encodeUDPKeepalive(psk, udpKeepaliveToKharej, 22), keepaliveAt)
	if !ok {
		t.Fatal("keepalive for known session rejected")
	}
	if sid, ok := decodeUDPKeepalive(psk, ack, udpKeepaliveToIran); !ok || sid != 22 {
		t.Fatalf("keepalive ack invalid: ok=%v sid=%d", ok, sid)
	}
	pastOriginalIdle := start.Add(3 * time.Minute)
	if reaped := reapExpiredForeignSessions(sessions, pastOriginalIdle); reaped != 0 {
		t.Fatal("session reaped despite keepalive refresh")
	}
	if _, ok := handleForeignKeepalive(sessions, psk, encodeUDPKeepalive(psk, udpKeepaliveToKharej, 999), keepaliveAt); ok {
		t.Fatal("keepalive for unknown session accepted")
	}
	if len(sessions) != 1 {
		t.Fatalf("keepalive created a session: %v", sessions)
	}
	if _, ok := handleForeignKeepalive(sessions, "wrong-psk", encodeUDPKeepalive(psk, udpKeepaliveToKharej, 22), keepaliveAt); ok {
		t.Fatal("unauthenticated keepalive accepted")
	}
	deadAt := keepaliveAt.Add(udpSessionIdleTTL + time.Second)
	if reaped := reapExpiredForeignSessions(sessions, deadAt); reaped != 1 || len(sessions) != 0 {
		t.Fatalf("session not reaped after keepalives stop: reaped=%d remaining=%d", reaped, len(sessions))
	}
}

func TestWave3BUDPIranSessionsReapedAndKeepaliveTargetsBounded(t *testing.T) {
	start := time.Unix(1700000000, 0)
	freshAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}
	staleAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 5001}
	fresh := &rawUDPClientEntry{addr: freshAddr}
	touchUDPClientEntry(fresh, start.Add(9*time.Minute))
	stale := &rawUDPClientEntry{addr: staleAddr}
	touchUDPClientEntry(stale, start)
	r := &rawUDPReverseRunner{
		idToClient: map[uint32]*rawUDPClientEntry{31: fresh, 32: stale},
		addrToID:   map[string]uint32{freshAddr.String(): 31, staleAddr.String(): 32},
	}
	now := start.Add(udpSessionMaxIdle + time.Second)
	targets := r.iranKeepaliveTargets(now)
	if len(targets) != 1 || targets[0] != 31 {
		t.Fatalf("keepalive targets not bounded to live sessions: %v", targets)
	}
	if reaped := r.reapExpiredIranSessions(now); reaped != 1 {
		t.Fatalf("expected 1 stale iran session reaped, got %d", reaped)
	}
	if len(r.idToClient) != 1 || len(r.addrToID) != 1 {
		t.Fatalf("iran session maps leaked: idToClient=%v addrToID=%v", r.idToClient, r.addrToID)
	}
	if _, ok := r.idToClient[31]; !ok {
		t.Fatal("live iran session reaped")
	}
	deadAt := start.Add(9 * time.Minute).Add(udpSessionMaxIdle + time.Second)
	if reaped := r.reapExpiredIranSessions(deadAt); reaped != 1 || len(r.idToClient) != 0 || len(r.addrToID) != 0 {
		t.Fatalf("dead iran session not fully reaped: reaped=%d idToClient=%v addrToID=%v", reaped, r.idToClient, r.addrToID)
	}
}

func TestWave3BUDPPeerActivityRefresh(t *testing.T) {
	peer := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 6000}
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.21"), Port: 6000}
	now := time.Now()
	r := &rawUDPReverseRunner{peerAddr: peer, peerLastSeen: now.Add(-20 * time.Second)}
	if r.refreshPeerActivity(other, now) {
		t.Fatal("peer activity refreshed from wrong address")
	}
	if !r.refreshPeerActivity(peer, now) {
		t.Fatal("peer activity not refreshed from authenticated peer address")
	}
	if r.getPeerAddr() == nil {
		t.Fatal("peer expired despite activity refresh")
	}
	r.peerLastSeen = now.Add(-udpPeerIdleTTL - time.Second)
	if r.refreshPeerActivity(peer, now) {
		t.Fatal("expired peer resurrected by activity refresh")
	}
	if r.getPeerAddr() != nil {
		t.Fatal("expired peer still returned")
	}
}
