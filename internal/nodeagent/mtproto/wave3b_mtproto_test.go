package mtproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/9seconds/mtg/v2/mtglib"

	"mixgate/internal/agenthub"
)

func buildFakeTLSClientHello(t *testing.T, secretHex, host string, sessionSeed byte, createdAt time.Time) []byte {
	t.Helper()
	parsed, err := mtglib.ParseSecret(secretHex)
	if err != nil {
		t.Fatalf("ParseSecret: %v", err)
	}
	sni := []byte{0, 0}
	sni = binary.BigEndian.AppendUint16(sni, uint16(2+1+2+len(host)))
	sni = binary.BigEndian.AppendUint16(sni, uint16(1+2+len(host)))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(host)))
	sni = append(sni, host...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, fakeTLSRandomLen)...)
	body = append(body, 32)
	for i := 0; i < 32; i++ {
		body = append(body, sessionSeed+byte(i))
	}
	body = binary.BigEndian.AppendUint16(body, 4)
	body = append(body, 0x13, 0x01, 0x13, 0x02)
	body = append(body, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(sni)))
	body = append(body, sni...)
	handshake := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{0x16, 0x03, 0x01}
	record = binary.BigEndian.AppendUint16(record, uint16(len(handshake)))
	record = append(record, handshake...)
	digest := hmac.New(sha256.New, parsed.Key[:])
	digest.Write(record)
	computed := digest.Sum(nil)
	tail := make([]byte, 4)
	binary.LittleEndian.PutUint32(tail, uint32(createdAt.Unix()))
	for i := 0; i < fakeTLSRandomLen; i++ {
		var plain byte
		if i >= fakeTLSRandomLen-4 {
			plain = tail[i-(fakeTLSRandomLen-4)]
		}
		record[fakeTLSRandomOffset+i] = computed[i] ^ plain
	}
	return record
}

func fragmentRecord(record []byte, split int) []byte {
	payload := record[5:]
	first := []byte{0x16, 0x03, 0x01}
	first = binary.BigEndian.AppendUint16(first, uint16(split))
	first = append(first, payload[:split]...)
	second := []byte{0x16, 0x03, 0x01}
	second = binary.BigEndian.AppendUint16(second, uint16(len(payload)-split))
	second = append(second, payload[split:]...)
	return append(first, second...)
}

func readServerFlight(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var flight []byte
	for record := 0; record < 3; record++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			t.Fatalf("read server flight header %d: %v", record, err)
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(header[3:])))
		if _, err := io.ReadFull(conn, payload); err != nil {
			t.Fatalf("read server flight payload %d: %v", record, err)
		}
		flight = append(flight, header...)
		flight = append(flight, payload...)
	}
	return flight
}

func readServerFlightBestEffort(conn net.Conn) ([]byte, bool) {
	var flight []byte
	for record := 0; record < 3; record++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return flight, false
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(header[3:])))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return flight, false
		}
		flight = append(flight, header...)
		flight = append(flight, payload...)
	}
	return flight, true
}

func serverFlightMatchesSecret(flight, clientHello []byte, secretHex string) bool {
	parsed, err := mtglib.ParseSecret(secretHex)
	if err != nil || len(flight) < fakeTLSRandomOffset+fakeTLSRandomLen {
		return false
	}
	packet := make([]byte, len(flight))
	copy(packet, flight)
	serverRandom := make([]byte, fakeTLSRandomLen)
	copy(serverRandom, packet[fakeTLSRandomOffset:fakeTLSRandomOffset+fakeTLSRandomLen])
	for i := 0; i < fakeTLSRandomLen; i++ {
		packet[fakeTLSRandomOffset+i] = 0
	}
	digest := hmac.New(sha256.New, parsed.Key[:])
	digest.Write(clientHello[fakeTLSRandomOffset : fakeTLSRandomOffset+fakeTLSRandomLen])
	digest.Write(packet)
	return subtle.ConstantTimeCompare(digest.Sum(nil), serverRandom) == 1
}

func TestAntiReplayCacheRejectsReplayAndIsBounded(t *testing.T) {
	if antiReplayCacheBytes != 1024*1024 {
		t.Fatalf("expected bounded 1MiB anti-replay cache, got %d bytes", antiReplayCacheBytes)
	}
	cache := newAntiReplayCache()
	sessionID := []byte("0123456789abcdef0123456789abcdef")
	if cache.SeenBefore(sessionID) {
		t.Fatalf("first sighting must not be reported as replay")
	}
	if !cache.SeenBefore(sessionID) {
		t.Fatalf("replayed session id must be rejected by anti-replay cache")
	}
	if cache.SeenBefore([]byte("fedcba9876543210fedcba9876543210")) {
		t.Fatalf("distinct session id must not be reported as replay")
	}
	mgr := NewManager()
	if mgr.antiReplayCache == nil {
		t.Fatalf("manager must configure a real anti-replay cache")
	}
	if mgr.antiReplayCache.SeenBefore(sessionID) {
		t.Fatalf("manager cache first sighting must not be replay")
	}
	if !mgr.antiReplayCache.SeenBefore(sessionID) {
		t.Fatalf("manager cache must reject replayed session id")
	}
}

func TestIdentifySecretEndpointMatchesExactSecret(t *testing.T) {
	secretA, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret A: %v", err)
	}
	secretB, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret B: %v", err)
	}
	parsedA, _ := mtglib.ParseSecret(secretA)
	parsedB, _ := mtglib.ParseSecret(secretB)
	epA := &secretEndpoint{secret: secretA, parsed: parsedA, clientIDs: []int64{11}}
	epB := &secretEndpoint{secret: secretB, parsed: parsedB, clientIDs: []int64{22}}
	endpoints := []*secretEndpoint{epA, epB}
	now := time.Now()

	helloB := buildFakeTLSClientHello(t, secretB, "fronting.example.com", 0x40, now)
	if got := identifySecretEndpoint(helloB, endpoints, now); got != epB {
		t.Fatalf("hello for second secret identified as %+v, want endpoint B", got)
	}
	helloA := buildFakeTLSClientHello(t, secretA, "fronting.example.com", 0x80, now)
	if got := identifySecretEndpoint(helloA, endpoints, now); got != epA {
		t.Fatalf("hello for first secret identified as %+v, want endpoint A", got)
	}
	fragmented := fragmentRecord(helloB, 7)
	if got := identifySecretEndpoint(fragmented, endpoints, now); got != epB {
		t.Fatalf("fragmented hello for second secret identified as %+v, want endpoint B", got)
	}
	stale := buildFakeTLSClientHello(t, secretB, "fronting.example.com", 0xc0, now.Add(-time.Minute))
	if got := identifySecretEndpoint(stale, endpoints, now); got != nil {
		t.Fatalf("stale hello must not identify an endpoint, got %+v", got)
	}
	if got := identifySecretEndpoint([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}, endpoints, now); got != nil {
		t.Fatalf("garbage hello must not identify an endpoint, got %+v", got)
	}
}

func TestBuildEndpointSpecsGroupsClientsBySecret(t *testing.T) {
	secretA, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret A: %v", err)
	}
	secretB, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret B: %v", err)
	}
	secretC, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret C: %v", err)
	}
	cfg := func(secret string) json.RawMessage {
		raw, _ := json.Marshal(ClientConfig{Secret: secret})
		return raw
	}
	specs, err := buildEndpointSpecs(secretA, "fronting.example.com", []agenthub.SyncClient{
		{ClientID: 11, Enabled: true, Config: cfg(secretA)},
		{ClientID: 22, Enabled: true, Config: cfg(secretB)},
		{ClientID: 33, Enabled: true, Config: cfg(secretB)},
		{ClientID: 44, Enabled: false, Config: cfg(secretC)},
		{ClientID: 55, Enabled: true},
	})
	if err != nil {
		t.Fatalf("buildEndpointSpecs: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 distinct secret endpoints, got %+v", specs)
	}
	if specs[0].secret != secretA || len(specs[0].clientIDs) != 2 || specs[0].clientIDs[0] != 11 || specs[0].clientIDs[1] != 55 {
		t.Fatalf("inbound secret endpoint grouping wrong: %+v", specs[0])
	}
	if specs[1].secret != secretB || len(specs[1].clientIDs) != 2 || specs[1].clientIDs[0] != 22 || specs[1].clientIDs[1] != 33 {
		t.Fatalf("second secret endpoint grouping wrong: %+v", specs[1])
	}

	many := make([]agenthub.SyncClient, 0, maxSecretEndpoints+1)
	for i := 0; i <= maxSecretEndpoints; i++ {
		bare := fmt.Sprintf("%032x", i+1)
		full, buildErr := BuildFakeTLSSecret(bare, "fronting.example.com")
		if buildErr != nil {
			t.Fatalf("BuildFakeTLSSecret: %v", buildErr)
		}
		many = append(many, agenthub.SyncClient{ClientID: int64(1000 + i), Enabled: true, Config: cfg(full)})
	}
	if _, err := buildEndpointSpecs(secretA, "fronting.example.com", many); err == nil {
		t.Fatalf("expected error when distinct secrets exceed limit %d", maxSecretEndpoints)
	}
}

func TestCollectStatsAttributesPerSecretNotFirstClient(t *testing.T) {
	epA := &secretEndpoint{secret: "secret-a", clientIDs: []int64{11}}
	epB := &secretEndpoint{secret: "secret-b", clientIDs: []int64{22}}
	epShared := &secretEndpoint{secret: "secret-shared", clientIDs: []int64{33, 44}}
	epFronting := &secretEndpoint{secret: "secret-a", frontingOnly: true}
	epA.rxBytesDelta.Store(100)
	epA.txBytesDelta.Store(200)
	epB.rxBytesDelta.Store(300)
	epB.txBytesDelta.Store(400)
	epShared.rxBytesDelta.Store(500)
	epShared.txBytesDelta.Store(600)
	epFronting.rxBytesDelta.Store(700)
	epFronting.txBytesDelta.Store(800)
	mgr := &Manager{instances: map[int64]*listenerInstance{
		7: {
			inboundID: 7,
			endpoints: []*secretEndpoint{epA, epB, epShared},
			fronting:  epFronting,
		},
	}}
	stats := mgr.CollectStats()
	if len(stats) != 2 {
		t.Fatalf("expected exactly 2 attributed stats, got %+v", stats)
	}
	byClient := map[int64]agenthub.PeerTrafficStat{}
	for _, stat := range stats {
		byClient[stat.ClientID] = stat
	}
	if stat, ok := byClient[11]; !ok || stat.RxBytes != 100 || stat.TxBytes != 200 || stat.Identifier != secretIdentifier("secret-a") {
		t.Fatalf("client 11 stat wrong: %+v", byClient[11])
	}
	if stat, ok := byClient[22]; !ok || stat.RxBytes != 300 || stat.TxBytes != 400 || stat.Identifier != secretIdentifier("secret-b") {
		t.Fatalf("client 22 stat wrong: %+v", byClient[22])
	}
	if _, ok := byClient[33]; ok {
		t.Fatalf("shared-secret traffic must not be attributed to client 33")
	}
	if _, ok := byClient[44]; ok {
		t.Fatalf("shared-secret traffic must not be attributed to client 44")
	}
	if again := mgr.CollectStats(); len(again) != 0 {
		t.Fatalf("deltas must be consumed exactly once, got %+v", again)
	}
}

func TestMTProtoDemuxPerSecretAccountingAndReplayFronting(t *testing.T) {
	frontingSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fronting-ok"))
	}))
	defer frontingSrv.Close()
	frontHost, frontPortStr, err := net.SplitHostPort(frontingSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split fronting addr: %v", err)
	}
	frontPort, err := strconv.Atoi(frontPortStr)
	if err != nil {
		t.Fatalf("parse fronting port: %v", err)
	}
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	mtPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	secretA, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret A: %v", err)
	}
	secretB, err := GenerateFakeTLSSecret("fronting.example.com")
	if err != nil {
		t.Fatalf("GenerateFakeTLSSecret B: %v", err)
	}
	rawSettings, err := json.Marshal(InboundSettings{
		Secret:             secretA,
		FakeTLSDomain:      "fronting.example.com",
		ListenIP:           "127.0.0.1",
		PreferIP:           "prefer-ipv4",
		DomainFrontingHost: frontHost,
		DomainFrontingPort: uint(frontPort),
	})
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	cfgA, _ := json.Marshal(ClientConfig{Secret: secretA})
	cfgB, _ := json.Marshal(ClientConfig{Secret: secretB})

	mgr := NewManager()
	defer mgr.StopAll()
	if err := mgr.Reconcile([]agenthub.SyncInbound{
		{
			InboundID:  202,
			Tag:        "mtproto-demux",
			Protocol:   "mtproto",
			Engine:     "mtproto",
			ListenPort: mtPort,
			Enabled:    true,
			Settings:   rawSettings,
			Clients: []agenthub.SyncClient{
				{ClientID: 11, EmailOrName: "first", Enabled: true, Config: cfgA},
				{ClientID: 22, EmailOrName: "second", Enabled: true, Config: cfgB},
			},
		},
	}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(mtPort))

	helloB := buildFakeTLSClientHello(t, secretB, "fronting.example.com", 0x21, time.Now())
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial demux listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(helloB); err != nil {
		t.Fatalf("write hello B: %v", err)
	}
	flight := readServerFlight(t, conn)
	if !serverFlightMatchesSecret(flight, helloB, secretB) {
		t.Fatalf("server flight does not authenticate under second client's secret")
	}
	_ = conn.Close()

	deadline := time.Now().Add(10 * time.Second)
	var stats []agenthub.PeerTrafficStat
	totals := make(map[int64]agenthub.PeerTrafficStat)
	identifierSeen := false
	for time.Now().Before(deadline) {
		for _, stat := range mgr.CollectStats() {
			stats = append(stats, stat)
			total := totals[stat.ClientID]
			total.ClientID = stat.ClientID
			total.RxBytes += stat.RxBytes
			total.TxBytes += stat.TxBytes
			if total.Identifier == "" {
				total.Identifier = stat.Identifier
			}
			totals[stat.ClientID] = total
			if stat.ClientID == 22 && stat.Identifier == secretIdentifier(secretB) {
				identifierSeen = true
			}
		}
		if total := totals[22]; total.RxBytes > 0 && total.TxBytes > 0 && identifierSeen {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, stat := range stats {
		if stat.ClientID == 11 {
			t.Fatalf("traffic for second secret misattributed to first client: %+v", stat)
		}
	}
	if total := totals[22]; total.RxBytes <= 0 || total.TxBytes <= 0 || !identifierSeen {
		t.Fatalf("expected aggregated traffic attributed to second client, totals=%+v identifierSeen=%v stats=%+v", totals, identifierSeen, stats)
	}

	replayConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial replay: %v", err)
	}
	_ = replayConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := replayConn.Write(helloB); err != nil {
		t.Fatalf("write replay hello: %v", err)
	}
	replayFlight, replayComplete := readServerFlightBestEffort(replayConn)
	if replayComplete && serverFlightMatchesSecret(replayFlight, helloB, secretB) {
		t.Fatalf("replayed hello must not receive an authenticated FakeTLS server flight")
	}
	_ = replayConn.Close()

	tlsConn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 3 * time.Second},
		"tcp",
		addr,
		&tls.Config{ServerName: "fronting.example.com", InsecureSkipVerify: true},
	)
	if err != nil {
		t.Fatalf("unmatched TLS probe must still reach fronting server: %v", err)
	}
	if !tlsConn.ConnectionState().HandshakeComplete || len(tlsConn.ConnectionState().PeerCertificates) == 0 {
		t.Fatalf("expected completed fronting TLS handshake")
	}
	_ = tlsConn.Close()
}
