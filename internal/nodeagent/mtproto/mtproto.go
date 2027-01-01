package mtproto

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/9seconds/mtg/v2/antireplay"
	"github.com/9seconds/mtg/v2/essentials"
	"github.com/9seconds/mtg/v2/ipblocklist"
	"github.com/9seconds/mtg/v2/mtglib"
	"github.com/9seconds/mtg/v2/network"

	"mixgate/internal/agenthub"
	"mixgate/internal/netsec"
)

type InboundSettings struct {
	BareSecret         string `json:"bare_secret"`
	FakeTLSDomain      string `json:"fake_tls_domain"`
	DecoyDomain        string `json:"decoy_domain,omitempty"`
	Secret             string `json:"secret"`
	AdTag              string `json:"ad_tag,omitempty"`
	ListenIP           string `json:"listen_ip,omitempty"`
	PublicIPv4         string `json:"public_ipv4,omitempty"`
	PublicIPv6         string `json:"public_ipv6,omitempty"`
	Concurrency        uint   `json:"concurrency,omitempty"`
	PreferIP           string `json:"prefer_ip,omitempty"`
	DomainFrontingHost string `json:"domain_fronting_host,omitempty"`
	DomainFrontingPort uint   `json:"domain_fronting_port,omitempty"`
}

type ClientConfig struct {
	BareSecret string `json:"bare_secret,omitempty"`
	Secret     string `json:"secret,omitempty"`
	AdTag      string `json:"ad_tag,omitempty"`
}

func GenerateBareSecret() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func IsValidHostname(host string) bool {
	h := strings.TrimSpace(host)
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	hasAlpha := false
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				hasAlpha = true
			case c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return hasAlpha
}

func BuildFakeTLSSecret(bareSecret, domain string) (string, error) {
	bare := strings.ToLower(strings.TrimSpace(bareSecret))
	if len(bare) != 32 {
		return "", errors.New("bare_secret must be 32 hex characters")
	}
	if _, err := hex.DecodeString(bare); err != nil {
		return "", fmt.Errorf("invalid bare_secret hex: %w", err)
	}
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		d = "cloudflare.com"
	}
	if !IsValidHostname(d) {
		return "", fmt.Errorf("invalid MTProto Fake-TLS domain: %q", d)
	}
	full := "ee" + bare + hex.EncodeToString([]byte(d))
	if _, err := mtglib.ParseSecret(full); err != nil {
		return "", fmt.Errorf("invalid mtg secret: %w", err)
	}
	return full, nil
}

func GenerateFakeTLSSecretPair(decoyDomain string) (bare string, full string, err error) {
	bare, err = GenerateBareSecret()
	if err != nil {
		return "", "", err
	}
	full, err = BuildFakeTLSSecret(bare, decoyDomain)
	return bare, full, err
}

func GenerateFakeTLSSecret(decoyDomain string) (string, error) {
	_, full, err := GenerateFakeTLSSecretPair(decoyDomain)
	return full, err
}

func ParseSecretFormat(secret string) (kind string, bare string, domain string, err error) {
	s := strings.ToLower(strings.TrimSpace(secret))
	if s == "" {
		return "", "", "", errors.New("invalid MTProto secret format: secret is empty")
	}
	if len(s) == 32 {
		if _, decErr := hex.DecodeString(s); decErr != nil {
			return "", "", "", fmt.Errorf("invalid hex in MTProto secret: %w", decErr)
		}
		return "standard", s, "", nil
	}
	if len(s) == 34 && strings.HasPrefix(s, "dd") {
		if _, decErr := hex.DecodeString(s); decErr != nil {
			return "", "", "", fmt.Errorf("invalid hex in MTProto secret: %w", decErr)
		}
		return "dd", s[2:34], "", nil
	}
	if len(s) > 34 && len(s)%2 == 0 && strings.HasPrefix(s, "ee") {
		if _, decErr := hex.DecodeString(s); decErr != nil {
			return "", "", "", fmt.Errorf("invalid hex in MTProto secret: %w", decErr)
		}
		domainBytes, decErr := hex.DecodeString(s[34:])
		if decErr != nil || !IsValidHostname(string(domainBytes)) {
			return "", "", "", errors.New("invalid MTProto Fake-TLS secret format: invalid SNI domain")
		}
		if _, parseErr := mtglib.ParseSecret(s); parseErr != nil {
			return "", "", "", fmt.Errorf("mtglib secret validation failed: %w", parseErr)
		}
		return "ee", s[2:34], string(domainBytes), nil
	}
	return "", "", "", errors.New("invalid MTProto secret format: expected 32-hex standard, dd+32-hex padded, or ee+32-hex+domain-hex Fake-TLS")
}

func ValidateSecret(secret string) error {
	_, _, _, err := ParseSecretFormat(secret)
	return err
}

func ExtractBareSecret(fullSecret string) string {
	_, bare, _, err := ParseSecretFormat(fullSecret)
	if err != nil {
		return ""
	}
	return bare
}

func XrayUserSecret(secret string) (string, error) {
	_, bare, _, err := ParseSecretFormat(secret)
	if err != nil {
		return "", err
	}
	return bare, nil
}

func NormalizeToFakeTLS(secret, fallbackDomain string) (string, error) {
	kind, bare, _, err := ParseSecretFormat(secret)
	if err != nil {
		return "", err
	}
	if kind == "ee" {
		return strings.ToLower(strings.TrimSpace(secret)), nil
	}
	return BuildFakeTLSSecret(bare, fallbackDomain)
}

func ValidateFakeTLSSecret(secret string) error {
	kind, _, _, err := ParseSecretFormat(secret)
	if err != nil {
		return err
	}
	if kind != "ee" {
		return errors.New("invalid MTProto Fake-TLS secret format")
	}
	return nil
}

func ValidateAdTag(adTag string) error {
	t := strings.ToLower(strings.TrimSpace(adTag))
	if t == "" {
		return nil
	}
	if len(t) != 32 {
		return errors.New("ad_tag must be 32 hex characters")
	}
	if _, err := hex.DecodeString(t); err != nil {
		return fmt.Errorf("invalid ad_tag hex: %w", err)
	}
	return nil
}

func BuildTelegramLinks(serverHost string, port int, secret string) (tgURI string, tmeURL string) {
	q := fmt.Sprintf("server=%s&port=%d&secret=%s", url.QueryEscape(serverHost), port, url.QueryEscape(secret))
	return "tg://proxy?" + q, "https://t.me/proxy?" + q
}

func FetchMiddleProxyConfig(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://core.telegram.org/getProxyConfig", nil)
	if err != nil {
		return "", err
	}
	client := netsec.NewSafeHTTPClient(netsec.Options{Timeout: 5 * time.Second, DisallowCrossHostRedirects: true})
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("telegram proxy config status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

var (
	_ essentials.Conn = (*countingConn)(nil)
	_ essentials.Conn = (*countingDualConn)(nil)
)

type countingConn struct {
	essentials.Conn
	rxBytes *atomic.Int64
	txBytes *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.rxBytes != nil {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.txBytes != nil {
		c.txBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) CloseRead() error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.CloseRead()
}

func (c *countingConn) CloseWrite() error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.CloseWrite()
}

func WrapCountingConn(conn net.Conn, rxBytes, txBytes *atomic.Int64) essentials.Conn {
	return &countingConn{
		Conn:    essentials.WrapNetConn(conn),
		rxBytes: rxBytes,
		txBytes: txBytes,
	}
}

const (
	antiReplayCacheBytes     = antireplay.DefaultStableBloomFilterMaxSize
	antiReplayCacheErrorRate = antireplay.DefaultStableBloomFilterErrorRate
	maxSecretEndpoints       = 64
	maxPeekBytes             = 64 * 1024
	maxPeekFragments         = 10
	peekTimeout              = 10 * time.Second
	tolerateTimeSkewness     = 5 * time.Second
	fakeTLSRandomOffset      = 11
	fakeTLSRandomLen         = 32
)

func newAntiReplayCache() mtglib.AntiReplayCache {
	return antireplay.NewStableBloomFilter(antiReplayCacheBytes, antiReplayCacheErrorRate)
}

type allowAllIPList struct{}

func (allowAllIPList) Shutdown()            {}
func (allowAllIPList) Run(time.Duration)    {}
func (allowAllIPList) Contains(net.IP) bool { return true }

type metricsEventStream struct {
	activeConns *atomic.Int64
}

func (m *metricsEventStream) Send(ctx context.Context, evt mtglib.Event) {
	if m.activeConns == nil {
		return
	}
	switch evt.(type) {
	case mtglib.EventStart:
		m.activeConns.Add(1)
	case mtglib.EventFinish:
		if m.activeConns.Add(-1) < 0 {
			m.activeConns.Store(0)
		}
	}
}

type stdMTGLogger struct {
	prefix string
	fields []string
}

func newStdMTGLogger(prefix string) mtglib.Logger {
	return &stdMTGLogger{prefix: prefix}
}

func (l *stdMTGLogger) cloneWith(extra string) *stdMTGLogger {
	next := make([]string, len(l.fields), len(l.fields)+1)
	copy(next, l.fields)
	if extra != "" {
		next = append(next, extra)
	}
	return &stdMTGLogger{prefix: l.prefix, fields: next}
}

func (l *stdMTGLogger) Named(name string) mtglib.Logger {
	if name == "" {
		return l
	}
	p := name
	if l.prefix != "" {
		p = l.prefix + "." + name
	}
	cp := l.cloneWith("")
	cp.prefix = p
	return cp
}

func (l *stdMTGLogger) BindInt(name string, value int) mtglib.Logger {
	return l.cloneWith(fmt.Sprintf("%s=%d", name, value))
}

func (l *stdMTGLogger) BindStr(name, value string) mtglib.Logger {
	if strings.Contains(strings.ToLower(name), "secret") {
		value = "[redacted]"
	}
	return l.cloneWith(fmt.Sprintf("%s=%s", name, value))
}

func (l *stdMTGLogger) BindJSON(name, value string) mtglib.Logger {
	if strings.Contains(strings.ToLower(name), "secret") {
		value = "[redacted]"
	}
	return l.cloneWith(fmt.Sprintf("%s=%s", name, value))
}

func (l *stdMTGLogger) formatFields() string {
	if len(l.fields) == 0 {
		return ""
	}
	return " [" + strings.Join(l.fields, " ") + "]"
}

func (l *stdMTGLogger) Printf(format string, args ...any) {
	log.Printf("%s: %s%s", l.prefix, fmt.Sprintf(format, args...), l.formatFields())
}

func (l *stdMTGLogger) Info(_ string) {}

func (l *stdMTGLogger) InfoError(_ string, _ error) {}

func (l *stdMTGLogger) Warning(msg string) {
	log.Printf("WARN %s: %s%s", l.prefix, msg, l.formatFields())
}

func (l *stdMTGLogger) WarningError(msg string, err error) {
	log.Printf("WARN %s: %s: %v%s", l.prefix, msg, err, l.formatFields())
}

func (l *stdMTGLogger) Debug(_ string) {}

func (l *stdMTGLogger) DebugError(_ string, _ error) {}

type secretEndpoint struct {
	secret       string
	parsed       mtglib.Secret
	clientIDs    []int64
	frontingOnly bool
	proxy        *mtglib.Proxy
	ln           *chanListener
	serveDone    chan struct{}
	activeConns  atomic.Int64
	rxBytes      atomic.Int64
	txBytes      atomic.Int64
	rxBytesDelta atomic.Int64
	txBytesDelta atomic.Int64
}

type endpointSpec struct {
	secret    string
	clientIDs []int64
}

type listenerInstance struct {
	mu              sync.Mutex
	inboundID       int64
	port            int
	secret          string
	decoyDomain     string
	adTag           string
	concurrency     uint
	preferIP        string
	listenIP        string
	frontingHost    string
	frontingPort    uint
	publicIPv4      string
	publicIPv6      string
	endpoints       []*secretEndpoint
	defaultEndpoint *secretEndpoint
	fronting        *secretEndpoint
	ln              net.Listener
	dispatchDone    chan struct{}
	stopCh          chan struct{}
	stopped         atomic.Bool
	peekSem         chan struct{}
	peekMu          sync.Mutex
	peekConns       map[net.Conn]struct{}
}

func (li *listenerInstance) allEndpoints() []*secretEndpoint {
	out := make([]*secretEndpoint, 0, len(li.endpoints)+1)
	out = append(out, li.endpoints...)
	if li.fronting != nil {
		out = append(out, li.fronting)
	}
	return out
}

func (li *listenerInstance) secretSet() map[string]bool {
	out := make(map[string]bool, len(li.endpoints))
	for _, ep := range li.endpoints {
		out[ep.secret] = true
	}
	return out
}

func (li *listenerInstance) applyClientMapping(specs []endpointSpec) {
	bySecret := make(map[string][]int64, len(specs))
	for _, spec := range specs {
		bySecret[spec.secret] = spec.clientIDs
	}
	for _, ep := range li.endpoints {
		ep.clientIDs = bySecret[ep.secret]
	}
}

func (li *listenerInstance) stop() {
	li.mu.Lock()
	if li.stopped.Load() {
		li.mu.Unlock()
		return
	}
	li.stopped.Store(true)
	ln := li.ln
	dispatchDone := li.dispatchDone
	endpoints := li.allEndpoints()
	li.ln = nil
	li.mu.Unlock()

	close(li.stopCh)
	if ln != nil {
		_ = ln.Close()
	}
	li.peekMu.Lock()
	for conn := range li.peekConns {
		_ = conn.Close()
	}
	li.peekMu.Unlock()
	if dispatchDone != nil {
		<-dispatchDone
	}
	for _, ep := range endpoints {
		if ep.ln != nil {
			_ = ep.ln.Close()
		}
	}
	for _, ep := range endpoints {
		if ep.serveDone != nil {
			<-ep.serveDone
		}
	}
	for _, ep := range endpoints {
		if ep.proxy != nil {
			ep.proxy.Shutdown()
		}
	}
}

type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
		addr:   addr,
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}

type prefixConn struct {
	net.Conn
	prefix []byte
	off    int
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.off < len(c.prefix) {
		n := copy(p, c.prefix[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) CloseRead() error {
	if conn, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return c.Conn.Close()
}

func (c *prefixConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Conn.Close()
}

type countingDualConn struct {
	essentials.Conn
	totalRx *atomic.Int64
	totalTx *atomic.Int64
	deltaRx *atomic.Int64
	deltaTx *atomic.Int64
}

func (c *countingDualConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		v := int64(n)
		c.totalRx.Add(v)
		c.deltaRx.Add(v)
	}
	return n, err
}

func (c *countingDualConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		v := int64(n)
		c.totalTx.Add(v)
		c.deltaTx.Add(v)
	}
	return n, err
}

func (c *countingDualConn) CloseRead() error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.CloseRead()
}

func (c *countingDualConn) CloseWrite() error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.CloseWrite()
}

type countingDialer struct {
	base    network.Dialer
	totalRx *atomic.Int64
	totalTx *atomic.Int64
	deltaRx *atomic.Int64
	deltaTx *atomic.Int64
}

func (d *countingDialer) Dial(networkName, address string) (essentials.Conn, error) {
	conn, err := d.base.Dial(networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: d.totalRx,
		totalTx: d.totalTx,
		deltaRx: d.deltaRx,
		deltaTx: d.deltaTx,
	}, nil
}

func (d *countingDialer) DialContext(ctx context.Context, networkName, address string) (essentials.Conn, error) {
	conn, err := d.base.DialContext(ctx, networkName, address)
	if err != nil {
		return nil, err
	}
	return &countingDualConn{
		Conn:    conn,
		totalRx: d.totalRx,
		totalTx: d.totalTx,
		deltaRx: d.deltaRx,
		deltaTx: d.deltaTx,
	}, nil
}

func (li *listenerInstance) dispatchLoop(ln net.Listener) {
	defer close(li.dispatchDone)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if len(li.endpoints) <= 1 {
			li.deliver(conn, nil, li.defaultEndpoint)
			continue
		}
		select {
		case li.peekSem <- struct{}{}:
		default:
			li.deliver(conn, nil, li.fronting)
			continue
		}
		li.peekMu.Lock()
		li.peekConns[conn] = struct{}{}
		li.peekMu.Unlock()
		go func(c net.Conn) {
			defer func() {
				<-li.peekSem
				li.peekMu.Lock()
				delete(li.peekConns, c)
				li.peekMu.Unlock()
			}()
			_ = c.SetReadDeadline(time.Now().Add(peekTimeout))
			prefix := peekClientHello(c)
			_ = c.SetReadDeadline(time.Time{})
			target := identifySecretEndpoint(prefix, li.endpoints, time.Now())
			if target == nil {
				target = li.fronting
			}
			li.deliver(c, prefix, target)
		}(conn)
	}
}

func (li *listenerInstance) deliver(conn net.Conn, prefix []byte, ep *secretEndpoint) {
	if ep == nil {
		_ = conn.Close()
		return
	}
	var wrapped net.Conn = conn
	if len(prefix) > 0 {
		wrapped = &prefixConn{Conn: conn, prefix: prefix}
	}
	counted := &countingDualConn{
		Conn:    essentials.WrapNetConn(wrapped),
		totalRx: &ep.rxBytes,
		totalTx: &ep.txBytes,
		deltaRx: &ep.rxBytesDelta,
		deltaTx: &ep.txBytesDelta,
	}
	select {
	case ep.ln.conns <- counted:
	case <-li.stopCh:
		_ = conn.Close()
	case <-ep.ln.closed:
		_ = conn.Close()
	}
}

func peekClientHello(conn net.Conn) []byte {
	var prefix []byte
	handshakeLen := -1
	payloadLen := 0
	for fragment := 0; fragment < maxPeekFragments; fragment++ {
		header := make([]byte, 5)
		hn, err := io.ReadFull(conn, header)
		prefix = append(prefix, header[:hn]...)
		if err != nil {
			return prefix
		}
		if header[0] != 0x16 || header[1] != 3 || header[2] != 1 {
			return prefix
		}
		recordLen := int(binary.BigEndian.Uint16(header[3:]))
		if recordLen == 0 || len(prefix)+recordLen > maxPeekBytes {
			return prefix
		}
		payload := make([]byte, recordLen)
		n, err := io.ReadFull(conn, payload)
		prefix = append(prefix, payload[:n]...)
		if err != nil {
			return prefix
		}
		payloadLen += recordLen
		if handshakeLen < 0 {
			body := handshakeBody(prefix)
			if len(body) >= 4 {
				if body[0] != 0x01 {
					return prefix
				}
				handshakeLen = 4 + int(body[1])<<16 + int(body[2])<<8 + int(body[3])
				if handshakeLen > maxPeekBytes {
					return prefix
				}
			}
		}
		if handshakeLen >= 0 && payloadLen >= handshakeLen {
			return prefix
		}
	}
	return prefix
}

func handshakeBody(prefix []byte) []byte {
	var body []byte
	off := 0
	for off+5 <= len(prefix) {
		if prefix[off] != 0x16 || prefix[off+1] != 3 || prefix[off+2] != 1 {
			return nil
		}
		recordLen := int(binary.BigEndian.Uint16(prefix[off+3:]))
		off += 5
		if off+recordLen > len(prefix) {
			return nil
		}
		body = append(body, prefix[off:off+recordLen]...)
		off += recordLen
	}
	if off != len(prefix) {
		return nil
	}
	return body
}

func identifySecretEndpoint(prefix []byte, endpoints []*secretEndpoint, now time.Time) *secretEndpoint {
	body := handshakeBody(prefix)
	if len(body) < 4 || body[0] != 0x01 {
		return nil
	}
	handshakeLen := 4 + int(body[1])<<16 + int(body[2])<<8 + int(body[3])
	if handshakeLen > len(body) || handshakeLen < fakeTLSRandomOffset-5+fakeTLSRandomLen {
		return nil
	}
	body = body[:handshakeLen]
	normalized := make([]byte, 0, 5+len(body))
	normalized = append(normalized, 0x16, 3, 1, byte((len(body)>>8)&0xff), byte(len(body)&0xff))
	normalized = append(normalized, body...)
	random := make([]byte, fakeTLSRandomLen)
	copy(random, normalized[fakeTLSRandomOffset:fakeTLSRandomOffset+fakeTLSRandomLen])
	for i := 0; i < fakeTLSRandomLen; i++ {
		normalized[fakeTLSRandomOffset+i] = 0
	}
	var matches []*secretEndpoint
	for _, ep := range endpoints {
		digest := hmac.New(sha256.New, ep.parsed.Key[:])
		digest.Write(normalized)
		computed := digest.Sum(nil)
		for i := 0; i < fakeTLSRandomLen; i++ {
			computed[i] ^= random[i]
		}
		zero := make([]byte, fakeTLSRandomLen-4)
		if subtle.ConstantTimeCompare(zero, computed[:fakeTLSRandomLen-4]) != 1 {
			continue
		}
		timestamp := int64(binary.LittleEndian.Uint32(computed[fakeTLSRandomLen-4:]))
		createdAt := time.Unix(timestamp, 0)
		if diff := now.Sub(createdAt); diff > tolerateTimeSkewness || diff < -tolerateTimeSkewness {
			continue
		}
		matches = append(matches, ep)
	}
	if len(matches) == 0 {
		return nil
	}
	if len(matches) == 1 {
		return matches[0]
	}
	sniHosts := parseSNIHosts(body)
	for _, ep := range matches {
		for _, host := range sniHosts {
			if strings.EqualFold(host, ep.parsed.Host) {
				return ep
			}
		}
	}
	return nil
}

func parseSNIHosts(body []byte) []string {
	off := 4 + 2 + fakeTLSRandomLen
	if off >= len(body) {
		return nil
	}
	off += 1 + int(body[off])
	if off+2 > len(body) {
		return nil
	}
	off += 2 + int(binary.BigEndian.Uint16(body[off:]))
	if off >= len(body) {
		return nil
	}
	off += 1 + int(body[off])
	if off+2 > len(body) {
		return nil
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[off:]))
	off += 2
	end := off + extensionsLen
	if end > len(body) {
		end = len(body)
	}
	var hosts []string
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(body[off:])
		extLen := int(binary.BigEndian.Uint16(body[off+2:]))
		off += 4
		if off+extLen > end {
			return hosts
		}
		if extType == 0 && extLen >= 5 {
			data := body[off : off+extLen]
			listLen := int(binary.BigEndian.Uint16(data))
			pos := 2
			limit := 2 + listLen
			if limit > len(data) {
				limit = len(data)
			}
			for pos+3 <= limit {
				nameType := data[pos]
				nameLen := int(binary.BigEndian.Uint16(data[pos+1:]))
				pos += 3
				if pos+nameLen > limit {
					break
				}
				if nameType == 0 {
					hosts = append(hosts, string(data[pos:pos+nameLen]))
				}
				pos += nameLen
			}
		}
		off += extLen
	}
	return hosts
}

func buildEndpointSpecs(inboundSecret, decoyDomain string, clients []agenthub.SyncClient) ([]endpointSpec, error) {
	bySecret := map[string][]int64{inboundSecret: {}}
	for _, client := range clients {
		if !client.Enabled || client.ClientID <= 0 {
			continue
		}
		secret := inboundSecret
		var cc ClientConfig
		if len(client.Config) > 0 {
			_ = json.Unmarshal(client.Config, &cc)
		}
		raw := strings.TrimSpace(cc.Secret)
		if raw == "" {
			raw = strings.TrimSpace(cc.BareSecret)
		}
		if raw != "" {
			normalized, err := NormalizeToFakeTLS(raw, decoyDomain)
			if err != nil {
				continue
			}
			secret = normalized
		}
		seen := false
		for _, existingID := range bySecret[secret] {
			if existingID == client.ClientID {
				seen = true
				break
			}
		}
		if !seen {
			bySecret[secret] = append(bySecret[secret], client.ClientID)
		}
	}
	if len(bySecret) > maxSecretEndpoints {
		return nil, fmt.Errorf("mtproto inbound has %d distinct client secrets, limit is %d", len(bySecret), maxSecretEndpoints)
	}
	secrets := make([]string, 0, len(bySecret))
	for secret := range bySecret {
		if secret != inboundSecret {
			secrets = append(secrets, secret)
		}
	}
	sort.Strings(secrets)
	specs := make([]endpointSpec, 0, len(bySecret))
	specs = append(specs, endpointSpec{secret: inboundSecret, clientIDs: bySecret[inboundSecret]})
	for _, secret := range secrets {
		specs = append(specs, endpointSpec{secret: secret, clientIDs: bySecret[secret]})
	}
	return specs, nil
}

func sameSecretSet(specs []endpointSpec, existing map[string]bool) bool {
	if len(specs) != len(existing) {
		return false
	}
	for _, spec := range specs {
		if !existing[spec.secret] {
			return false
		}
	}
	return true
}

type Manager struct {
	mu              sync.Mutex
	errMu           sync.Mutex
	instances       map[int64]*listenerInstance
	proxyConfig     string
	lastErr         string
	antiReplayCache mtglib.AntiReplayCache
}

func NewManager() *Manager {
	return &Manager{
		instances:       make(map[int64]*listenerInstance),
		antiReplayCache: newAntiReplayCache(),
	}
}

func normalizePreferIP(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prefer-ipv4", "prefer-ipv6", "only-ipv4", "only-ipv6":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "prefer-ipv4"
	}
}

func resolveListenIP(settings InboundSettings) string {
	listenIP := strings.TrimSpace(settings.ListenIP)
	if listenIP == "" {
		return "0.0.0.0"
	}
	return listenIP
}

func resolveFrontingPort(settings InboundSettings) uint {
	if settings.DomainFrontingPort == 0 {
		return mtglib.DefaultDomainFrontingPort
	}
	return settings.DomainFrontingPort
}

func resolveConcurrency(settings InboundSettings) uint {
	if settings.Concurrency == 0 {
		return 8192
	}
	return settings.Concurrency
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.antiReplayCache == nil {
		m.antiReplayCache = newAntiReplayCache()
	}

	desired := make(map[int64]agenthub.SyncInbound)
	hasAdTag := false
	for _, inb := range inbounds {
		if (inb.Engine == "mtproto" || inb.Engine == "mtg") && inb.Enabled {
			desired[inb.InboundID] = inb
		}
	}

	for id, inst := range m.instances {
		inb, keep := desired[id]
		if !keep {
			inst.stop()
			delete(m.instances, id)
			continue
		}
		var settings InboundSettings
		_ = json.Unmarshal(inb.Settings, &settings)
		decoy := resolveDecoyDomain(settings)
		secret := resolveFullSecret(settings)
		specs, specsErr := buildEndpointSpecs(secret, decoy, inb.Clients)
		if inst.port != inb.ListenPort || inst.secret != secret || inst.decoyDomain != decoy ||
			inst.adTag != settings.AdTag || inst.preferIP != normalizePreferIP(settings.PreferIP) ||
			inst.concurrency != resolveConcurrency(settings) || inst.listenIP != resolveListenIP(settings) ||
			inst.frontingHost != strings.TrimSpace(settings.DomainFrontingHost) ||
			inst.frontingPort != resolveFrontingPort(settings) ||
			specsErr != nil || !sameSecretSet(specs, inst.secretSet()) {
			inst.stop()
			delete(m.instances, id)
		} else {
			inst.applyClientMapping(specs)
		}
	}

	var firstErr error
	for id, inb := range desired {
		var settings InboundSettings
		_ = json.Unmarshal(inb.Settings, &settings)
		if settings.AdTag != "" {
			hasAdTag = true
		}
		if _, exists := m.instances[id]; exists {
			continue
		}
		if err := ValidateAdTag(settings.AdTag); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		secretStr := resolveFullSecret(settings)
		if err := ValidateFakeTLSSecret(secretStr); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		decoy := resolveDecoyDomain(settings)
		specs, err := buildEndpointSpecs(secretStr, decoy, inb.Clients)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		inst := &listenerInstance{
			inboundID:    id,
			port:         inb.ListenPort,
			secret:       secretStr,
			decoyDomain:  decoy,
			adTag:        settings.AdTag,
			concurrency:  resolveConcurrency(settings),
			preferIP:     normalizePreferIP(settings.PreferIP),
			listenIP:     resolveListenIP(settings),
			frontingHost: strings.TrimSpace(settings.DomainFrontingHost),
			frontingPort: resolveFrontingPort(settings),
			publicIPv4:   settings.PublicIPv4,
			publicIPv6:   settings.PublicIPv6,
			dispatchDone: make(chan struct{}),
			stopCh:       make(chan struct{}),
			peekSem:      make(chan struct{}, 1024),
			peekConns:    make(map[net.Conn]struct{}),
		}

		buildEndpoint := func(spec endpointSpec, frontingOnly bool) (*secretEndpoint, error) {
			parsedSecret, parseErr := mtglib.ParseSecret(spec.secret)
			if parseErr != nil {
				return nil, parseErr
			}
			ep := &secretEndpoint{
				secret:       spec.secret,
				parsed:       parsedSecret,
				clientIDs:    spec.clientIDs,
				frontingOnly: frontingOnly,
				serveDone:    make(chan struct{}),
			}
			baseDialer, dialerErr := network.NewDefaultDialer(10*time.Second, 16384)
			if dialerErr != nil {
				return nil, fmt.Errorf("init mtg dialer: %w", dialerErr)
			}
			wrappedDialer := &countingDialer{
				base:    baseDialer,
				totalRx: &ep.rxBytes,
				totalTx: &ep.txBytes,
				deltaRx: &ep.rxBytesDelta,
				deltaTx: &ep.txBytesDelta,
			}
			mtgNet, netErr := network.NewNetwork(wrappedDialer, "MixGate-MTG", "1.1.1.1", 10*time.Second)
			if netErr != nil {
				return nil, fmt.Errorf("init mtg network: %w", netErr)
			}
			epConcurrency := inst.concurrency
			if len(specs) > 1 {
				epConcurrency = inst.concurrency / uint(len(specs)+1)
				if epConcurrency == 0 {
					epConcurrency = 1
				}
			}
			proxy, proxyErr := mtglib.NewProxy(mtglib.ProxyOpts{
				Secret:                   parsedSecret,
				Network:                  mtgNet,
				AntiReplayCache:          m.antiReplayCache,
				IPBlocklist:              ipblocklist.NewNoop(),
				IPAllowlist:              allowAllIPList{},
				EventStream:              &metricsEventStream{activeConns: &ep.activeConns},
				Logger:                   newStdMTGLogger(fmt.Sprintf("mtproto[%d]", id)),
				PreferIP:                 inst.preferIP,
				DomainFrontingHost:       inst.frontingHost,
				DomainFrontingPort:       inst.frontingPort,
				TolerateTimeSkewness:     tolerateTimeSkewness,
				Concurrency:              epConcurrency,
				AllowFallbackOnUnknownDC: true,
			})
			if proxyErr != nil {
				return nil, fmt.Errorf("init mtg proxy: %w", proxyErr)
			}
			ep.proxy = proxy
			return ep, nil
		}

		var buildErr error
		for _, spec := range specs {
			ep, epErr := buildEndpoint(spec, false)
			if epErr != nil {
				buildErr = epErr
				break
			}
			inst.endpoints = append(inst.endpoints, ep)
			if spec.secret == secretStr {
				inst.defaultEndpoint = ep
			}
		}
		if buildErr == nil && len(inst.endpoints) > 1 {
			fronting, epErr := buildEndpoint(endpointSpec{secret: secretStr}, true)
			if epErr != nil {
				buildErr = epErr
			} else {
				inst.fronting = fronting
			}
		}
		if buildErr != nil {
			for _, ep := range inst.allEndpoints() {
				ep.proxy.Shutdown()
			}
			if firstErr == nil {
				firstErr = buildErr
			}
			continue
		}

		ln, err := net.Listen("tcp", net.JoinHostPort(inst.listenIP, fmt.Sprintf("%d", inb.ListenPort)))
		if err != nil {
			for _, ep := range inst.allEndpoints() {
				ep.proxy.Shutdown()
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("listen mtproto %s:%d: %w", inst.listenIP, inb.ListenPort, err)
			}
			continue
		}
		inst.ln = ln
		for _, ep := range inst.allEndpoints() {
			ep.ln = newChanListener(ln.Addr())
		}
		m.instances[id] = inst
		for _, ep := range inst.allEndpoints() {
			go func(ep *secretEndpoint) {
				defer close(ep.serveDone)
				defer func() {
					if rec := recover(); rec != nil {
						m.errMu.Lock()
						m.lastErr = fmt.Sprintf("mtproto inbound %d panic recovered: %v", id, rec)
						m.errMu.Unlock()
					}
				}()
				if sErr := ep.proxy.Serve(ep.ln); sErr != nil && !inst.stopped.Load() {
					m.errMu.Lock()
					m.lastErr = sErr.Error()
					m.errMu.Unlock()
				}
			}(ep)
		}
		go inst.dispatchLoop(ln)
	}

	m.errMu.Lock()
	if firstErr != nil {
		m.lastErr = firstErr.Error()
	} else {
		m.lastErr = ""
	}
	m.errMu.Unlock()

	if hasAdTag && m.proxyConfig == "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if cfg, err := FetchMiddleProxyConfig(ctx); err == nil && cfg != "" {
				m.mu.Lock()
				m.proxyConfig = cfg
				m.mu.Unlock()
			}
		}()
	}

	return firstErr
}

func resolveDecoyDomain(s InboundSettings) string {
	if strings.TrimSpace(s.FakeTLSDomain) != "" {
		return strings.TrimSpace(s.FakeTLSDomain)
	}
	if strings.TrimSpace(s.DecoyDomain) != "" {
		return strings.TrimSpace(s.DecoyDomain)
	}
	return "cloudflare.com"
}

func resolveFullSecret(s InboundSettings) string {
	if raw := strings.TrimSpace(s.Secret); raw != "" {
		if normalized, err := NormalizeToFakeTLS(raw, resolveDecoyDomain(s)); err == nil {
			return normalized
		}
		return strings.ToLower(raw)
	}
	if strings.TrimSpace(s.BareSecret) != "" {
		if full, err := BuildFakeTLSSecret(s.BareSecret, resolveDecoyDomain(s)); err == nil {
			return full
		}
	}
	return ""
}

func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.instances) > 0
}

func (m *Manager) LastError() string {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	return m.lastErr
}

func (m *Manager) ActiveConnections() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for _, inst := range m.instances {
		for _, ep := range inst.allEndpoints() {
			total += int(ep.activeConns.Load())
		}
	}
	return total
}

func (m *Manager) Counters() (rxTotal, txTotal int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, inst := range m.instances {
		for _, ep := range inst.allEndpoints() {
			rxTotal += ep.rxBytes.Load()
			txTotal += ep.txBytes.Load()
		}
	}
	return rxTotal, txTotal
}

func secretIdentifier(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "mtproto-" + hex.EncodeToString(sum[:4])
}

func (m *Manager) CollectStats() []agenthub.PeerTrafficStat {
	m.mu.Lock()
	defer m.mu.Unlock()
	stats := make([]agenthub.PeerTrafficStat, 0)
	for _, inst := range m.instances {
		for _, ep := range inst.allEndpoints() {
			dRx := ep.rxBytesDelta.Swap(0)
			dTx := ep.txBytesDelta.Swap(0)
			active := ep.activeConns.Load() > 0
			if ep.frontingOnly || len(ep.clientIDs) != 1 {
				continue
			}
			if dRx == 0 && dTx == 0 && !active {
				continue
			}
			stats = append(stats, agenthub.PeerTrafficStat{
				ClientID:   ep.clientIDs[0],
				InboundID:  inst.inboundID,
				Identifier: secretIdentifier(ep.secret),
				RxBytes:    dRx,
				TxBytes:    dTx,
				IsDelta:    true,
				Online:     active || dRx > 0 || dTx > 0,
			})
		}
	}
	return stats
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	list := make([]*listenerInstance, 0, len(m.instances))
	for id, inst := range m.instances {
		list = append(list, inst)
		delete(m.instances, id)
	}
	m.mu.Unlock()
	for _, inst := range list {
		inst.stop()
	}
}
