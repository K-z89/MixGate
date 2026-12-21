package tlsmgr

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var reValidHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

type RedirectConfig struct {
	CanonicalHost string
	AllowedHosts  []string
}

type peekedConn struct {
	net.Conn
	reader io.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

type HTTPSRedirectListener struct {
	inner         net.Listener
	tlsCfg        *tls.Config
	canonicalHost string
	allowedHosts  map[string]struct{}
	connCh        chan net.Conn
	doneCh        chan struct{}
	closeOnce     sync.Once
}

func NewHTTPSRedirectListener(inner net.Listener, tlsCfg *tls.Config, opts ...RedirectConfig) *HTTPSRedirectListener {
	allowed := make(map[string]struct{})
	canonical := ""
	for _, opt := range opts {
		if c := normalizeAllowlistHost(opt.CanonicalHost); c != "" {
			canonical = c
			allowed[c] = struct{}{}
		}
		for _, h := range opt.AllowedHosts {
			if nh := normalizeAllowlistHost(h); nh != "" {
				allowed[nh] = struct{}{}
			}
		}
	}
	if inner != nil {
		if tcpAddr, ok := inner.Addr().(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsUnspecified() {
			if nh := normalizeAllowlistHost(tcpAddr.IP.String()); nh != "" {
				allowed[nh] = struct{}{}
			}
			if tcpAddr.IP.IsLoopback() {
				allowed["localhost"] = struct{}{}
				allowed["127.0.0.1"] = struct{}{}
				allowed["::1"] = struct{}{}
			}
		}
	}
	l := &HTTPSRedirectListener{
		inner:         inner,
		tlsCfg:        tlsCfg,
		canonicalHost: canonical,
		allowedHosts:  allowed,
		connCh:        make(chan net.Conn, 64),
		doneCh:        make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *HTTPSRedirectListener) acceptLoop() {
	for {
		raw, err := l.inner.Accept()
		if err != nil {
			select {
			case <-l.doneCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				l.closeInternal()
				return
			}
		}
		go l.handleRawConn(raw)
	}
}

func (l *HTTPSRedirectListener) handleRawConn(raw net.Conn) {
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	first := make([]byte, 1)
	n, err := raw.Read(first)
	if err != nil || n == 0 {
		_ = raw.Close()
		return
	}

	if first[0] == 0x16 {
		_ = raw.SetReadDeadline(time.Time{})
		wrapped := &peekedConn{
			Conn:   raw,
			reader: io.MultiReader(bytes.NewReader(first[:n]), raw),
		}
		tlsConn := tls.Server(wrapped, l.tlsCfg)
		select {
		case l.connCh <- tlsConn:
		case <-l.doneCh:
			_ = tlsConn.Close()
		}
		return
	}

	br := bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(first[:n]), raw), 8192))
	reqLine, rErr := br.ReadString('\n')
	if rErr != nil && len(reqLine) == 0 {
		_ = raw.Close()
		return
	}

	if !looksLikePlainHTTP(reqLine) {
		_ = raw.Close()
		return
	}

	parts := strings.Fields(reqLine)
	if len(parts) < 2 {
		writePlainHTTPError(raw, 400, "Bad Request")
		return
	}
	reqPath, pathOK := sanitizeRedirectPath(parts[1])
	if !pathOK {
		writePlainHTTPError(raw, 400, "Bad Request")
		return
	}

	rawHost := ""
	hostCount := 0
	for i := 0; i < 64; i++ {
		line, hErr := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if len(trimmed) > 5 && strings.EqualFold(trimmed[:5], "host:") {
			hostCount++
			rawHost = strings.TrimSpace(trimmed[5:])
		}
		if hErr != nil {
			break
		}
	}

	if hostCount != 1 || rawHost == "" {
		writePlainHTTPError(raw, 400, "Bad Request")
		return
	}

	reqHost, _, hostOK := parseAndValidateHostHeader(rawHost)
	if !hostOK {
		writePlainHTTPError(raw, 400, "Bad Request")
		return
	}

	if !l.isHostAllowed(reqHost, raw.LocalAddr()) {
		writePlainHTTPError(raw, 421, "Misdirected Request")
		return
	}

	targetHost := reqHost
	if l.canonicalHost != "" {
		targetHost = l.canonicalHost
	}

	targetPort := 0
	if tcpAddr, ok := raw.LocalAddr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		targetPort = tcpAddr.Port
	}

	authority := formatHTTPSAuthority(targetHost, targetPort)
	location := "https://" + authority + reqPath
	resp := fmt.Sprintf("HTTP/1.1 308 Permanent Redirect\r\nLocation: %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", location)
	_ = raw.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = raw.Write([]byte(resp))
	_ = raw.Close()
}

func (l *HTTPSRedirectListener) isHostAllowed(host string, localAddr net.Addr) bool {
	if _, ok := l.allowedHosts[host]; ok {
		return true
	}
	if tcpAddr, ok := localAddr.(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsUnspecified() {
		if localHost := normalizeAllowlistHost(tcpAddr.IP.String()); localHost != "" && host == localHost {
			return true
		}
	}
	return false
}

func writePlainHTTPError(raw net.Conn, code int, statusText string) {
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, statusText)
	_ = raw.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = raw.Write([]byte(resp))
	_ = raw.Close()
}

func looksLikePlainHTTP(line string) bool {
	prefixes := []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "}
	for _, p := range prefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

func sanitizeRedirectPath(raw string) (string, bool) {
	if raw == "" {
		return "/", true
	}
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == ' ' || b == '\\' {
			return "", false
		}
	}
	return raw, true
}

func parseAndValidateHostHeader(raw string) (string, int, bool) {
	if raw == "" || len(raw) > 260 {
		return "", 0, false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b == 0x7f || b == '@' || b == '/' || b == '\\' || b == '?' || b == '#' {
			return "", 0, false
		}
	}
	host := raw
	port := 0
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			host = raw[1 : len(raw)-1]
		} else {
			h, pStr, err := net.SplitHostPort(raw)
			if err != nil {
				return "", 0, false
			}
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 1 || p > 65535 {
				return "", 0, false
			}
			host = h
			port = p
		}
	} else if strings.Count(raw, ":") == 1 {
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false
		}
		p, pErr := strconv.Atoi(pStr)
		if pErr != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		host = h
		port = p
	} else if strings.Contains(raw, ":") {
		return "", 0, false
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !isValidHostSyntax(host) {
		return "", 0, false
	}
	return host, port, true
}

func normalizeAllowlistHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = h
	}
	trimmed = strings.Trim(trimmed, "[]")
	trimmed = strings.TrimSuffix(strings.ToLower(trimmed), ".")
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	if !isValidHostSyntax(trimmed) {
		return ""
	}
	return trimmed
}

func isValidHostSyntax(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsUnspecified()
	}
	return reValidHostname.MatchString(host)
}

func formatHTTPSAuthority(host string, port int) string {
	if port > 0 && port != 443 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func (l *HTTPSRedirectListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connCh:
		return conn, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *HTTPSRedirectListener) closeInternal() {
	l.closeOnce.Do(func() {
		close(l.doneCh)
		_ = l.inner.Close()
	})
}

func (l *HTTPSRedirectListener) Close() error {
	l.closeInternal()
	return nil
}

func (l *HTTPSRedirectListener) Addr() net.Addr {
	return l.inner.Addr()
}
