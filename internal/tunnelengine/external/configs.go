package external

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"mixgate/internal/agenthub"
)

func GenerateNoiseKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:]), nil
}

func DeriveNoisePublicKey(privB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid noise private key")
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.StdEncoding.EncodeToString(pub[:]), nil
}

func EnsureSelfSignedPEM(dir, baseName, sni string) (certPath, keyPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	certPath = filepath.Join(dir, baseName+".crt")
	keyPath = filepath.Join(dir, baseName+".key")
	if selfSignedPEMUsable(certPath, keyPath) {
		return certPath, keyPath, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return "", "", err
	}
	cn := strings.TrimSpace(sni)
	if cn == "" {
		cn = "cdn-edge.cloudflare-dns.com"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func selfSignedPEMUsable(certPath, keyPath string) bool {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	return !now.Before(leaf.NotBefore) && now.AddDate(0, 0, 30).Before(leaf.NotAfter)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func validPort(p int) bool {
	return p >= 1 && p <= 65535
}

func validateForwards(cfg agenthub.SyncTunnelItem, needListen, needTarget bool) error {
	seenListen := make(map[int]bool)
	for _, fwd := range cfg.EffectiveForwards() {
		if needListen && !validPort(fwd.ListenPort) {
			return fmt.Errorf("forward listen_port %d is out of range", fwd.ListenPort)
		}
		if needTarget && !validPort(fwd.TargetPort) {
			return fmt.Errorf("forward target_port %d is out of range", fwd.TargetPort)
		}
		if needListen && cfg.Role == "iran" {
			if seenListen[fwd.ListenPort] {
				return fmt.Errorf("duplicate forward listen_port %d", fwd.ListenPort)
			}
			seenListen[fwd.ListenPort] = true
		}
	}
	return nil
}

func quoteTOML(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				b.WriteString(fmt.Sprintf(`\u%04X`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quoteYAML(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				b.WriteString(fmt.Sprintf(`\x%02X`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func sanitizeServiceID(name string, tunnelID int64) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' || r == ' ' {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return fmt.Sprintf("tun_%d", tunnelID)
	}
	return fmt.Sprintf("%s_%d", res, tunnelID)
}

func cleanHost(raw string) string {
	h := strings.TrimSpace(raw)
	if hostOnly, _, err := net.SplitHostPort(h); err == nil && hostOnly != "" {
		h = hostOnly
	}
	return strings.Trim(h, "[]")
}

func targetHostOrLoopback(cfg agenthub.SyncTunnelItem) string {
	h := strings.TrimSpace(cfg.TargetHost)
	if h == "" || h == "0.0.0.0" || h == "::" {
		return "127.0.0.1"
	}
	return h
}

func forwardTargetHost(cfg agenthub.SyncTunnelItem, fwd agenthub.SyncTunnelForward) string {
	h := strings.TrimSpace(fwd.TargetHost)
	if h == "" || h == "0.0.0.0" || h == "::" {
		return targetHostOrLoopback(cfg)
	}
	return h
}

func forwardServiceSuffix(cfg agenthub.SyncTunnelItem, fwd agenthub.SyncTunnelForward, idx int) string {
	if len(cfg.EffectiveForwards()) <= 1 {
		return ""
	}
	if fwd.InboundID > 0 {
		return fmt.Sprintf("_%d", fwd.InboundID)
	}
	return fmt.Sprintf("_%d", idx+1)
}

func normalizeBackhaulTransport(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcp", "tcpmux", "udp", "ws", "wsmux", "wss", "wssmux":
		return strings.ToLower(strings.TrimSpace(mode))
	case "tcp_mux":
		return "tcpmux"
	default:
		return "tcpmux"
	}
}

func GenerateBackhaulTOML(cfg agenthub.SyncTunnelItem, webPort int, certPath, keyPath string) (string, error) {
	if err := validateForwards(cfg, cfg.Role == "iran", cfg.Role == "iran"); err != nil {
		return "", err
	}
	transport := normalizeBackhaulTransport(cfg.Mode)
	chanSize := cfg.ChannelSize
	if chanSize <= 0 {
		chanSize = 256
	}
	heartbeat := cfg.HeartbeatSec
	if heartbeat <= 0 {
		heartbeat = 20
	}
	keepalive := cfg.KeepaliveSec
	if keepalive <= 0 {
		keepalive = 25
	}
	muxCon := cfg.MuxConns
	if muxCon <= 0 {
		muxCon = 8
	}
	muxVer := cfg.MuxVersion
	if muxVer <= 0 {
		muxVer = 2
	}
	muxFrame := cfg.MuxFrameSize
	if muxFrame <= 0 {
		muxFrame = 16384
	}
	muxRecv := cfg.MuxReceiveBuffer
	if muxRecv <= 0 {
		muxRecv = 1048576
	}
	muxStream := cfg.MuxStreamBuffer
	if muxStream <= 0 {
		muxStream = 524288
	}
	mss := cfg.MSS
	if mss <= 0 {
		mss = 1280
	}
	soRcv := cfg.SoRcvBuf
	if soRcv <= 0 {
		soRcv = 524288
	}
	soSnd := cfg.SoSndBuf
	if soSnd <= 0 {
		soSnd = 524288
	}
	connPool := cfg.ConnectionPool
	if connPool <= 0 {
		connPool = 8
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10
	}
	retryInt := cfg.RetryInterval
	if retryInt <= 0 {
		retryInt = 3
	}

	var b strings.Builder
	if cfg.Role == "iran" {
		if !validPort(cfg.TransportPort) || !validPort(cfg.ListenPort) || !validPort(cfg.TargetPort) {
			return "", fmt.Errorf("backhaul server requires valid transport_port, listen_port, and target_port")
		}
		b.WriteString("[server]\n")
		b.WriteString(fmt.Sprintf("bind_addr = %s\n", quoteTOML(fmt.Sprintf("0.0.0.0:%d", cfg.TransportPort))))
		b.WriteString(fmt.Sprintf("transport = %s\n", quoteTOML(transport)))
		b.WriteString(fmt.Sprintf("accept_udp = %v\n", cfg.CarryUDP))
		b.WriteString(fmt.Sprintf("token = %s\n", quoteTOML(cfg.PSK)))
		b.WriteString(fmt.Sprintf("nodelay = %v\n", backhaulNoDelay(cfg)))
		b.WriteString(fmt.Sprintf("channel_size = %d\n", chanSize))
		b.WriteString(fmt.Sprintf("heartbeat = %d\n", heartbeat))
		b.WriteString(fmt.Sprintf("keepalive_period = %d\n", keepalive))
		b.WriteString(fmt.Sprintf("mux_con = %d\n", muxCon))
		b.WriteString(fmt.Sprintf("mux_version = %d\n", muxVer))
		b.WriteString(fmt.Sprintf("mux_framesize = %d\n", muxFrame))
		b.WriteString(fmt.Sprintf("mux_recievebuffer = %d\n", muxRecv))
		b.WriteString(fmt.Sprintf("mux_streambuffer = %d\n", muxStream))
		b.WriteString(fmt.Sprintf("mss = %d\n", mss))
		b.WriteString(fmt.Sprintf("so_rcvbuf = %d\n", soRcv))
		b.WriteString(fmt.Sprintf("so_sndbuf = %d\n", soSnd))
		if cfg.SendProxyProtocol && transport != "udp" {
			b.WriteString("proxy_protocol = true\n")
		}
		b.WriteString("sniffer = true\n")
		if webPort > 0 {
			b.WriteString(fmt.Sprintf("web_port = %d\n", webPort))
		}
		if (transport == "wss" || transport == "wssmux") && certPath != "" && keyPath != "" {
			b.WriteString(fmt.Sprintf("tls_cert = %s\n", quoteTOML(certPath)))
			b.WriteString(fmt.Sprintf("tls_key = %s\n", quoteTOML(keyPath)))
		}
		portMaps := make([]string, 0, len(cfg.EffectiveForwards()))
		for _, fwd := range cfg.EffectiveForwards() {
			host := forwardTargetHost(cfg, fwd)
			portMap := fmt.Sprintf("%d=%s:%d", fwd.ListenPort, host, fwd.TargetPort)
			if host == "127.0.0.1" {
				portMap = fmt.Sprintf("%d=%d", fwd.ListenPort, fwd.TargetPort)
			}
			portMaps = append(portMaps, quoteTOML(portMap))
		}
		b.WriteString(fmt.Sprintf("ports = [%s]\n", strings.Join(portMaps, ", ")))
		return b.String(), nil
	}

	peer := cleanHost(cfg.PeerHost)
	if peer == "" || !validPort(cfg.TransportPort) {
		return "", fmt.Errorf("backhaul client requires peer_host and valid transport_port")
	}
	b.WriteString("[client]\n")
	b.WriteString(fmt.Sprintf("remote_addr = %s\n", quoteTOML(net.JoinHostPort(peer, fmt.Sprintf("%d", cfg.TransportPort)))))
	b.WriteString(fmt.Sprintf("transport = %s\n", quoteTOML(transport)))
	b.WriteString(fmt.Sprintf("token = %s\n", quoteTOML(cfg.PSK)))
	b.WriteString(fmt.Sprintf("connection_pool = %d\n", connPool))
	b.WriteString(fmt.Sprintf("aggressive_pool = %v\n", cfg.AggressivePool))
	b.WriteString(fmt.Sprintf("keepalive_period = %d\n", keepalive))
	b.WriteString(fmt.Sprintf("dial_timeout = %d\n", dialTimeout))
	b.WriteString(fmt.Sprintf("nodelay = %v\n", backhaulNoDelay(cfg)))
	b.WriteString(fmt.Sprintf("retry_interval = %d\n", retryInt))
	b.WriteString(fmt.Sprintf("mux_version = %d\n", muxVer))
	b.WriteString(fmt.Sprintf("mux_framesize = %d\n", muxFrame))
	b.WriteString(fmt.Sprintf("mux_recievebuffer = %d\n", muxRecv))
	b.WriteString(fmt.Sprintf("mux_streambuffer = %d\n", muxStream))
	b.WriteString(fmt.Sprintf("so_rcvbuf = %d\n", soRcv))
	b.WriteString(fmt.Sprintf("so_sndbuf = %d\n", soSnd))
	return b.String(), nil
}

func normalizeRatholeTransport(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcp", "noise", "tls", "websocket":
		return strings.ToLower(strings.TrimSpace(mode))
	case "ws", "wss":
		return "websocket"
	default:
		return "tcp"
	}
}

func GenerateRatholeTOML(cfg agenthub.SyncTunnelItem, certPath, keyPath string) (string, error) {
	return GenerateRatholeTOMLWithBindAddr(cfg, certPath, keyPath, "")
}

func GenerateRatholeTOMLWithBindAddr(cfg agenthub.SyncTunnelItem, certPath, keyPath, tcpBindAddrOverride string) (string, error) {
	var overrides map[int]string
	if strings.TrimSpace(tcpBindAddrOverride) != "" {
		overrides = map[int]string{cfg.ListenPort: tcpBindAddrOverride}
	}
	return GenerateRatholeTOMLWithBindAddrs(cfg, certPath, keyPath, overrides)
}

func GenerateRatholeTOMLWithBindAddrs(cfg agenthub.SyncTunnelItem, certPath, keyPath string, tcpBindAddrOverrides map[int]string) (string, error) {
	if err := validateForwards(cfg, cfg.Role == "iran", cfg.Role != "iran"); err != nil {
		return "", err
	}
	transport := normalizeRatholeTransport(cfg.Mode)
	svcBase := sanitizeServiceID(cfg.Name, cfg.TunnelID)
	carryTCP := cfg.CarryTCP
	carryUDP := cfg.CarryUDP
	if !carryTCP && !carryUDP {
		carryTCP = true
	}

	hb := cfg.HeartbeatSec
	if hb <= 0 {
		hb = 25
	}
	if hb > 3600 {
		hb = 3600
	}

	var b strings.Builder
	if cfg.Role == "iran" {
		if !validPort(cfg.TransportPort) || !validPort(cfg.ListenPort) {
			return "", fmt.Errorf("rathole server requires valid transport_port and listen_port")
		}
		b.WriteString("[server]\n")
		b.WriteString(fmt.Sprintf("bind_addr = %s\n", quoteTOML(fmt.Sprintf("0.0.0.0:%d", cfg.TransportPort))))
		b.WriteString(fmt.Sprintf("default_token = %s\n", quoteTOML(cfg.PSK)))
		b.WriteString(fmt.Sprintf("heartbeat_interval = %d\n\n", hb))

		b.WriteString("[server.transport]\n")
		b.WriteString(fmt.Sprintf("type = %s\n\n", quoteTOML(transport)))

		switch transport {
		case "noise":
			b.WriteString("[server.transport.noise]\n")
			b.WriteString(fmt.Sprintf("local_private_key = %s\n\n", quoteTOML(cfg.NoisePrivateKey)))
		case "tls":
			b.WriteString("[server.transport.tls]\n")
			b.WriteString(fmt.Sprintf("pkcs12 = %s\n", quoteTOML(certPath)))
			b.WriteString(fmt.Sprintf("pkcs12_password = %s\n\n", quoteTOML(cfg.PSK)))
		case "websocket":
			b.WriteString("[server.transport.websocket]\n")
			b.WriteString("tls = false\n\n")
		}

		for idx, fwd := range cfg.EffectiveForwards() {
			suffix := forwardServiceSuffix(cfg, fwd, idx)
			if carryTCP {
				svcName := svcBase + suffix
				if carryUDP {
					svcName = svcBase + suffix + "_tcp"
				}
				tcpBind := fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort)
				if override := strings.TrimSpace(tcpBindAddrOverrides[fwd.ListenPort]); override != "" {
					tcpBind = override
				}
				b.WriteString(fmt.Sprintf("[server.services.%s]\n", svcName))
				b.WriteString("type = \"tcp\"\n")
				b.WriteString(fmt.Sprintf("bind_addr = %s\n\n", quoteTOML(tcpBind)))
			}
			if carryUDP {
				svcName := svcBase + suffix
				if carryTCP {
					svcName = svcBase + suffix + "_udp"
				}
				b.WriteString(fmt.Sprintf("[server.services.%s]\n", svcName))
				b.WriteString("type = \"udp\"\n")
				b.WriteString(fmt.Sprintf("bind_addr = %s\n\n", quoteTOML(fmt.Sprintf("0.0.0.0:%d", fwd.ListenPort))))
			}
		}
		return b.String(), nil
	}

	peer := cleanHost(cfg.PeerHost)
	if peer == "" || !validPort(cfg.TransportPort) || !validPort(cfg.TargetPort) {
		return "", fmt.Errorf("rathole client requires peer_host, valid transport_port, and valid target_port")
	}
	b.WriteString("[client]\n")
	b.WriteString(fmt.Sprintf("remote_addr = %s\n", quoteTOML(net.JoinHostPort(peer, fmt.Sprintf("%d", cfg.TransportPort)))))
	b.WriteString(fmt.Sprintf("default_token = %s\n", quoteTOML(cfg.PSK)))
	b.WriteString(fmt.Sprintf("heartbeat_timeout = %d\n", hb*2))
	retryInt := cfg.RetryInterval
	if retryInt <= 0 {
		retryInt = 2
	}
	b.WriteString(fmt.Sprintf("retry_interval = %d\n\n", retryInt))

	b.WriteString("[client.transport]\n")
	b.WriteString(fmt.Sprintf("type = %s\n\n", quoteTOML(transport)))

	switch transport {
	case "noise":
		b.WriteString("[client.transport.noise]\n")
		b.WriteString(fmt.Sprintf("remote_public_key = %s\n\n", quoteTOML(cfg.NoisePublicKey)))
	case "tls":
		b.WriteString("[client.transport.tls]\n")
		if cfg.SNI != "" {
			b.WriteString(fmt.Sprintf("hostname = %s\n", quoteTOML(cfg.SNI)))
		}
		if certPath != "" {
			b.WriteString(fmt.Sprintf("trusted_root = %s\n", quoteTOML(certPath)))
		}
		b.WriteString("\n")
	case "websocket":
		b.WriteString("[client.transport.websocket]\n")
		b.WriteString("tls = false\n\n")
	}

	for idx, fwd := range cfg.EffectiveForwards() {
		suffix := forwardServiceSuffix(cfg, fwd, idx)
		localTarget := net.JoinHostPort(forwardTargetHost(cfg, fwd), fmt.Sprintf("%d", fwd.TargetPort))
		if carryTCP {
			svcName := svcBase + suffix
			if carryUDP {
				svcName = svcBase + suffix + "_tcp"
			}
			b.WriteString(fmt.Sprintf("[client.services.%s]\n", svcName))
			b.WriteString("type = \"tcp\"\n")
			b.WriteString(fmt.Sprintf("local_addr = %s\n\n", quoteTOML(localTarget)))
		}
		if carryUDP {
			svcName := svcBase + suffix
			if carryTCP {
				svcName = svcBase + suffix + "_udp"
			}
			b.WriteString(fmt.Sprintf("[client.services.%s]\n", svcName))
			b.WriteString("type = \"udp\"\n")
			b.WriteString(fmt.Sprintf("local_addr = %s\n\n", quoteTOML(localTarget)))
		}
	}
	return b.String(), nil
}

func parseGOSTListenerType(mode string) (listenerType string, isDirect bool) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "direct" {
		return "tcp", true
	}
	m = strings.TrimPrefix(m, "relay+")
	switch m {
	case "tcp", "tls", "ws", "wss", "mwss", "kcp", "quic", "grpc", "h2":
		return m, false
	default:
		return "tcp", false
	}
}

func GenerateGOSTYAML(cfg agenthub.SyncTunnelItem, metricsPort int) (string, error) {
	listenerType, isDirect := parseGOSTListenerType(cfg.Mode)
	needForwards := isDirect || cfg.Role != "iran"
	if err := validateForwards(cfg, needForwards, needForwards); err != nil {
		return "", err
	}
	carryTCP := cfg.CarryTCP
	carryUDP := cfg.CarryUDP
	if !carryTCP && !carryUDP {
		carryTCP = true
	}
	svcBase := sanitizeServiceID(cfg.Name, cfg.TunnelID)

	ppVer := 2
	if cfg.ProxyProtocolVersion == 1 {
		ppVer = 1
	}

	var b strings.Builder
	b.WriteString("services:\n")

	if isDirect {
		if cfg.Role == "iran" {
			peer := cleanHost(cfg.PeerHost)
			if peer == "" || !validPort(cfg.ListenPort) || !validPort(cfg.TargetPort) {
				return "", fmt.Errorf("gost direct requires peer_host, valid listen_port, and valid target_port")
			}
			for idx, fwd := range cfg.EffectiveForwards() {
				suffix := forwardServiceSuffix(cfg, fwd, idx)
				remoteTarget := net.JoinHostPort(peer, fmt.Sprintf("%d", fwd.TargetPort))
				if carryTCP {
					b.WriteString(fmt.Sprintf("  - name: %s%s_tcp\n", svcBase, suffix))
					b.WriteString(fmt.Sprintf("    addr: %s\n", quoteYAML(fmt.Sprintf(":%d", fwd.ListenPort))))
					b.WriteString("    handler:\n      type: tcp\n")
					if cfg.SendProxyProtocol {
						b.WriteString("      metadata:\n")
						b.WriteString(fmt.Sprintf("        proxyProtocol: %d\n", ppVer))
					}
					b.WriteString("    listener:\n      type: tcp\n")
					b.WriteString("    forwarder:\n      nodes:\n")
					b.WriteString(fmt.Sprintf("        - name: target_tcp%s\n          addr: %s\n", suffix, quoteYAML(remoteTarget)))
				}
				if carryUDP {
					b.WriteString(fmt.Sprintf("  - name: %s%s_udp\n", svcBase, suffix))
					b.WriteString(fmt.Sprintf("    addr: %s\n", quoteYAML(fmt.Sprintf(":%d", fwd.ListenPort))))
					b.WriteString("    handler:\n      type: udp\n")
					b.WriteString("    listener:\n      type: udp\n")
					b.WriteString("    forwarder:\n      nodes:\n")
					b.WriteString(fmt.Sprintf("        - name: target_udp%s\n          addr: %s\n", suffix, quoteYAML(remoteTarget)))
				}
			}
		} else {
			b.WriteString(fmt.Sprintf("  - name: %s_noop\n", svcBase))
			b.WriteString("    addr: \"127.0.0.1:0\"\n")
			b.WriteString("    handler:\n      type: auto\n")
			b.WriteString("    listener:\n      type: tcp\n")
		}
	} else if cfg.Role == "iran" {
		if !validPort(cfg.TransportPort) {
			return "", fmt.Errorf("gost relay server requires valid transport_port")
		}
		b.WriteString(fmt.Sprintf("  - name: %s_relay\n", svcBase))
		b.WriteString(fmt.Sprintf("    addr: %s\n", quoteYAML(fmt.Sprintf(":%d", cfg.TransportPort))))
		b.WriteString("    handler:\n")
		b.WriteString("      type: relay\n")
		b.WriteString("      auth:\n")
		b.WriteString("        username: \"mixgate\"\n")
		b.WriteString(fmt.Sprintf("        password: %s\n", quoteYAML(cfg.PSK)))
		b.WriteString("      metadata:\n")
		b.WriteString("        bind: true\n")
		b.WriteString("    listener:\n")
		b.WriteString(fmt.Sprintf("      type: %s\n", listenerType))
		if (listenerType == "ws" || listenerType == "wss" || listenerType == "mwss") && cfg.WSPath != "" {
			b.WriteString("      metadata:\n")
			b.WriteString(fmt.Sprintf("        path: %s\n", quoteYAML(cfg.WSPath)))
		}
	} else {
		peer := cleanHost(cfg.PeerHost)
		if peer == "" || !validPort(cfg.TransportPort) || !validPort(cfg.ListenPort) || !validPort(cfg.TargetPort) {
			return "", fmt.Errorf("gost reverse client requires peer_host, valid transport_port, valid listen_port, and valid target_port")
		}
		chainName := svcBase + "_chain"
		for idx, fwd := range cfg.EffectiveForwards() {
			suffix := forwardServiceSuffix(cfg, fwd, idx)
			localTarget := net.JoinHostPort(forwardTargetHost(cfg, fwd), fmt.Sprintf("%d", fwd.TargetPort))
			if carryTCP {
				b.WriteString(fmt.Sprintf("  - name: %s%s_rtcp\n", svcBase, suffix))
				b.WriteString(fmt.Sprintf("    addr: %s\n", quoteYAML(fmt.Sprintf(":%d", fwd.ListenPort))))
				b.WriteString("    handler:\n      type: rtcp\n")
				if cfg.SendProxyProtocol {
					b.WriteString("      metadata:\n")
					b.WriteString(fmt.Sprintf("        proxyProtocol: %d\n", ppVer))
				}
				b.WriteString("    listener:\n")
				b.WriteString("      type: rtcp\n")
				b.WriteString(fmt.Sprintf("      chain: %s\n", chainName))
				b.WriteString("    forwarder:\n      nodes:\n")
				b.WriteString(fmt.Sprintf("        - name: local_tcp%s\n          addr: %s\n", suffix, quoteYAML(localTarget)))
			}
			if carryUDP {
				b.WriteString(fmt.Sprintf("  - name: %s%s_rudp\n", svcBase, suffix))
				b.WriteString(fmt.Sprintf("    addr: %s\n", quoteYAML(fmt.Sprintf(":%d", fwd.ListenPort))))
				b.WriteString("    handler:\n      type: rudp\n")
				b.WriteString("    listener:\n")
				b.WriteString("      type: rudp\n")
				b.WriteString(fmt.Sprintf("      chain: %s\n", chainName))
				b.WriteString("    forwarder:\n      nodes:\n")
				b.WriteString(fmt.Sprintf("        - name: local_udp%s\n          addr: %s\n", suffix, quoteYAML(localTarget)))
			}
		}

		b.WriteString("chains:\n")
		b.WriteString(fmt.Sprintf("  - name: %s\n", chainName))
		b.WriteString("    hops:\n")
		b.WriteString("      - name: iran_relay\n")
		b.WriteString("        nodes:\n")
		b.WriteString("          - name: iran_entry\n")
		b.WriteString(fmt.Sprintf("            addr: %s\n", quoteYAML(net.JoinHostPort(peer, fmt.Sprintf("%d", cfg.TransportPort)))))
		b.WriteString("            connector:\n")
		b.WriteString("              type: relay\n")
		b.WriteString("              auth:\n")
		b.WriteString("                username: \"mixgate\"\n")
		b.WriteString(fmt.Sprintf("                password: %s\n", quoteYAML(cfg.PSK)))
		b.WriteString("            dialer:\n")
		b.WriteString(fmt.Sprintf("              type: %s\n", listenerType))
		if listenerType == "tls" || listenerType == "wss" || listenerType == "mwss" || listenerType == "quic" || listenerType == "h2" {
			b.WriteString("              tls:\n")
			b.WriteString("                secure: false\n")
			if cfg.SNI != "" {
				b.WriteString(fmt.Sprintf("                serverName: %s\n", quoteYAML(cfg.SNI)))
			}
		}
	}

	if metricsPort > 0 {
		b.WriteString("metrics:\n")
		b.WriteString(fmt.Sprintf("  addr: %s\n", quoteYAML(fmt.Sprintf("127.0.0.1:%d", metricsPort))))
		b.WriteString("  path: \"/metrics\"\n")
	}

	return b.String(), nil
}

func backhaulNoDelay(cfg agenthub.SyncTunnelItem) bool {
	if cfg.NoDelay {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(cfg.Preset), "throughput")
}

func GenerateUDP2RawConf(cfg agenthub.SyncTunnelItem, localPort, remotePort int) (string, error) {
	if strings.TrimSpace(cfg.PSK) == "" {
		return "", fmt.Errorf("udp2raw FakeTCP requires a tunnel PSK; refusing unauthenticated forwarding")
	}
	if strings.ContainsAny(cfg.PSK, " \t\r\n") {
		return "", fmt.Errorf("udp2raw FakeTCP PSK must not contain whitespace")
	}
	if cfg.TransportPort <= 0 || cfg.TransportPort > 65535 {
		return "", fmt.Errorf("udp2raw FakeTCP requires a valid transport_port")
	}
	mtuWarn := cfg.MTU
	if mtuWarn < 576 || mtuWarn > 1400 {
		mtuWarn = 1280
	}
	var b strings.Builder
	if cfg.Role == "iran" {
		peer := cleanHost(cfg.PeerHost)
		if peer == "" {
			return "", fmt.Errorf("udp2raw FakeTCP client on Iran relay requires peer_host (kharej server IP/domain)")
		}
		if localPort <= 0 || localPort > 65535 {
			return "", fmt.Errorf("udp2raw FakeTCP requires a valid listen_port")
		}
		b.WriteString("-c\n")
		b.WriteString(fmt.Sprintf("-l 0.0.0.0:%d\n", localPort))
		b.WriteString(fmt.Sprintf("-r %s\n", net.JoinHostPort(peer, fmt.Sprintf("%d", cfg.TransportPort))))
	} else {
		if remotePort <= 0 || remotePort > 65535 {
			return "", fmt.Errorf("udp2raw FakeTCP requires a valid target_port")
		}
		b.WriteString("-s\n")
		b.WriteString(fmt.Sprintf("-l 0.0.0.0:%d\n", cfg.TransportPort))
		b.WriteString(fmt.Sprintf("-r %s\n", net.JoinHostPort(targetHostOrLoopback(cfg), fmt.Sprintf("%d", remotePort))))
	}
	b.WriteString(fmt.Sprintf("-k %s\n", cfg.PSK))
	b.WriteString("--raw-mode faketcp\n")
	b.WriteString("--cipher-mode aes128cbc\n")
	b.WriteString("--auth-mode hmac_sha1\n")
	b.WriteString("-a\n")
	b.WriteString("--keep-rule\n")
	b.WriteString("--wait-lock\n")
	b.WriteString("--retry-on-error\n")
	b.WriteString("--sock-buf 512\n")
	b.WriteString(fmt.Sprintf("--mtu-warn %d\n", mtuWarn))
	b.WriteString("--log-level 4\n")
	b.WriteString("--disable-color\n")
	return b.String(), nil
}

func ClassifyUDP2RawError(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied") || strings.Contains(lower, "cap_net_raw") || strings.Contains(lower, "raw socket"):
		return "udp2raw FakeTCP needs root or CAP_NET_RAW plus CAP_NET_ADMIN (for the iptables RST-drop rule); run the agent as root or grant both capabilities to the agent service, then restart the tunnel"
	case strings.Contains(lower, "iptables"):
		return "udp2raw FakeTCP could not add its iptables RST-drop rule; install iptables (apt install iptables / dnf install iptables) and ensure CAP_NET_ADMIN, then restart the tunnel: " + line
	case strings.Contains(lower, "address already in use") || strings.Contains(lower, "bind"):
		return "udp2raw FakeTCP port is already in use on this server; free the listen/transport port or change it in the tunnel settings: " + line
	case strings.Contains(lower, "no route to host") || strings.Contains(lower, "network is unreachable"):
		return "udp2raw FakeTCP cannot reach the peer; check the kharej server IP and that its firewall allows inbound TCP on the transport port: " + line
	default:
		return line
	}
}
