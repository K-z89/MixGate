package auth

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

var trustedProxiesCache struct {
	mu   sync.Mutex
	raw  string
	nets []*net.IPNet
}

func ParseTrustedProxies(raw string) ([]*net.IPNet, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	nets := make([]*net.IPNet, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return nil, fmt.Errorf("empty trusted proxy entry")
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q", entry)
			}
			if ones, _ := ipNet.Mask.Size(); ones == 0 {
				return nil, fmt.Errorf("trusted proxy CIDR %q trusts every address", entry)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(strings.Trim(entry, "[]"))
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q", entry)
		}
		bits := 128
		if ip.To4() != nil {
			bits = 32
			ip = ip.To4()
		}
		nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return nets, nil
}

func trustedProxiesFromEnv() []*net.IPNet {
	raw := strings.TrimSpace(os.Getenv("TRUSTED_PROXIES"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("MIXGATE_TRUSTED_PROXIES"))
	}
	trustedProxiesCache.mu.Lock()
	defer trustedProxiesCache.mu.Unlock()
	if trustedProxiesCache.raw == raw && raw != "" {
		return trustedProxiesCache.nets
	}
	nets, err := ParseTrustedProxies(raw)
	if err != nil {
		log.Printf("invalid TRUSTED_PROXIES configuration, trusting loopback proxies only: %v", err)
		nets = nil
	}
	trustedProxiesCache.raw = raw
	trustedProxiesCache.nets = nets
	return nets
}

func IsTrustedProxyIP(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, ipNet := range nets {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func IsTrustedProxyRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	remote := remoteIP(r)
	if strings.EqualFold(remote, "localhost") {
		return true
	}
	return IsTrustedProxyIP(net.ParseIP(remote), trustedProxiesFromEnv())
}

func ClientIPWithTrustedProxies(r *http.Request, nets []*net.IPNet) string {
	remote := remoteIP(r)
	if strings.EqualFold(remote, "localhost") {
		if forwarded := validIPString(r.Header.Get("X-Real-IP")); forwarded != "" {
			return forwarded
		}
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if forwarded := validIPString(parts[i]); forwarded != "" {
				return forwarded
			}
		}
		return remote
	}
	remoteAddr := net.ParseIP(remote)
	if !IsTrustedProxyIP(remoteAddr, nets) {
		return remote
	}
	if forwarded := validIPString(r.Header.Get("X-Real-IP")); forwarded != "" {
		return forwarded
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		if forwarded := validIPString(parts[i]); forwarded != "" {
			return forwarded
		}
	}
	return remote
}
