package netprobe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

const maxDNSServers = 8

var defaultDNSServers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

var readProbeFile = os.ReadFile

func stripDNSComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' || line[i] == ';' {
			return line[:i]
		}
	}
	return line
}

func normalizeNameserverValue(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "[]")
	if idx := strings.Index(value, "%"); idx >= 0 {
		value = value[:idx]
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func ParseResolvConf(data []byte) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, maxDNSServers)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(stripDNSComment(line))
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		server, ok := normalizeNameserverValue(fields[1])
		if !ok || seen[server] {
			continue
		}
		seen[server] = true
		out = append(out, server)
		if len(out) >= maxDNSServers {
			break
		}
	}
	return out
}

func usableDNSServers(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, server := range servers {
		addr, err := netip.ParseAddr(server)
		if err != nil || isConfiguredBlockedAddr(addr) {
			continue
		}
		out = append(out, server)
	}
	return out
}

func detectSystemDNSServers() []string {
	data, err := readProbeFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	parsed := ParseResolvConf(data)
	hasStub := false
	for _, server := range parsed {
		if server == "127.0.0.53" {
			hasStub = true
			break
		}
	}
	if hasStub {
		if upstream, upstreamErr := readProbeFile("/run/systemd/resolve/resolv.conf"); upstreamErr == nil {
			if usable := usableDNSServers(ParseResolvConf(upstream)); len(usable) > 0 {
				return usable
			}
		}
	}
	return usableDNSServers(parsed)
}

func normalizeDNSServerEntry(raw string) (string, error) {
	value := strings.TrimSpace(stripDNSComment(raw))
	if value == "" {
		return "", errors.New("empty dns server")
	}
	host := value
	if h, portStr, err := net.SplitHostPort(value); err == nil {
		port, portErr := parseProbePort(portStr)
		if portErr != nil || port != 53 {
			return "", errors.New("dns server port must be 53")
		}
		host = h
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = strings.Trim(value, "[]")
	}
	server, ok := normalizeNameserverValue(host)
	if !ok {
		return "", fmt.Errorf("dns server %q must be an IP address", raw)
	}
	addr, _ := netip.ParseAddr(server)
	if isConfiguredBlockedAddr(addr) {
		return "", fmt.Errorf("dns server %q is blocked by SSRF policy", raw)
	}
	return server, nil
}

type dnsServerEntry struct {
	raw    string
	server string
	valid  bool
}

func normalizeDNSServerEntries(input []string) []dnsServerEntry {
	seen := make(map[string]bool)
	out := make([]dnsServerEntry, 0, len(input))
	for _, raw := range input {
		if len(out) >= maxDNSServers {
			break
		}
		server, err := normalizeDNSServerEntry(raw)
		if err != nil {
			out = append(out, dnsServerEntry{raw: strings.TrimSpace(raw)})
			continue
		}
		if seen[server] {
			continue
		}
		seen[server] = true
		out = append(out, dnsServerEntry{raw: server, server: server, valid: true})
	}
	return out
}
