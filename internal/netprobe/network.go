package netprobe

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type DNSProbeResult struct {
	Server    string  `json:"server"`
	Reachable bool    `json:"reachable"`
	LatencyMs float64 `json:"latency_ms"`
}

type NetworkProbeRequest struct {
	PeerHost       string   `json:"peer_host,omitempty"`
	PeerPort       int      `json:"peer_port,omitempty"`
	CandidatePorts []int    `json:"candidate_ports,omitempty"`
	DNSServers     []string `json:"dns_servers,omitempty"`
	TimeoutMs      int      `json:"timeout_ms,omitempty"`
}

type NetworkProbeResult struct {
	DetectedMTU int              `json:"detected_mtu"`
	PeerRTTMs   float64          `json:"peer_rtt_ms"`
	PeerReach   bool             `json:"peer_reachable"`
	FreePorts   []int            `json:"free_ports"`
	DNSResults  []DNSProbeResult `json:"dns_results"`
	Error       string           `json:"error,omitempty"`
}

const maxCandidatePorts = 64

func ProbeNetwork(ctx context.Context, req NetworkProbeRequest) NetworkProbeResult {
	timeout := clampProbeTimeout(time.Duration(req.TimeoutMs)*time.Millisecond, 2*time.Second, 5*time.Second)
	if req.TimeoutMs <= 0 {
		timeout = 2 * time.Second
	}

	var entries []dnsServerEntry
	if len(req.DNSServers) == 0 {
		detected := detectSystemDNSServers()
		if len(detected) == 0 {
			detected = defaultDNSServers
		}
		entries = normalizeDNSServerEntries(detected)
	} else {
		entries = normalizeDNSServerEntries(req.DNSServers)
	}

	res := NetworkProbeResult{
		DetectedMTU: detectInterfaceMTU(),
		FreePorts:   make([]int, 0),
		DNSResults:  make([]DNSProbeResult, len(entries)),
	}

	var wg sync.WaitGroup
	for i, entry := range entries {
		if !entry.valid {
			res.DNSResults[i] = DNSProbeResult{Server: entry.raw, Reachable: false}
			continue
		}
		wg.Add(1)
		go func(idx int, ip string) {
			defer wg.Done()
			res.DNSResults[idx] = probeDNSServer(ctx, ip, timeout)
		}(i, entry.server)
	}

	peerHost := strings.TrimSpace(req.PeerHost)
	if peerHost != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			port := req.PeerPort
			if port <= 0 {
				port = 443
			}
			if port > 65535 {
				return
			}
			reach, rtt := probePeerHost(ctx, peerHost, port, timeout)
			res.PeerReach = reach
			res.PeerRTTMs = rtt
		}()
	}

	wg.Wait()

	sort.SliceStable(res.DNSResults, func(i, j int) bool {
		if res.DNSResults[i].Reachable != res.DNSResults[j].Reachable {
			return res.DNSResults[i].Reachable
		}
		return res.DNSResults[i].LatencyMs < res.DNSResults[j].LatencyMs
	})

	seenPorts := make(map[int]bool)
	checked := 0
	for _, p := range req.CandidatePorts {
		if checked >= maxCandidatePorts {
			break
		}
		if p <= 0 || p > 65535 || seenPorts[p] {
			continue
		}
		seenPorts[p] = true
		checked++
		if isPortAvailable(p) {
			res.FreePorts = append(res.FreePorts, p)
		}
	}

	return res
}

func detectInterfaceMTU() int {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 1500
	}
	best := 0
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.MTU > 0 && (best == 0 || iface.MTU < best) {
			best = iface.MTU
		}
	}
	if best < 1280 || best > 9000 {
		return 1500
	}
	return best
}

func probeDNSServer(ctx context.Context, ip string, timeout time.Duration) DNSProbeResult {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	release, err := acquireProbeSlot(probeCtx)
	if err != nil {
		return DNSProbeResult{Server: ip, Reachable: false}
	}
	defer release()
	start := time.Now()
	dialer := configuredProbeDialer(timeout)
	conn, err := dialer.DialContext(probeCtx, "udp", net.JoinHostPort(ip, "53"))
	if err != nil {
		return DNSProbeResult{Server: ip, Reachable: false}
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 'a', 0x0c, 'r', 'o', 'o', 't', '-', 's', 'e', 'r', 'v', 'e', 'r', 's', 0x03, 'n', 'e', 't', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := conn.Write(query); err != nil {
		return DNSProbeResult{Server: ip, Reachable: false}
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 || buf[0] != 0x12 || buf[1] != 0x34 || buf[2]&0x80 == 0 {
		return DNSProbeResult{Server: ip, Reachable: false}
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	return DNSProbeResult{
		Server:    ip,
		Reachable: true,
		LatencyMs: elapsed,
	}
}

func probePeerHost(ctx context.Context, host string, port int, timeout time.Duration) (bool, float64) {
	if err := validateConfiguredHost(host); err != nil {
		return false, 0
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	release, err := acquireProbeSlot(probeCtx)
	if err != nil {
		return false, 0
	}
	defer release()
	ports := []int{port, 443, 80, 22}
	seen := make(map[int]bool)
	dialer := configuredProbeDialer(timeout)
	for _, p := range ports {
		if p <= 0 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		start := time.Now()
		conn, err := dialProbeTCP(probeCtx, dialer, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", p)))
		if err == nil {
			_ = conn.Close()
			return true, float64(time.Since(start).Microseconds()) / 1000.0
		}
		if probeCtx.Err() != nil {
			return false, 0
		}
	}
	return false, 0
}

func isPortAvailable(port int) bool {
	addr := fmt.Sprintf(":%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}
