package netprobe

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"
)

type OutboundProbeResult struct {
	Status      string `json:"status,omitempty"`
	LatencyMs   int    `json:"latency_ms,omitempty"`
	ExitIP      string `json:"exit_ip,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Reachable   bool   `json:"reachable"`
	Confirmed   bool   `json:"confirmed,omitempty"`
	PingMs      int    `json:"ping_ms"`
	Error       string `json:"error,omitempty"`
}

func ProbeOutboundEndpoint(ctx context.Context, protocol, endpoint string, timeout time.Duration) OutboundProbeResult {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return OutboundProbeResult{Status: "error", Reachable: false, Error: "empty outbound endpoint"}
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return OutboundProbeResult{Status: "error", Reachable: false, Error: "invalid host:port endpoint"}
	}
	if err := validateStrictHostPort(host, portStr, false); err != nil {
		return OutboundProbeResult{Status: "error", Reachable: false, Error: err.Error()}
	}
	timeout = clampProbeTimeout(timeout, 4*time.Second, 10*time.Second)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	release, err := acquireProbeSlot(probeCtx)
	if err != nil {
		return OutboundProbeResult{Status: "error", Reachable: false, Error: err.Error()}
	}
	defer release()

	proto := strings.ToLower(strings.TrimSpace(protocol))
	dialer := strictProbeDialer(timeout, false)
	start := time.Now()

	switch proto {
	case "wireguard", "warp":
		conn, err := dialer.DialContext(probeCtx, "udp", endpoint)
		if err != nil {
			return OutboundProbeResult{Status: "error", Reachable: false, Error: err.Error()}
		}
		defer conn.Close()
		wait := timeout / 2
		if wait < 200*time.Millisecond {
			wait = 200 * time.Millisecond
		}
		if wait > 800*time.Millisecond {
			wait = 800 * time.Millisecond
		}
		reachable, confirmed, probeErr := probeUDPConn(conn, wait)
		if !reachable {
			return OutboundProbeResult{Status: "error", Reachable: false, Error: probeErr.Error()}
		}
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		return OutboundProbeResult{Status: "ok", LatencyMs: elapsed, Reachable: true, Confirmed: confirmed, PingMs: elapsed}

	default:
		conn, err := dialProbeTCP(probeCtx, dialer, "tcp", endpoint)
		if err != nil {
			return OutboundProbeResult{Status: "error", Reachable: false, Error: err.Error()}
		}
		_ = conn.Close()
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		return OutboundProbeResult{Status: "ok", LatencyMs: elapsed, Reachable: true, Confirmed: true, PingMs: elapsed}
	}
}

func probeUDPConn(conn net.Conn, wait time.Duration) (bool, bool, error) {
	_ = conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write([]byte{0x00}); err != nil {
		return false, false, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return true, true, nil
	}
	if err != nil && isProbeTimeout(err) {
		return true, false, nil
	}
	if err == nil {
		err = errors.New("empty udp reply")
	}
	return false, false, err
}

func isProbeTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
