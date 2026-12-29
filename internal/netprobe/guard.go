package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mixgate/internal/netsec"
)

const (
	maxProbeConcurrency = 16
	probeRateBurst      = 64
	probeRatePerSecond  = 32
)

type probeLimiter struct {
	sem    chan struct{}
	mu     sync.Mutex
	tokens float64
	burst  float64
	rate   float64
	last   time.Time
}

func newProbeLimiter(concurrency int, burst float64, ratePerSecond float64) *probeLimiter {
	if concurrency < 1 {
		concurrency = 1
	}
	if burst < 1 {
		burst = 1
	}
	if ratePerSecond <= 0 {
		ratePerSecond = 1
	}
	return &probeLimiter{
		sem:    make(chan struct{}, concurrency),
		tokens: burst,
		burst:  burst,
		rate:   ratePerSecond,
		last:   time.Now(),
	}
}

var globalProbeLimiter = newProbeLimiter(maxProbeConcurrency, probeRateBurst, probeRatePerSecond)

var probeResolver *net.Resolver

var dialProbeTCP = func(ctx context.Context, dialer *net.Dialer, network string, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}

func (l *probeLimiter) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := l.waitToken(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case l.sem <- struct{}{}:
		return func() { <-l.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *probeLimiter) waitToken(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens += elapsed * l.rate
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.last = now
		}
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		deficit := 1 - l.tokens
		wait := time.Duration(deficit / l.rate * float64(time.Second))
		l.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func acquireProbeSlot(ctx context.Context) (func(), error) {
	release, err := globalProbeLimiter.acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("probe concurrency/rate limit: %w", err)
	}
	return release, nil
}

func clampProbeTimeout(timeout time.Duration, fallback time.Duration, max time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = fallback
	}
	if timeout > max {
		timeout = max
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	return timeout
}

func parseProbePort(portStr string) (int, error) {
	if portStr == "" || len(portStr) > 5 {
		return 0, errors.New("invalid port")
	}
	for _, c := range portStr {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid port")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return port, nil
}

func validateProbeHostname(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("invalid host")
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("host %q is blocked by SSRF policy", host)
	}
	labels := strings.Split(lower, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("invalid host")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid host")
		}
		labelNumeric := true
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z':
				labelNumeric = false
			case c >= '0' && c <= '9':
			case c == '-':
				labelNumeric = false
			default:
				return errors.New("invalid host")
			}
		}
		if strings.HasPrefix(label, "0x") {
			return errors.New("invalid host")
		}
		if !labelNumeric {
			allNumeric = false
		}
	}
	if allNumeric {
		return errors.New("invalid host")
	}
	return nil
}

func validateStrictHostPort(host string, portStr string, allowLoopbackForTest bool) error {
	if _, err := parseProbePort(portStr); err != nil {
		return err
	}
	if strings.Contains(host, "%") {
		return errors.New("invalid host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if netsec.IsBlockedAddr(addr, netsec.Options{AllowLoopbackForTest: allowLoopbackForTest}) {
			return fmt.Errorf("host %q is blocked by SSRF policy", host)
		}
		return nil
	}
	return validateProbeHostname(host)
}

func strictProbeDialer(timeout time.Duration, allowLoopbackForTest bool) *net.Dialer {
	dialer := netsec.NewSafeDialer(netsec.Options{
		Timeout:              timeout,
		AllowLoopbackForTest: allowLoopbackForTest,
	})
	dialer.Resolver = probeResolver
	return dialer
}

var configuredBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func isConfiguredBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, pfx := range configuredBlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func validateConfiguredHost(host string) error {
	if strings.Contains(host, "%") {
		return errors.New("invalid host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isConfiguredBlockedAddr(addr) {
			return fmt.Errorf("host %q is blocked by SSRF policy", host)
		}
		return nil
	}
	return validateProbeHostname(host)
}

func configuredProbeDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:  timeout,
		Resolver: probeResolver,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address: %w", err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid resolved ip %q", host)
			}
			if isConfiguredBlockedAddr(addr) {
				return fmt.Errorf("connection to %q blocked by SSRF policy", host)
			}
			return nil
		},
	}
}
