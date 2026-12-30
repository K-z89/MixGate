package api

import (
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	nodeNamePattern    = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$`)
	hostnamePattern    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	agentVersionRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	engineVersionRegex = regexp.MustCompile(`^(latest|v?[0-9]+\.[0-9]+(\.[0-9]+)?([.-][A-Za-z0-9.-]+)?)$`)
)

func validateNodeName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.Contains(trimmed, "..") || !nodeNamePattern.MatchString(trimmed) {
		return errors.New("node_name must be 1-64 letters, digits, spaces, dots, underscores, or hyphens")
	}
	return nil
}

func validateHostOrIP(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/\\'\"`$;|&<>(){}[]!#*?~") {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			return ip.String(), nil
		}
		return "", errors.New("host must be a valid IP address or hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if h, port, err := net.SplitHostPort(host); err == nil {
		portNum, portErr := strconv.Atoi(port)
		if portErr != nil || portNum < 1 || portNum > 65535 {
			return "", errors.New("host port must be between 1 and 65535")
		}
		if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
			return ip.String(), nil
		}
		host = h
	}
	if !hostnamePattern.MatchString(host) {
		return "", errors.New("host must be a valid IP address or hostname")
	}
	return strings.ToLower(host), nil
}

func validateNodeHostPort(raw string) (string, error) {
	hostPort := strings.TrimSpace(raw)
	if hostPort == "" || len(hostPort) > 261 || strings.ContainsAny(hostPort, " \t\r\n/\\'\"`$;|&<>(){}!#*?~") {
		return "", errors.New("invalid host")
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		validated, hostErr := validateHostOrIP(hostPort)
		if hostErr != nil {
			return "", hostErr
		}
		if strings.Contains(validated, ":") {
			return "[" + validated + "]", nil
		}
		return validated, nil
	}
	portNum, portErr := strconv.Atoi(port)
	if portErr != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("host port must be between 1 and 65535")
	}
	validated, hostErr := validateHostOrIP(host)
	if hostErr != nil {
		return "", hostErr
	}
	return net.JoinHostPort(validated, strconv.Itoa(portNum)), nil
}

func validateAgentVersion(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !agentVersionRegexp.MatchString(trimmed) {
		return errors.New("invalid agent_version")
	}
	return nil
}

func validateEngineVersion(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !engineVersionRegex.MatchString(trimmed) {
		return errors.New("invalid engine version")
	}
	return nil
}

func validateRestartEngine(raw string) (string, error) {
	engine := strings.ToLower(strings.TrimSpace(raw))
	switch engine {
	case "", "all", "xray", "tunnels", "agent":
		return engine, nil
	default:
		return "", errors.New("engine must be all, xray, tunnels, or agent")
	}
}
