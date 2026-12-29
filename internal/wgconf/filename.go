package wgconf

import "strings"

func Filename(name string, fallbackID string) string {
	base := cleanBase(name)
	if base == "" {
		fallback := cleanBase(fallbackID)
		if fallback == "" {
			base = "mixgate-wg"
		} else {
			base = trimBase("wg-" + fallback)
		}
	}
	return base + ".conf"
}

func cleanBase(value string) string {
	value = stripKnownSuffixes(value)
	var out []byte
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			out = append(out, byte(r))
		case r == '-' || r == '_':
			if len(out) > 0 && !isSeparator(out[len(out)-1]) {
				out = append(out, byte(r))
			}
		default:
			if len(out) > 0 && !isSeparator(out[len(out)-1]) {
				out = append(out, '-')
			}
		}
	}
	return trimBase(string(out))
}

func stripKnownSuffixes(value string) string {
	for {
		lower := strings.ToLower(value)
		matched := false
		for _, suffix := range []string{".conf", ".txt", ".text"} {
			if strings.HasSuffix(lower, suffix) {
				value = value[:len(value)-len(suffix)]
				matched = true
				break
			}
		}
		if !matched {
			return value
		}
	}
}

func trimBase(value string) string {
	if len(value) > 15 {
		value = value[:15]
	}
	return strings.TrimRight(value, "-_")
}

func isSeparator(value byte) bool {
	return value == '-' || value == '_'
}
