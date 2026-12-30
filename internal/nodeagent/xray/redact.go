package xray

import (
	"encoding/json"
	"strings"
)

const RedactedPlaceholder = "[REDACTED]"

func RedactConfigJSON(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return []byte("{}"), nil
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	sanitized := redactValueRecursive(root, false, false, false)
	return json.MarshalIndent(sanitized, "", "  ")
}

func redactValueRecursive(v any, credentialEntry bool, outboundEntry bool, outboundSettings bool) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			lower := strings.ToLower(strings.TrimSpace(k))
			switch {
			case isSensitiveConfigKey(lower):
				out[k] = maskSensitiveValue(val)
			case lower == "decryption" && !isNoneConfigValue(val):
				out[k] = maskSensitiveValue(val)
			case (credentialEntry || outboundSettings) && isCredentialIdentityKey(lower):
				out[k] = maskSensitiveValue(val)
			case isCredentialListKey(lower):
				out[k] = redactCredentialList(val)
			case lower == "outbounds":
				out[k] = redactOutboundList(val)
			case outboundEntry && lower == "settings":
				out[k] = redactValueRecursive(val, false, false, true)
			default:
				out[k] = redactValueRecursive(val, credentialEntry, false, outboundSettings)
			}
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = redactValueRecursive(elem, credentialEntry, outboundEntry, outboundSettings)
		}
		return out
	default:
		return v
	}
}

func redactCredentialList(v any) any {
	switch typed := v.(type) {
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = redactValueRecursive(elem, true, false, false)
		}
		return out
	case map[string]any:
		return redactValueRecursive(typed, true, false, false)
	case string:
		return maskSensitiveValue(typed)
	default:
		return redactValueRecursive(v, true, false, false)
	}
}

func redactOutboundList(v any) any {
	switch typed := v.(type) {
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = redactValueRecursive(elem, false, true, false)
		}
		return out
	case map[string]any:
		return redactValueRecursive(typed, false, true, false)
	default:
		return redactValueRecursive(v, false, true, false)
	}
}

func isCredentialListKey(key string) bool {
	switch key {
	case "clients", "users", "accounts":
		return true
	default:
		return false
	}
}

func isCredentialIdentityKey(key string) bool {
	switch key {
	case "id", "uuid", "email", "user", "auth":
		return true
	default:
		return false
	}
}

func isNoneConfigValue(v any) bool {
	s, ok := v.(string)
	return ok && strings.EqualFold(strings.TrimSpace(s), "none")
}

func isSensitiveConfigKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "privatekey", "private_key",
		"secretkey", "secret_key",
		"presharedkey", "preshared_key", "psk",
		"password", "pass",
		"secret", "bare_secret",
		"key", "keyinline", "key_inline",
		"seed", "tls_crypt_key",
		"headers", "http_headers":
		return true
	default:
		return false
	}
}

func maskSensitiveValue(val any) any {
	switch typed := val.(type) {
	case string:
		if strings.TrimSpace(typed) == "" {
			return ""
		}
		return RedactedPlaceholder
	case []any:
		if len(typed) == 0 {
			return typed
		}
		return []string{RedactedPlaceholder}
	case []string:
		if len(typed) == 0 {
			return typed
		}
		return []string{RedactedPlaceholder}
	default:
		if val == nil {
			return nil
		}
		return RedactedPlaceholder
	}
}
