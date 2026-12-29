package api

import (
	"bytes"
	"encoding/json"
	"strings"
)

var outboundSecretFields = map[string]bool{
	"secretkey":     true,
	"presharedkey":  true,
	"licensekey":    true,
	"password":      true,
	"uuid":          true,
	"accesstoken":   true,
	"accountnumber": true,
	"privatekey":    true,
	"secret":        true,
}

func isOutboundSecretField(key string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
	return outboundSecretFields[normalized]
}

func RedactOutboundSettingsJSON(settingsJSON string) string {
	trimmed := strings.TrimSpace(settingsJSON)
	if trimmed == "" {
		return settingsJSON
	}
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return "{}"
	}
	redacted := redactOutboundValue(decoded)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func redactOutboundValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			if isOutboundSecretField(key) {
				out[key] = ""
				continue
			}
			out[key] = redactOutboundValue(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactOutboundValue(item)
		}
		return out
	default:
		return value
	}
}

func MergeRedactedOutboundSettings(existing, incoming string) string {
	existingTrimmed := strings.TrimSpace(existing)
	incomingTrimmed := strings.TrimSpace(incoming)
	if incomingTrimmed == "" {
		return existing
	}
	if existingTrimmed == "" {
		return incoming
	}
	var existingValue any
	var incomingValue any
	existingDecoder := json.NewDecoder(bytes.NewReader([]byte(existingTrimmed)))
	existingDecoder.UseNumber()
	if err := existingDecoder.Decode(&existingValue); err != nil {
		return incoming
	}
	incomingDecoder := json.NewDecoder(bytes.NewReader([]byte(incomingTrimmed)))
	incomingDecoder.UseNumber()
	if err := incomingDecoder.Decode(&incomingValue); err != nil {
		return incoming
	}
	merged := mergeOutboundValue(existingValue, incomingValue)
	encoded, err := json.Marshal(merged)
	if err != nil {
		return incoming
	}
	return string(encoded)
}

func mergeOutboundValue(existing, incoming any) any {
	existingMap, existingIsMap := existing.(map[string]any)
	incomingMap, incomingIsMap := incoming.(map[string]any)
	if existingIsMap && incomingIsMap {
		out := make(map[string]any, len(incomingMap))
		for key, incomingItem := range incomingMap {
			existingItem, exists := existingMap[key]
			if isOutboundSecretField(key) {
				if isBlankOutboundSecret(incomingItem) && exists && !isBlankOutboundSecret(existingItem) {
					out[key] = existingItem
					continue
				}
				out[key] = incomingItem
				continue
			}
			if exists {
				out[key] = mergeOutboundValue(existingItem, incomingItem)
				continue
			}
			out[key] = incomingItem
		}
		return out
	}
	existingList, existingIsList := existing.([]any)
	incomingList, incomingIsList := incoming.([]any)
	if existingIsList && incomingIsList && len(existingList) == len(incomingList) {
		out := make([]any, len(incomingList))
		for i := range incomingList {
			out[i] = mergeOutboundValue(existingList[i], incomingList[i])
		}
		return out
	}
	return incoming
}

func isBlankOutboundSecret(value any) bool {
	if value == nil {
		return true
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) == ""
	}
	return false
}
