package api

import (
	"context"
	"encoding/json"
	"strings"

	"mixgate/internal/models"
)

func isKnownRole(admin *models.Admin) bool {
	return admin != nil && (admin.Role == models.RoleSuperAdmin || admin.Role == models.RoleReseller)
}

func canAccessNode(admin *models.Admin, nodeID int64) bool {
	if !isKnownRole(admin) || nodeID <= 0 {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	if len(admin.Permissions.AllowedNodes) == 0 {
		return true
	}
	for _, id := range admin.Permissions.AllowedNodes {
		if id == nodeID {
			return true
		}
	}
	return false
}

func canAccessInboundID(admin *models.Admin, inboundID, nodeID int64) bool {
	if !isKnownRole(admin) || inboundID <= 0 {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	if nodeID <= 0 || !canAccessNode(admin, nodeID) {
		return false
	}
	if len(admin.Permissions.AllowedInbounds) == 0 {
		return true
	}
	for _, id := range admin.Permissions.AllowedInbounds {
		if id == inboundID {
			return true
		}
	}
	return false
}

func canAccessInbound(admin *models.Admin, inb *models.Inbound) bool {
	if !isKnownRole(admin) || inb == nil {
		return false
	}
	return canAccessInboundID(admin, inb.ID, inb.NodeID)
}

func canAccessTunnel(admin *models.Admin, tun *models.Tunnel) bool {
	if !isKnownRole(admin) || tun == nil {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	return canAccessNode(admin, tun.IranNodeID) && canAccessNode(admin, tun.ForeignNodeID)
}

func filterTunnelsForAdmin(admin *models.Admin, tunnels []models.Tunnel) []models.Tunnel {
	if admin != nil && admin.Role == models.RoleSuperAdmin {
		return tunnels
	}
	out := make([]models.Tunnel, 0, len(tunnels))
	for i := range tunnels {
		if canAccessTunnel(admin, &tunnels[i]) {
			out = append(out, tunnels[i])
		}
	}
	return out
}

func (s *Server) canAccessClient(ctx context.Context, admin *models.Admin, c *models.Client) bool {
	if !isKnownRole(admin) || c == nil {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	if c.AdminID != admin.ID {
		return false
	}
	attached, err := s.store.ListClientInboundsByClient(ctx, c.ID)
	if err != nil {
		return false
	}
	if len(attached) > 0 {
		for _, ci := range attached {
			nodeID := ci.NodeID
			if nodeID == 0 {
				inb, iErr := s.store.GetInboundByID(ctx, ci.InboundID)
				if iErr != nil || inb == nil {
					return false
				}
				nodeID = inb.NodeID
			}
			if !canAccessInboundID(admin, ci.InboundID, nodeID) {
				return false
			}
		}
		return true
	}
	if c.InboundID > 0 {
		nodeID := c.NodeID
		if nodeID == 0 {
			inb, iErr := s.store.GetInboundByID(ctx, c.InboundID)
			if iErr != nil || inb == nil {
				return false
			}
			nodeID = inb.NodeID
		}
		return canAccessInboundID(admin, c.InboundID, nodeID)
	}
	if c.NodeID > 0 {
		return canAccessNode(admin, c.NodeID)
	}
	return false
}

func canAccessClientGroup(admin *models.Admin, g *models.ClientGroup) bool {
	if !isKnownRole(admin) || g == nil {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	return g.AdminID != nil && *g.AdminID == admin.ID
}

func redactInboundSecrets(inb *models.Inbound) {
	if inb == nil || strings.TrimSpace(inb.SettingsJSON) == "" {
		return
	}
	inb.SettingsJSON = redactSettingsJSONSecrets(inb.SettingsJSON)
}

func redactSettingsJSONSecrets(raw string) string {
	var obj any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "{}"
	}
	redacted := stripSecretKeysRecursive(obj)
	out, err := json.Marshal(redacted)
	if err != nil {
		return "{}"
	}
	return string(out)
}

func isSecretSettingsKey(lower string) bool {
	switch lower {
	case "private_key", "privatekey", "reality_private_key", "wg_private_key", "tls_key_pem", "key_pem", "server_key_pem", "tls_crypt_key",
		"password", "ss_password", "hysteria_obfs_password", "obfs_password", "psk", "preshared_key", "pre_shared_key",
		"secret", "bare_secret", "auth_secret", "token", "api_key", "auth_key", "key_inline", "uuid",
		"seed", "headers", "http_headers":
		return true
	}
	return strings.HasSuffix(lower, "_password") || strings.HasSuffix(lower, "_private_key") ||
		strings.HasSuffix(lower, "_secret") || strings.HasSuffix(lower, "_psk")
}

func isSecretSettingsEntry(lower string, val any) bool {
	if isSecretSettingsKey(lower) {
		return true
	}
	if lower != "decryption" {
		return false
	}
	s, ok := val.(string)
	if !ok {
		return val != nil
	}
	trimmed := strings.TrimSpace(s)
	return trimmed != "" && !strings.EqualFold(trimmed, "none")
}

func stripSecretKeysRecursive(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			lower := strings.ToLower(strings.TrimSpace(k))
			if isSecretSettingsEntry(lower, val) {
				delete(t, k)
				continue
			}
			t[k] = stripSecretKeysRecursive(val)
		}
		return t
	case []any:
		for i := range t {
			t[i] = stripSecretKeysRecursive(t[i])
		}
		return t
	default:
		return v
	}
}

func preserveExistingInboundSecrets(existingJSON string, incomingRaw json.RawMessage) json.RawMessage {
	if strings.TrimSpace(existingJSON) == "" || len(incomingRaw) == 0 {
		return incomingRaw
	}
	var existingMap map[string]any
	if err := json.Unmarshal([]byte(existingJSON), &existingMap); err != nil {
		return incomingRaw
	}
	var incomingMap map[string]any
	if err := json.Unmarshal(incomingRaw, &incomingMap); err != nil {
		return incomingRaw
	}
	mergeMissingSecretKeys(existingMap, incomingMap)
	out, err := json.Marshal(incomingMap)
	if err != nil {
		return incomingRaw
	}
	return out
}

func mergeMissingSecretKeys(existing, incoming map[string]any) {
	for k, ev := range existing {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isSecretSettingsEntry(lower, ev) {
			iv, exists := incoming[k]
			if !exists {
				incoming[k] = ev
			} else if s, ok := iv.(string); ok && strings.TrimSpace(s) == "" {
				incoming[k] = ev
			}
			continue
		}
		if existingSub, ok := ev.(map[string]any); ok {
			if incomingSub, ok2 := incoming[k].(map[string]any); ok2 {
				mergeMissingSecretKeys(existingSub, incomingSub)
			}
		}
	}
}
