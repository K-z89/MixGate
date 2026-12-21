package api

import (
	"context"
	"encoding/json"
	"strings"

	"mixgate/internal/models"
)

func canAccessNode(admin *models.Admin, nodeID int64) bool {
	if admin == nil {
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
	if admin == nil {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	if nodeID > 0 && !canAccessNode(admin, nodeID) {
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
	if admin == nil || inb == nil {
		return false
	}
	return canAccessInboundID(admin, inb.ID, inb.NodeID)
}

func canAccessTunnel(admin *models.Admin, tun *models.Tunnel) bool {
	if admin == nil || tun == nil {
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
	if admin == nil || c == nil {
		return false
	}
	if admin.Role == models.RoleSuperAdmin {
		return true
	}
	if c.AdminID != admin.ID {
		return false
	}
	attached, err := s.store.ListClientInboundsByClient(ctx, c.ID)
	if err == nil && len(attached) > 0 {
		for _, ci := range attached {
			nodeID := ci.NodeID
			if nodeID == 0 {
				if inb, iErr := s.store.GetInboundByID(ctx, ci.InboundID); iErr == nil && inb != nil {
					nodeID = inb.NodeID
				}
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
			if inb, iErr := s.store.GetInboundByID(ctx, c.InboundID); iErr == nil && inb != nil {
				nodeID = inb.NodeID
			}
		}
		return canAccessInboundID(admin, c.InboundID, nodeID)
	}
	if c.NodeID > 0 {
		return canAccessNode(admin, c.NodeID)
	}
	return true
}

func redactInboundSecrets(inb *models.Inbound) {
	if inb == nil || strings.TrimSpace(inb.SettingsJSON) == "" {
		return
	}
	inb.SettingsJSON = redactSettingsJSONSecrets(inb.SettingsJSON)
}

func redactSettingsJSONSecrets(raw string) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return raw
	}
	stripSecretKeysRecursive(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return string(out)
}

func stripSecretKeysRecursive(m map[string]any) {
	for k, v := range m {
		lower := strings.ToLower(strings.TrimSpace(k))
		switch lower {
		case "private_key", "privatekey", "reality_private_key", "wg_private_key", "tls_key_pem", "key_pem", "tls_crypt_key":
			delete(m, k)
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			stripSecretKeysRecursive(sub)
		}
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
		switch lower {
		case "private_key", "privatekey", "reality_private_key", "wg_private_key", "tls_key_pem", "key_pem", "tls_crypt_key":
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
