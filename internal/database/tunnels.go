package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"mixgate/internal/models"
)

const tunnelSelectQuery = `
	SELECT
		t.id, t.name,
		t.iran_node_id, ir.name, ir.host,
		t.foreign_node_id, fr.name, fr.host,
		t.inbound_id, COALESCE(i.tag, ''), COALESCE(i.protocol, ''),
		t.engine, t.mode, t.protocol, t.listen_port, t.target_port, t.transport_port,
		t.mtu, t.keepalive_sec, t.psk_enc, t.config_enc, t.traffic_limit_bytes,
		t.send_proxy_protocol, t.proxy_protocol_version,
		t.enabled, t.status, t.latency_ms, t.packet_loss,
		t.rx_bytes, t.tx_bytes, t.active_conns, t.last_error, t.iran_error, t.foreign_error,
		t.last_checked_at, t.created_at, t.updated_at
	FROM tunnels t
	JOIN nodes ir ON ir.id = t.iran_node_id
	JOIN nodes fr ON fr.id = t.foreign_node_id
	LEFT JOIN inbounds i ON i.id = t.inbound_id
`

type storedTunnelConfig struct {
	models.TunnelConfig
	NoisePrivateKey string `json:"noise_private_key,omitempty"`
	TLSKeyPEM       string `json:"tls_key_pem,omitempty"`
}

func marshalStoredTunnelConfig(cfg models.TunnelConfig) ([]byte, error) {
	return json.Marshal(storedTunnelConfig{
		TunnelConfig:    cfg,
		NoisePrivateKey: cfg.NoisePrivateKey,
		TLSKeyPEM:       cfg.TLSKeyPEM,
	})
}

func unmarshalStoredTunnelConfig(raw string, dst *models.TunnelConfig) error {
	var stored storedTunnelConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return err
	}
	*dst = stored.TunnelConfig
	dst.NoisePrivateKey = stored.NoisePrivateKey
	dst.TLSKeyPEM = stored.TLSKeyPEM
	return nil
}

func normalizeTunnelLinks(tun *models.Tunnel) []models.TunnelInboundLink {
	if tun == nil {
		return nil
	}
	raw := tun.Inbounds
	if raw == nil && tun.InboundID != nil && *tun.InboundID > 0 {
		raw = []models.TunnelInboundLink{{InboundID: *tun.InboundID, ListenPort: tun.ListenPort, TargetPort: tun.TargetPort}}
	}
	seen := make(map[int64]bool, len(raw))
	out := make([]models.TunnelInboundLink, 0, len(raw))
	for _, link := range raw {
		if link.InboundID <= 0 || seen[link.InboundID] {
			continue
		}
		seen[link.InboundID] = true
		link.Domain = strings.TrimSpace(link.Domain)
		out = append(out, link)
	}
	return out
}

func applyFirstLinkToTunnel(tun *models.Tunnel, links []models.TunnelInboundLink) {
	if len(links) == 0 {
		tun.InboundID = nil
		tun.InboundTag = ""
		tun.InboundProtocol = ""
		return
	}
	first := links[0]
	id := first.InboundID
	tun.InboundID = &id
	if first.InboundTag != "" {
		tun.InboundTag = first.InboundTag
	}
	if first.InboundProtocol != "" {
		tun.InboundProtocol = first.InboundProtocol
	}
	if first.ListenPort > 0 {
		tun.ListenPort = first.ListenPort
	}
	if first.TargetPort > 0 {
		tun.TargetPort = first.TargetPort
	}
}

func (s *Store) replaceTunnelLinksTx(ctx context.Context, tx *sql.Tx, tunnelID int64, links []models.TunnelInboundLink) error {
	if _, err := s.txExec(ctx, tx, "DELETE FROM tunnel_inbounds WHERE tunnel_id = ?", tunnelID); err != nil {
		return fmt.Errorf("clear tunnel inbound links: %w", err)
	}
	for i, link := range links {
		if _, err := s.txExec(ctx, tx, `
			INSERT INTO tunnel_inbounds (tunnel_id, inbound_id, domain, listen_port, target_port, sort_order)
			VALUES (?, ?, ?, ?, ?, ?)
		`, tunnelID, link.InboundID, link.Domain, link.ListenPort, link.TargetPort, i); err != nil {
			return fmt.Errorf("insert tunnel inbound link: %w", err)
		}
	}
	return nil
}

func (s *Store) loadTunnelLinks(ctx context.Context) (map[int64][]models.TunnelInboundLink, error) {
	rows, err := s.query(ctx, `
		SELECT ti.tunnel_id, ti.inbound_id, COALESCE(i.tag, ''), COALESCE(i.protocol, ''), ti.domain, ti.listen_port, ti.target_port
		FROM tunnel_inbounds ti
		LEFT JOIN inbounds i ON i.id = ti.inbound_id
		ORDER BY ti.tunnel_id ASC, ti.sort_order ASC, ti.inbound_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load tunnel inbound links: %w", err)
	}
	defer rows.Close()
	out := make(map[int64][]models.TunnelInboundLink)
	for rows.Next() {
		var tunnelID int64
		var link models.TunnelInboundLink
		if err := rows.Scan(&tunnelID, &link.InboundID, &link.InboundTag, &link.InboundProtocol, &link.Domain, &link.ListenPort, &link.TargetPort); err != nil {
			return nil, fmt.Errorf("scan tunnel inbound link: %w", err)
		}
		out[tunnelID] = append(out[tunnelID], link)
	}
	return out, rows.Err()
}

func (s *Store) populateTunnelLinks(ctx context.Context, tunnels []models.Tunnel) error {
	if len(tunnels) == 0 {
		return nil
	}
	byTunnel, err := s.loadTunnelLinks(ctx)
	if err != nil {
		return err
	}
	for i := range tunnels {
		links := byTunnel[tunnels[i].ID]
		if len(links) == 0 && tunnels[i].InboundID != nil && *tunnels[i].InboundID > 0 {
			links = []models.TunnelInboundLink{{
				InboundID:       *tunnels[i].InboundID,
				InboundTag:      tunnels[i].InboundTag,
				InboundProtocol: tunnels[i].InboundProtocol,
				ListenPort:      tunnels[i].ListenPort,
				TargetPort:      tunnels[i].TargetPort,
			}}
		}
		if links == nil {
			links = []models.TunnelInboundLink{}
		}
		tunnels[i].Inbounds = links
		applyFirstLinkToTunnel(&tunnels[i], links)
	}
	return nil
}

func (s *Store) ListTunnelInboundLinks(ctx context.Context, tunnelID int64) ([]models.TunnelInboundLink, error) {
	tun, err := s.GetTunnelByID(ctx, tunnelID)
	if err != nil {
		return nil, err
	}
	return tun.Inbounds, nil
}

func (s *Store) UpdateTunnelLinkTargetPort(ctx context.Context, tunnelID, inboundID int64, oldPort, newPort int) error {
	_, err := s.exec(ctx, `
		UPDATE tunnel_inbounds SET target_port = ?
		WHERE tunnel_id = ? AND inbound_id = ? AND target_port = ?
	`, newPort, tunnelID, inboundID, oldPort)
	return err
}

func (s *Store) ResyncTunnelLegacyLink(ctx context.Context, tunnelID int64) error {
	linksByTunnel, err := s.loadTunnelLinks(ctx)
	if err != nil {
		return err
	}
	links := linksByTunnel[tunnelID]
	if len(links) == 0 {
		_, err = s.exec(ctx, "UPDATE tunnels SET inbound_id = NULL WHERE id = ?", tunnelID)
		return err
	}
	first := links[0]
	_, err = s.exec(ctx, `
		UPDATE tunnels SET inbound_id = ?, listen_port = ?, target_port = ? WHERE id = ?
	`, first.InboundID, first.ListenPort, first.TargetPort, tunnelID)
	return err
}

func (s *Store) CreateTunnel(ctx context.Context, tun *models.Tunnel) (*models.Tunnel, error) {
	pskEnc := ""
	if tun.PSK != "" {
		enc, err := s.enc.Encrypt(tun.PSK)
		if err != nil {
			return nil, fmt.Errorf("encrypt tunnel psk: %w", err)
		}
		pskEnc = enc
	}

	cfgBytes, err := marshalStoredTunnelConfig(tun.Config)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel config: %w", err)
	}
	cfgEnc, err := s.enc.Encrypt(string(cfgBytes))
	if err != nil {
		return nil, fmt.Errorf("encrypt tunnel config: %w", err)
	}

	engine := strings.ToLower(strings.TrimSpace(tun.Engine))
	if engine == "" {
		engine = "native"
	}
	if tun.Protocol == "" {
		tun.Protocol = "tcp"
	}
	if tun.MTU <= 0 {
		tun.MTU = 1280
	}
	if tun.KeepaliveSec <= 0 {
		tun.KeepaliveSec = 25
	}
	if tun.Status == "" {
		tun.Status = "pending"
	}

	links := normalizeTunnelLinks(tun)
	applyFirstLinkToTunnel(tun, links)
	var inboundID any
	if tun.InboundID != nil && *tun.InboundID > 0 {
		inboundID = *tun.InboundID
	}

	if tun.ProxyProtocolVersion != 1 && tun.ProxyProtocolVersion != 2 {
		tun.ProxyProtocolVersion = 2
	}

	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin create tunnel tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	id, err := s.txInsertID(ctx, tx, `
		INSERT INTO tunnels (
			name, iran_node_id, foreign_node_id, inbound_id,
			engine, mode, protocol, listen_port, target_port, transport_port,
			mtu, keepalive_sec, psk_enc, config_enc, traffic_limit_bytes,
			send_proxy_protocol, proxy_protocol_version,
			enabled, status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		tun.Name, tun.IranNodeID, tun.ForeignNodeID, inboundID,
		engine, tun.Mode, tun.Protocol, tun.ListenPort, tun.TargetPort, tun.TransportPort,
		tun.MTU, tun.KeepaliveSec, pskEnc, cfgEnc, tun.TrafficLimitBytes,
		boolToInt(tun.SendProxyProtocol), tun.ProxyProtocolVersion,
		boolToInt(tun.Enabled), tun.Status, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert tunnel: %w", err)
	}
	if err := s.replaceTunnelLinksTx(ctx, tx, id, links); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit create tunnel: %w", err)
	}
	s.InvalidateCoefficientCache()
	return s.GetTunnelByID(ctx, id)
}

func (s *Store) GetTunnelByID(ctx context.Context, id int64) (*models.Tunnel, error) {
	row := s.queryRow(ctx, tunnelSelectQuery+" WHERE t.id = ?", id)
	tun, err := s.scanTunnel(row)
	if err != nil {
		return nil, err
	}
	list := []models.Tunnel{*tun}
	if err := s.populateTunnelLinks(ctx, list); err != nil {
		return nil, err
	}
	return &list[0], nil
}

func (s *Store) ListTunnels(ctx context.Context, nodeID int64) ([]models.Tunnel, error) {
	q := tunnelSelectQuery
	args := []any{}
	if nodeID > 0 {
		q += " WHERE t.iran_node_id = ? OR t.foreign_node_id = ?"
		args = append(args, nodeID, nodeID)
	}
	q += " ORDER BY t.created_at ASC, t.id ASC"

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list tunnels: %w", err)
	}
	defer rows.Close()

	out := make([]models.Tunnel, 0)
	for rows.Next() {
		item, err := s.scanTunnel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.populateTunnelLinks(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListTunnelsByInbound(ctx context.Context, inboundID int64) ([]models.Tunnel, error) {
	rows, err := s.query(ctx, tunnelSelectQuery+" WHERE t.inbound_id = ? OR EXISTS (SELECT 1 FROM tunnel_inbounds ti WHERE ti.tunnel_id = t.id AND ti.inbound_id = ?) ORDER BY t.created_at ASC, t.id ASC", inboundID, inboundID)
	if err != nil {
		return nil, fmt.Errorf("list tunnels by inbound: %w", err)
	}
	defer rows.Close()

	out := make([]models.Tunnel, 0)
	for rows.Next() {
		item, err := s.scanTunnel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.populateTunnelLinks(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) UpdateTunnel(ctx context.Context, tun *models.Tunnel) (*models.Tunnel, error) {
	pskEnc := tun.PSKEnc
	if tun.PSK != "" {
		enc, err := s.enc.Encrypt(tun.PSK)
		if err != nil {
			return nil, fmt.Errorf("encrypt tunnel psk: %w", err)
		}
		pskEnc = enc
	}

	cfgBytes, err := marshalStoredTunnelConfig(tun.Config)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel config: %w", err)
	}
	cfgEnc, err := s.enc.Encrypt(string(cfgBytes))
	if err != nil {
		return nil, fmt.Errorf("encrypt tunnel config: %w", err)
	}

	engine := strings.ToLower(strings.TrimSpace(tun.Engine))
	if engine == "" {
		engine = "native"
	}

	links := normalizeTunnelLinks(tun)
	applyFirstLinkToTunnel(tun, links)
	var inboundID any
	if tun.InboundID != nil && *tun.InboundID > 0 {
		inboundID = *tun.InboundID
	}

	if tun.ProxyProtocolVersion != 1 && tun.ProxyProtocolVersion != 2 {
		tun.ProxyProtocolVersion = 2
	}

	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin update tunnel tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := s.txExec(ctx, tx, `
		UPDATE tunnels
		SET name = ?, iran_node_id = ?, foreign_node_id = ?, inbound_id = ?,
			engine = ?, mode = ?, protocol = ?, listen_port = ?, target_port = ?, transport_port = ?,
			mtu = ?, keepalive_sec = ?, psk_enc = ?, config_enc = ?, traffic_limit_bytes = ?,
			send_proxy_protocol = ?, proxy_protocol_version = ?,
			enabled = ?, updated_at = ?
		WHERE id = ?
	`,
		tun.Name, tun.IranNodeID, tun.ForeignNodeID, inboundID,
		engine, tun.Mode, tun.Protocol, tun.ListenPort, tun.TargetPort, tun.TransportPort,
		tun.MTU, tun.KeepaliveSec, pskEnc, cfgEnc, tun.TrafficLimitBytes,
		boolToInt(tun.SendProxyProtocol), tun.ProxyProtocolVersion,
		boolToInt(tun.Enabled), now, tun.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("update tunnel: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrNotFound
	}
	if err := s.replaceTunnelLinksTx(ctx, tx, tun.ID, links); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit update tunnel: %w", err)
	}
	s.InvalidateCoefficientCache()
	return s.GetTunnelByID(ctx, tun.ID)
}

func (s *Store) SetTunnelEnabled(ctx context.Context, id int64, enabled bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	status := "pending"
	if !enabled {
		status = "down"
	}
	res, err := s.exec(ctx, "UPDATE tunnels SET enabled = ?, status = ?, updated_at = ? WHERE id = ?", boolToInt(enabled), status, now, id)
	if err != nil {
		return fmt.Errorf("toggle tunnel: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	s.InvalidateCoefficientCache()
	return nil
}

func (s *Store) UpdateTunnelTelemetry(ctx context.Context, tunnelID int64, status string, latencyMs, packetLoss float64, rxBytes, txBytes int64, lastErr string) error {
	return s.UpdateTunnelRoleTelemetry(ctx, tunnelID, "iran", status, latencyMs, packetLoss, rxBytes, txBytes, 0, lastErr)
}

func (s *Store) UpdateTunnelRoleTelemetry(
	ctx context.Context,
	tunnelID int64,
	role string,
	status string,
	latencyMs, packetLoss float64,
	rxBytes, txBytes int64,
	activeConns int,
	lastErr string,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	cleanErr := strings.TrimSpace(lastErr)
	if math.IsNaN(latencyMs) || math.IsInf(latencyMs, 0) || latencyMs < 0 {
		latencyMs = 0
	}
	if math.IsNaN(packetLoss) || math.IsInf(packetLoss, 0) || packetLoss < 0 {
		packetLoss = 0
	}
	if packetLoss > 100 {
		packetLoss = 100
	}
	rxBytes = clampCounter(rxBytes)
	txBytes = clampCounter(txBytes)
	if activeConns < 0 {
		activeConns = 0
	}

	if strings.EqualFold(strings.TrimSpace(role), "foreign") {
		_, err := s.exec(ctx, `
			UPDATE tunnels
			SET foreign_error = ?,
				last_error = CASE
					WHEN status != 'up' AND ? != '' THEN ?
					ELSE last_error
				END,
				updated_at = ?
			WHERE id = ?
		`, cleanErr, cleanErr, cleanErr, now, tunnelID)
		if err != nil {
			return fmt.Errorf("update foreign tunnel telemetry: %w", err)
		}
		return nil
	}

	switch status {
	case "up", "degraded", "down", "pending":
	default:
		status = "down"
	}

	if status == "up" {
		_, err := s.exec(ctx, `
			UPDATE tunnels
			SET status = ?, latency_ms = ?, packet_loss = ?, rx_bytes = ?, tx_bytes = ?,
				active_conns = ?, last_error = '', iran_error = '', foreign_error = '',
				last_checked_at = ?, updated_at = ?
			WHERE id = ?
		`, status, latencyMs, packetLoss, rxBytes, txBytes, activeConns, now, now, tunnelID)
		if err != nil {
			return fmt.Errorf("update tunnel telemetry: %w", err)
		}
		return nil
	}

	_, err := s.exec(ctx, `
		UPDATE tunnels
		SET status = ?, latency_ms = ?, packet_loss = ?, rx_bytes = ?, tx_bytes = ?,
			active_conns = ?,
			iran_error = ?,
			last_error = CASE
				WHEN foreign_error != '' AND ? != '' THEN ? || ' | Kharej: ' || foreign_error
				WHEN foreign_error != '' THEN 'Kharej: ' || foreign_error
				ELSE ?
			END,
			last_checked_at = ?, updated_at = ?
		WHERE id = ?
	`, status, latencyMs, packetLoss, rxBytes, txBytes, activeConns, cleanErr, cleanErr, cleanErr, cleanErr, now, now, tunnelID)
	if err != nil {
		return fmt.Errorf("update tunnel telemetry: %w", err)
	}
	return nil
}

func (s *Store) DeleteTunnel(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM tunnels WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete tunnel: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	s.InvalidateCoefficientCache()
	return nil
}

func (s *Store) HasTunnelPortConflict(ctx context.Context, nodeID int64, port int, excludeTunnelID int64) (bool, error) {
	if port <= 0 {
		return false, nil
	}
	var count int
	err := s.queryRow(ctx, `
		SELECT COUNT(1) FROM tunnels
		WHERE id != ?
		  AND (
			(iran_node_id = ? AND (listen_port = ? OR (transport_port > 0 AND transport_port = ?)))
			OR (foreign_node_id = ? AND transport_port > 0 AND transport_port = ?)
		  )
	`, excludeTunnelID, nodeID, port, port, nodeID, port).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return true, nil
	}

	var linkCount int
	err = s.queryRow(ctx, `
		SELECT COUNT(1) FROM tunnel_inbounds ti
		JOIN tunnels t ON t.id = ti.tunnel_id
		WHERE t.id != ? AND t.iran_node_id = ? AND ti.listen_port = ?
	`, excludeTunnelID, nodeID, port).Scan(&linkCount)
	if err != nil {
		return false, err
	}
	if linkCount > 0 {
		return true, nil
	}

	var inbCount int
	err = s.queryRow(ctx, `
		SELECT COUNT(1) FROM inbounds
		WHERE node_id = ? AND listen_port = ?
	`, nodeID, port).Scan(&inbCount)
	if err != nil {
		return false, err
	}
	return inbCount > 0, nil
}

func (s *Store) UsedPortsOnNode(ctx context.Context, nodeID int64) (map[int]bool, error) {
	used := make(map[int]bool)
	rows, err := s.query(ctx, "SELECT listen_port FROM inbounds WHERE node_id = ?", nodeID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err == nil && p > 0 {
			used[p] = true
		}
	}
	_ = rows.Close()

	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows2, err := s.query(ctx, `
		SELECT listen_port, transport_port, iran_node_id FROM tunnels
		WHERE iran_node_id = ? OR foreign_node_id = ?
	`, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	for rows2.Next() {
		var lp, tp int
		var iranID int64
		if err := rows2.Scan(&lp, &tp, &iranID); err == nil {
			if lp > 0 && iranID == nodeID {
				used[lp] = true
			}
			if tp > 0 {
				used[tp] = true
			}
		}
	}
	_ = rows2.Close()
	if err := rows2.Err(); err != nil {
		return nil, err
	}

	rows3, err := s.query(ctx, `
		SELECT ti.listen_port FROM tunnel_inbounds ti
		JOIN tunnels t ON t.id = ti.tunnel_id
		WHERE t.iran_node_id = ?
	`, nodeID)
	if err != nil {
		return nil, err
	}
	for rows3.Next() {
		var p int
		if err := rows3.Scan(&p); err == nil && p > 0 {
			used[p] = true
		}
	}
	_ = rows3.Close()
	if err := rows3.Err(); err != nil {
		return nil, err
	}
	return used, nil
}

func (s *Store) UpdateTunnelConfig(ctx context.Context, tunnelID int64, cfg models.TunnelConfig) error {
	cfgBytes, err := marshalStoredTunnelConfig(cfg)
	if err != nil {
		return fmt.Errorf("marshal tunnel config: %w", err)
	}
	cfgEnc, err := s.enc.Encrypt(string(cfgBytes))
	if err != nil {
		return fmt.Errorf("encrypt tunnel config: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.exec(ctx, "UPDATE tunnels SET config_enc = ?, updated_at = ? WHERE id = ?", cfgEnc, now, tunnelID)
	if err != nil {
		return fmt.Errorf("update tunnel config: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) scanTunnel(scanner rowScanner) (*models.Tunnel, error) {
	var t models.Tunnel
	var inboundID sql.NullInt64
	var sendProxyInt int
	var enabledInt int
	var lastCheckedRaw sql.NullString
	var createdRaw, updatedRaw string

	err := scanner.Scan(
		&t.ID, &t.Name,
		&t.IranNodeID, &t.IranNodeName, &t.IranNodeHost,
		&t.ForeignNodeID, &t.ForeignNodeName, &t.ForeignNodeHost,
		&inboundID, &t.InboundTag, &t.InboundProtocol,
		&t.Engine, &t.Mode, &t.Protocol, &t.ListenPort, &t.TargetPort, &t.TransportPort,
		&t.MTU, &t.KeepaliveSec, &t.PSKEnc, &t.ConfigEnc, &t.TrafficLimitBytes,
		&sendProxyInt, &t.ProxyProtocolVersion,
		&enabledInt, &t.Status, &t.LatencyMs, &t.PacketLoss,
		&t.RxBytes, &t.TxBytes, &t.ActiveConns, &t.LastError, &t.IranError, &t.ForeignError,
		&lastCheckedRaw, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan tunnel: %w", err)
	}

	if strings.TrimSpace(t.Engine) == "" {
		t.Engine = "native"
	}
	if inboundID.Valid && inboundID.Int64 > 0 {
		v := inboundID.Int64
		t.InboundID = &v
	}
	t.SendProxyProtocol = sendProxyInt == 1
	if t.ProxyProtocolVersion != 1 && t.ProxyProtocolVersion != 2 {
		t.ProxyProtocolVersion = 2
	}
	t.Enabled = enabledInt == 1
	t.CreatedAt = parseSQLiteTime(createdRaw)
	t.UpdatedAt = parseSQLiteTime(updatedRaw)
	if lastCheckedRaw.Valid && lastCheckedRaw.String != "" {
		ts := parseSQLiteTime(lastCheckedRaw.String)
		if !ts.IsZero() {
			t.LastCheckedAt = &ts
		}
	}

	if t.PSKEnc != "" {
		if plain, err := s.enc.Decrypt(t.PSKEnc); err == nil {
			t.PSK = plain
		}
	}
	if t.ConfigEnc != "" {
		if plain, err := s.enc.Decrypt(t.ConfigEnc); err == nil {
			_ = unmarshalStoredTunnelConfig(plain, &t.Config)
		}
	}
	if t.Config.MuxConns <= 0 {
		t.Config.MuxConns = 4
	}
	return &t, nil
}
