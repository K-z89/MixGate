package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/models"
)

func EngineForProtocol(protocol string) (string, error) {
	switch protocol {
	case "wireguard", "amneziawg":
		return "kernel_wg", nil
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks5", "http", "dokodemo":
		return "xray", nil
	case "mtproto":
		return "mtproto", nil
	case "l2tp_ipsec", "ikev2", "openvpn":
		return "classic_vpn", nil
	default:
		return "", fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

func (s *Store) CheckPortConflict(ctx context.Context, nodeID int64, listenPort int, excludeInboundID int64) (bool, error) {
	var count int
	err := s.queryRow(ctx, `
		SELECT COUNT(1) FROM inbounds
		WHERE node_id = ? AND listen_port = ? AND id != ?
	`, nodeID, listenPort, excludeInboundID).Scan(&count)
	return count > 0, err
}

var ErrL2TPNodeConflict = errors.New("only one enabled l2tp_ipsec inbound is allowed per node because xl2tpd and IPsec transport use fixed UDP ports 500, 4500 and 1701; disable the existing L2TP inbound on this node first")

func (s *Store) checkL2TPNodeConflict(ctx context.Context, inb *models.Inbound) error {
	if inb == nil || inb.Protocol != "l2tp_ipsec" || !inb.Enabled {
		return nil
	}
	var count int
	err := s.queryRow(ctx, "SELECT COUNT(1) FROM inbounds WHERE node_id = ? AND protocol = 'l2tp_ipsec' AND enabled = 1 AND id != ?", inb.NodeID, inb.ID).Scan(&count)
	if err != nil {
		return fmt.Errorf("check l2tp node conflict: %w", err)
	}
	if count > 0 {
		return ErrL2TPNodeConflict
	}
	return nil
}

func NormalizeInboundTrafficReset(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "daily", "weekly", "monthly":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "never"
	}
}

func (s *Store) CreateInbound(ctx context.Context, inb *models.Inbound) (int64, error) {
	if err := s.checkL2TPNodeConflict(ctx, inb); err != nil {
		return 0, err
	}
	encSettings, err := s.enc.Encrypt(inb.SettingsJSON)
	if err != nil {
		return 0, fmt.Errorf("encrypt inbound settings: %w", err)
	}
	trafficReset := NormalizeInboundTrafficReset(inb.TrafficReset)
	id, err := s.insertID(ctx, `
		INSERT INTO inbounds (node_id, tag, remark, protocol, engine, listen_port, sub_order, settings_enc, accept_proxy_protocol, total_bytes, used_bytes, expiry_time, traffic_reset, last_reset_at, enabled, traffic_coefficient)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, inb.NodeID, inb.Tag, inb.Remark, inb.Protocol, inb.Engine, inb.ListenPort, inb.SubOrder, encSettings, boolToInt(inb.AcceptProxyProtocol), inb.TotalBytes, inb.UsedBytes, inb.ExpiryTime, trafficReset, inb.LastResetAt, boolToInt(inb.Enabled), NormalizeTrafficCoefficient(inb.TrafficCoefficient))
	if err != nil {
		return 0, fmt.Errorf("insert inbound: %w", err)
	}
	return id, nil
}

func (s *Store) GetInboundByID(ctx context.Context, id int64) (*models.Inbound, error) {
	row := s.queryRow(ctx, inboundSelectQuery+" WHERE i.id = ?", id)
	return s.scanInbound(row)
}

func (s *Store) ListInbounds(ctx context.Context, nodeID int64) ([]models.Inbound, error) {
	q := inboundSelectQuery
	args := []any{}
	if nodeID > 0 {
		q += " WHERE i.node_id = ?"
		args = append(args, nodeID)
	}
	q += " ORDER BY i.sub_order ASC, i.created_at ASC, i.id ASC"

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list inbounds: %w", err)
	}
	defer rows.Close()

	list := make([]models.Inbound, 0)
	for rows.Next() {
		item, err := s.scanInbound(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

func (s *Store) UpdateInbound(ctx context.Context, inb *models.Inbound) error {
	if err := s.checkL2TPNodeConflict(ctx, inb); err != nil {
		return err
	}
	encSettings, err := s.enc.Encrypt(inb.SettingsJSON)
	if err != nil {
		return fmt.Errorf("encrypt inbound settings: %w", err)
	}
	trafficReset := NormalizeInboundTrafficReset(inb.TrafficReset)
	res, err := s.exec(ctx, `
		UPDATE inbounds
		SET tag = ?, remark = ?, protocol = ?, engine = ?, listen_port = ?, sub_order = ?, settings_enc = ?, accept_proxy_protocol = ?, total_bytes = ?, expiry_time = ?, traffic_reset = ?, enabled = ?, traffic_coefficient = ?
		WHERE id = ?
	`, inb.Tag, inb.Remark, inb.Protocol, inb.Engine, inb.ListenPort, inb.SubOrder, encSettings, boolToInt(inb.AcceptProxyProtocol), inb.TotalBytes, inb.ExpiryTime, trafficReset, boolToInt(inb.Enabled), NormalizeTrafficCoefficient(inb.TrafficCoefficient), inb.ID)
	if err != nil {
		return fmt.Errorf("update inbound: %w", err)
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

func (s *Store) ResetInboundTraffic(ctx context.Context, id int64) error {
	nowUnix := time.Now().UTC().Unix()
	res, err := s.exec(ctx, `
		UPDATE inbounds
		SET used_bytes = 0, last_reset_at = ?
		WHERE id = ?
	`, nowUnix, id)
	if err != nil {
		return fmt.Errorf("reset inbound traffic: %w", err)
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

func (s *Store) MaybeResetDueInbounds(ctx context.Context, now time.Time) ([]int64, error) {
	inbounds, err := s.ListInbounds(ctx, 0)
	if err != nil {
		return nil, err
	}
	resetIDs := make([]int64, 0)
	for _, inb := range inbounds {
		var interval time.Duration
		switch inb.TrafficReset {
		case "daily":
			interval = 24 * time.Hour
		case "weekly":
			interval = 7 * 24 * time.Hour
		case "monthly":
			interval = 30 * 24 * time.Hour
		default:
			continue
		}
		refTime := inb.CreatedAt
		if inb.LastResetAt > 0 {
			refTime = time.Unix(inb.LastResetAt, 0).UTC()
		}
		if now.Sub(refTime) >= interval {
			if rErr := s.ResetInboundTraffic(ctx, inb.ID); rErr == nil {
				resetIDs = append(resetIDs, inb.ID)
			}
		}
	}
	return resetIDs, nil
}

func (s *Store) DeleteInbound(ctx context.Context, id int64) error {
	rows, qErr := s.query(ctx, `
		SELECT DISTINCT tunnel_id FROM tunnel_inbounds WHERE inbound_id = ?
		UNION
		SELECT id FROM tunnels WHERE inbound_id = ?
	`, id, id)
	affectedTunnels := make([]int64, 0)
	if qErr == nil {
		for rows.Next() {
			var tunnelID int64
			if err := rows.Scan(&tunnelID); err == nil {
				affectedTunnels = append(affectedTunnels, tunnelID)
			}
		}
		_ = rows.Close()
	}
	res, err := s.exec(ctx, "DELETE FROM inbounds WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete inbound: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	for _, tunnelID := range affectedTunnels {
		_ = s.ResyncTunnelLegacyLink(ctx, tunnelID)
	}
	s.InvalidateCoefficientCache()
	return nil
}

const inboundSelectQuery = `
	SELECT
		i.id, i.node_id, n.name, n.host, i.tag, i.remark, i.protocol, i.engine,
		i.listen_port, i.sub_order, i.settings_enc, i.accept_proxy_protocol,
		i.total_bytes, i.used_bytes, i.expiry_time, i.traffic_reset, i.last_reset_at, i.traffic_coefficient,
		i.enabled, i.created_at,
		(SELECT COUNT(DISTINCT c.id) FROM clients c LEFT JOIN client_inbounds ci ON ci.client_id = c.id WHERE (c.inbound_id = i.id OR ci.inbound_id = i.id) AND c.deleted_at IS NULL) AS client_count
	FROM inbounds i
	JOIN nodes n ON n.id = i.node_id
`

func (s *Store) scanInbound(scanner rowScanner) (*models.Inbound, error) {
	var inb models.Inbound
	var acceptProxyInt int
	var enabledInt int
	var createdRaw string
	err := scanner.Scan(
		&inb.ID, &inb.NodeID, &inb.NodeName, &inb.NodeHost,
		&inb.Tag, &inb.Remark, &inb.Protocol, &inb.Engine,
		&inb.ListenPort, &inb.SubOrder, &inb.SettingsEnc, &acceptProxyInt,
		&inb.TotalBytes, &inb.UsedBytes, &inb.ExpiryTime, &inb.TrafficReset, &inb.LastResetAt, &inb.TrafficCoefficient,
		&enabledInt, &createdRaw, &inb.ClientCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan inbound: %w", err)
	}
	inb.TrafficCoefficient = NormalizeTrafficCoefficient(inb.TrafficCoefficient)
	inb.EffectiveCoefficient = inb.TrafficCoefficient
	inb.AcceptProxyProtocol = acceptProxyInt == 1
	inb.Enabled = enabledInt == 1
	inb.CreatedAt = parseSQLiteTime(createdRaw)
	if inb.SettingsEnc != "" {
		plain, decErr := s.enc.Decrypt(inb.SettingsEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt inbound settings: %w", decErr)
		}
		inb.SettingsJSON = plain
	} else {
		inb.SettingsJSON = "{}"
	}
	return &inb, nil
}

func (s *Store) PopulateInboundClientStats(ctx context.Context, inbounds []models.Inbound, now time.Time) error {
	if len(inbounds) == 0 {
		return nil
	}
	rows, err := s.query(ctx, `
		SELECT
			ci.inbound_id,
			c.id,
			c.enabled,
			ci.enabled,
			c.online,
			c.traffic_limit_bytes,
			c.traffic_used_bytes,
			COALESCE(c.expiry_time, '')
		FROM client_inbounds ci
		JOIN clients c ON c.id = ci.client_id
		WHERE c.deleted_at IS NULL
		UNION
		SELECT
			c.inbound_id,
			c.id,
			c.enabled,
			1,
			c.online,
			c.traffic_limit_bytes,
			c.traffic_used_bytes,
			COALESCE(c.expiry_time, '')
		FROM clients c
		WHERE c.deleted_at IS NULL
		  AND NOT EXISTS (
			SELECT 1 FROM client_inbounds ci2
			WHERE ci2.client_id = c.id AND ci2.inbound_id = c.inbound_id
		  )
	`)
	if err != nil {
		return err
	}
	defer rows.Close()

	statsByInbound := make(map[int64]models.InboundClientStats, len(inbounds))
	for rows.Next() {
		var inboundID, clientID int64
		var cEnabled, ciEnabled, onlineInt int
		var limitBytes, usedBytes int64
		var expiryRaw string
		if err := rows.Scan(&inboundID, &clientID, &cEnabled, &ciEnabled, &onlineInt, &limitBytes, &usedBytes, &expiryRaw); err != nil {
			return err
		}
		st := statsByInbound[inboundID]
		st.Total++
		if onlineInt != 0 {
			st.Online++
		}
		isDepleted := limitBytes > 0 && usedBytes >= limitBytes
		isExpired := false
		if strings.TrimSpace(expiryRaw) != "" {
			exp := parseSQLiteTime(expiryRaw)
			if !exp.IsZero() && now.After(exp) {
				isExpired = true
			}
		}
		switch {
		case isDepleted:
			st.Depleted++
		case isExpired:
			st.Expired++
		case cEnabled == 0 || ciEnabled == 0:
			st.Disabled++
		default:
			st.Active++
		}
		statsByInbound[inboundID] = st
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range inbounds {
		if st, ok := statsByInbound[inbounds[i].ID]; ok {
			inbounds[i].ClientStats = st
			inbounds[i].ClientCount = st.Total
		} else {
			inbounds[i].ClientStats = models.InboundClientStats{Total: inbounds[i].ClientCount}
		}
	}
	return nil
}
