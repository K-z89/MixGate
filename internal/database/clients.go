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

var (
	ErrQuotaExceeded          = errors.New("reseller quota exceeded")
	ErrMaxClientsQuotaReached = fmt.Errorf("%w: reseller max_clients quota reached", ErrQuotaExceeded)
	ErrTrafficQuotaExhausted  = fmt.Errorf("%w: reseller traffic quota exhausted", ErrQuotaExceeded)
	ErrResellerExpired        = fmt.Errorf("%w: reseller account has expired", ErrQuotaExceeded)
	ErrAdminDisabled          = fmt.Errorf("%w: reseller account is disabled", ErrQuotaExceeded)
	ErrResellerExpiryCeiling  = fmt.Errorf("%w: client expiry exceeds the reseller expiry limit", ErrQuotaExceeded)
)

func (s *Store) CreateClient(ctx context.Context, client *models.Client) (int64, error) {
	return s.CreateClientWithQuotaCheck(ctx, client.AdminID, false, client)
}

func (s *Store) CreateClientWithQuotaCheck(ctx context.Context, adminID int64, enforceQuota bool, client *models.Client) (int64, error) {
	encCfg, err := s.enc.Encrypt(client.ConfigJSON)
	if err != nil {
		return 0, fmt.Errorf("encrypt client config: %w", err)
	}
	var expiryVal any
	if client.ExpiryTime != nil {
		expiryVal = client.ExpiryTime.UTC().Format(time.RFC3339)
	}
	var groupVal any
	if client.GroupID != nil && *client.GroupID > 0 {
		groupVal = *client.GroupID
	}

	unlock := s.LockAdminQuota(adminID)
	defer unlock()

	const insertQuery = `
		INSERT INTO clients (
			admin_id, inbound_id, group_id, note, email_or_name, sub_token, config_enc,
			traffic_limit_bytes, traffic_used_bytes, expiry_time,
			on_hold, on_hold_duration_sec, max_devices, enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	insertArgs := []any{
		client.AdminID, client.InboundID, groupVal, strings.TrimSpace(client.Note), client.EmailOrName, client.SubToken, encCfg,
		client.TrafficLimitBytes, client.TrafficUsedBytes, expiryVal,
		boolToInt(client.OnHold), client.OnHoldDurationSec, client.MaxDevices, boolToInt(client.Enabled),
	}

	var id int64
	if s.Engine() == EnginePostgres {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return 0, fmt.Errorf("begin client create tx: %w", err)
		}
		if enforceQuota {
			if qErr := checkAdminQuotaInTx(ctx, tx, EnginePostgres, adminID, client); qErr != nil {
				_ = tx.Rollback()
				return 0, qErr
			}
		}
		pgInsert := strings.TrimRight(strings.TrimSpace(TranslateQuery(EnginePostgres, insertQuery)), ";") + " RETURNING id"
		if err := tx.QueryRowContext(ctx, pgInsert, insertArgs...).Scan(&id); err != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("insert client: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return 0, fmt.Errorf("commit client create tx: %w", err)
		}
	} else {
		if err := func() error {
			conn, err := s.db.Conn(ctx)
			if err != nil {
				return fmt.Errorf("acquire sqlite conn: %w", err)
			}
			defer conn.Close()

			if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				return fmt.Errorf("begin immediate tx: %w", err)
			}
			committed := false
			defer func() {
				if !committed {
					_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
				}
			}()

			if enforceQuota {
				if qErr := checkAdminQuotaInTx(ctx, conn, EngineSQLite, adminID, client); qErr != nil {
					return qErr
				}
			}
			res, err := conn.ExecContext(ctx, insertQuery, insertArgs...)
			if err != nil {
				return fmt.Errorf("insert client: %w", err)
			}
			id, err = res.LastInsertId()
			if err != nil {
				return fmt.Errorf("last insert id: %w", err)
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return fmt.Errorf("commit immediate tx: %w", err)
			}
			committed = true
			return nil
		}(); err != nil {
			return 0, err
		}
	}

	if client.InboundID > 0 {
		_, _ = s.UpsertClientInbound(ctx, &models.ClientInbound{
			ClientID:   id,
			InboundID:  client.InboundID,
			ConfigJSON: client.ConfigJSON,
			Enabled:    client.Enabled,
		})
	}
	return id, nil
}

func (s *Store) CreateClientsBulkWithQuotaCheck(ctx context.Context, adminID int64, enforceQuota bool, clients []*models.Client) ([]int64, error) {
	if len(clients) == 0 {
		return []int64{}, nil
	}

	encConfigs := make([]string, len(clients))
	var batchTraffic int64
	for i, cl := range clients {
		encCfg, err := s.enc.Encrypt(cl.ConfigJSON)
		if err != nil {
			return nil, fmt.Errorf("encrypt client config: %w", err)
		}
		encConfigs[i] = encCfg
		if cl.TrafficLimitBytes > 0 {
			batchTraffic += cl.TrafficLimitBytes
		}
	}

	unlock := s.LockAdminQuota(adminID)
	defer unlock()

	const insertQuery = `
		INSERT INTO clients (
			admin_id, inbound_id, group_id, note, email_or_name, sub_token, config_enc,
			traffic_limit_bytes, traffic_used_bytes, expiry_time,
			on_hold, on_hold_duration_sec, max_devices, enabled
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	ids := make([]int64, len(clients))
	if s.Engine() == EnginePostgres {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, fmt.Errorf("begin bulk client create tx: %w", err)
		}
		if enforceQuota {
			if qErr := checkAdminBulkQuotaInTx(ctx, tx, EnginePostgres, adminID, clients, batchTraffic); qErr != nil {
				_ = tx.Rollback()
				return nil, qErr
			}
		}
		pgInsert := strings.TrimRight(strings.TrimSpace(TranslateQuery(EnginePostgres, insertQuery)), ";") + " RETURNING id"
		for i, cl := range clients {
			var expiryVal any
			if cl.ExpiryTime != nil {
				expiryVal = cl.ExpiryTime.UTC().Format(time.RFC3339)
			}
			var groupVal any
			if cl.GroupID != nil && *cl.GroupID > 0 {
				groupVal = *cl.GroupID
			}
			if err := tx.QueryRowContext(ctx, pgInsert,
				cl.AdminID, cl.InboundID, groupVal, strings.TrimSpace(cl.Note), cl.EmailOrName, cl.SubToken, encConfigs[i],
				cl.TrafficLimitBytes, cl.TrafficUsedBytes, expiryVal,
				boolToInt(cl.OnHold), cl.OnHoldDurationSec, cl.MaxDevices, boolToInt(cl.Enabled),
			).Scan(&ids[i]); err != nil {
				_ = tx.Rollback()
				return nil, fmt.Errorf("insert client %d: %w", i, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit bulk client create tx: %w", err)
		}
	} else {
		if err := func() error {
			conn, err := s.db.Conn(ctx)
			if err != nil {
				return fmt.Errorf("acquire sqlite conn: %w", err)
			}
			defer conn.Close()

			if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				return fmt.Errorf("begin immediate tx: %w", err)
			}
			committed := false
			defer func() {
				if !committed {
					_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
				}
			}()

			if enforceQuota {
				if qErr := checkAdminBulkQuotaInTx(ctx, conn, EngineSQLite, adminID, clients, batchTraffic); qErr != nil {
					return qErr
				}
			}
			for i, cl := range clients {
				var expiryVal any
				if cl.ExpiryTime != nil {
					expiryVal = cl.ExpiryTime.UTC().Format(time.RFC3339)
				}
				var groupVal any
				if cl.GroupID != nil && *cl.GroupID > 0 {
					groupVal = *cl.GroupID
				}
				res, err := conn.ExecContext(ctx, insertQuery,
					cl.AdminID, cl.InboundID, groupVal, strings.TrimSpace(cl.Note), cl.EmailOrName, cl.SubToken, encConfigs[i],
					cl.TrafficLimitBytes, cl.TrafficUsedBytes, expiryVal,
					boolToInt(cl.OnHold), cl.OnHoldDurationSec, cl.MaxDevices, boolToInt(cl.Enabled),
				)
				if err != nil {
					return fmt.Errorf("insert client %d: %w", i, err)
				}
				id, err := res.LastInsertId()
				if err != nil {
					return fmt.Errorf("last insert id %d: %w", i, err)
				}
				ids[i] = id
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return fmt.Errorf("commit immediate tx: %w", err)
			}
			committed = true
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	for i, cl := range clients {
		if cl.InboundID > 0 {
			_, _ = s.UpsertClientInbound(ctx, &models.ClientInbound{
				ClientID:   ids[i],
				InboundID:  cl.InboundID,
				ConfigJSON: cl.ConfigJSON,
				Enabled:    cl.Enabled,
			})
		}
	}
	return ids, nil
}

type adminQuotaState struct {
	role         string
	enabled      int
	expiresRaw   sql.NullString
	trafficLimit int64
	trafficUsed  int64
	maxClients   int64
}

func loadAdminQuotaInTx(ctx context.Context, q queryRowExecer, engine string, adminID int64) (*adminQuotaState, error) {
	adminQuery := "SELECT role, enabled, expires_at, traffic_limit_bytes, traffic_used_bytes, max_clients FROM admins WHERE id = ?"
	if engine == EnginePostgres {
		adminQuery = TranslateQuery(EnginePostgres, adminQuery+" FOR UPDATE")
	}
	var st adminQuotaState
	if err := q.QueryRowContext(ctx, adminQuery, adminID).Scan(&st.role, &st.enabled, &st.expiresRaw, &st.trafficLimit, &st.trafficUsed, &st.maxClients); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("load admin quota: %w", err)
	}
	return &st, nil
}

func (st *adminQuotaState) checkActive() error {
	if st.role == models.RoleSuperAdmin {
		return nil
	}
	if st.role != models.RoleReseller {
		return ErrAdminDisabled
	}
	if st.enabled != 1 {
		return ErrAdminDisabled
	}
	if exp, ok := st.expiry(); ok && time.Now().UTC().After(exp) {
		return ErrResellerExpired
	}
	return nil
}

func (st *adminQuotaState) expiry() (time.Time, bool) {
	if st.expiresRaw.Valid && st.expiresRaw.String != "" {
		exp := parseSQLiteTime(st.expiresRaw.String)
		if !exp.IsZero() {
			return exp, true
		}
		return time.Time{}, true
	}
	return time.Time{}, false
}

func (st *adminQuotaState) checkClientExpiry(client *models.Client) error {
	if st.role == models.RoleSuperAdmin || client == nil {
		return nil
	}
	ceiling, hasCeiling := st.expiry()
	if !hasCeiling {
		return nil
	}
	if ceiling.IsZero() {
		return ErrResellerExpiryCeiling
	}
	if client.OnHold && client.FirstConnectedAt == nil {
		if client.OnHoldDurationSec <= 0 {
			return ErrResellerExpiryCeiling
		}
		if time.Now().UTC().Add(time.Duration(client.OnHoldDurationSec) * time.Second).After(ceiling) {
			return ErrResellerExpiryCeiling
		}
		return nil
	}
	if client.ExpiryTime == nil || client.ExpiryTime.After(ceiling) {
		return ErrResellerExpiryCeiling
	}
	return nil
}

func checkAggregateAllocationInTx(ctx context.Context, q queryRowExecer, engine string, adminID int64, st *adminQuotaState, excludeClientID int64, newAllocation int64) error {
	if st.role == models.RoleSuperAdmin || st.trafficLimit <= 0 {
		return nil
	}
	if st.trafficUsed >= st.trafficLimit {
		return ErrTrafficQuotaExhausted
	}
	if newAllocation <= 0 {
		return ErrTrafficQuotaExhausted
	}
	allocQuery := "SELECT COALESCE(SUM(traffic_limit_bytes), 0), COALESCE(SUM(CASE WHEN traffic_limit_bytes <= 0 THEN 1 ELSE 0 END), 0) FROM clients WHERE admin_id = ? AND deleted_at IS NULL AND id != ?"
	if engine == EnginePostgres {
		allocQuery = TranslateQuery(EnginePostgres, allocQuery)
	}
	var allocated, unlimitedCount int64
	if err := q.QueryRowContext(ctx, allocQuery, adminID, excludeClientID).Scan(&allocated, &unlimitedCount); err != nil {
		return fmt.Errorf("load aggregate client allocation: %w", err)
	}
	if unlimitedCount > 0 || allocated > st.trafficLimit || newAllocation > st.trafficLimit-allocated {
		return ErrTrafficQuotaExhausted
	}
	return nil
}

func checkAdminBulkQuotaInTx(ctx context.Context, q queryRowExecer, engine string, adminID int64, clients []*models.Client, batchTraffic int64) error {
	st, err := loadAdminQuotaInTx(ctx, q, engine, adminID)
	if err != nil {
		return err
	}
	if st.role == models.RoleSuperAdmin {
		return nil
	}
	if err := st.checkActive(); err != nil {
		return err
	}
	for _, cl := range clients {
		if err := st.checkClientExpiry(cl); err != nil {
			return err
		}
	}
	if st.trafficLimit > 0 {
		for _, cl := range clients {
			if cl.TrafficLimitBytes <= 0 {
				return ErrTrafficQuotaExhausted
			}
		}
		if err := checkAggregateAllocationInTx(ctx, q, engine, adminID, st, 0, batchTraffic); err != nil {
			return err
		}
	}
	if st.maxClients > 0 {
		countQuery := "SELECT COUNT(1) FROM clients WHERE admin_id = ? AND deleted_at IS NULL"
		if engine == EnginePostgres {
			countQuery = TranslateQuery(EnginePostgres, countQuery)
		}
		var count int64
		if err := q.QueryRowContext(ctx, countQuery, adminID).Scan(&count); err != nil {
			return fmt.Errorf("count admin active clients: %w", err)
		}
		if count+int64(len(clients)) > st.maxClients {
			return ErrMaxClientsQuotaReached
		}
	}
	return nil
}

type queryRowExecer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func checkAdminQuotaInTx(ctx context.Context, q queryRowExecer, engine string, adminID int64, client *models.Client) error {
	st, err := loadAdminQuotaInTx(ctx, q, engine, adminID)
	if err != nil {
		return err
	}
	if st.role == models.RoleSuperAdmin {
		return nil
	}
	if err := st.checkActive(); err != nil {
		return err
	}
	if err := st.checkClientExpiry(client); err != nil {
		return err
	}
	var allocation int64
	if client != nil {
		allocation = client.TrafficLimitBytes
	}
	if err := checkAggregateAllocationInTx(ctx, q, engine, adminID, st, 0, allocation); err != nil {
		return err
	}
	if st.maxClients > 0 {
		countQuery := "SELECT COUNT(1) FROM clients WHERE admin_id = ? AND deleted_at IS NULL"
		if engine == EnginePostgres {
			countQuery = TranslateQuery(EnginePostgres, countQuery)
		}
		var count int64
		if err := q.QueryRowContext(ctx, countQuery, adminID).Scan(&count); err != nil {
			return fmt.Errorf("count admin active clients: %w", err)
		}
		if count >= st.maxClients {
			return ErrMaxClientsQuotaReached
		}
	}
	return nil
}

func (s *Store) enforceResellerTrafficCap(ctx context.Context, adminID int64) bool {
	var role string
	var trafficLimit, trafficUsed int64
	if err := s.queryRow(ctx, "SELECT role, traffic_limit_bytes, traffic_used_bytes FROM admins WHERE id = ?", adminID).Scan(&role, &trafficLimit, &trafficUsed); err != nil {
		return false
	}
	if role != models.RoleReseller || trafficLimit <= 0 || trafficUsed < trafficLimit {
		return false
	}
	_, _ = s.exec(ctx, "UPDATE clients SET enabled = 0 WHERE admin_id = ? AND deleted_at IS NULL AND enabled = 1", adminID)
	return true
}

func (s *Store) GetClientByID(ctx context.Context, id int64) (*models.Client, error) {
	row := s.queryRow(ctx, clientSelectQuery+" WHERE c.id = ? AND c.deleted_at IS NULL", id)
	c, err := s.scanClient(row)
	if err != nil {
		return nil, err
	}
	slice := []models.Client{*c}
	if hErr := s.hydrateClientsInbounds(ctx, slice); hErr == nil {
		*c = slice[0]
	}
	return c, nil
}

type ClientFilter struct {
	AdminID   int64
	NodeID    int64
	InboundID int64
	GroupID   int64
	Status    string
	Search    string
	Sort      string
}

func (s *Store) ListClients(ctx context.Context, f ClientFilter) ([]models.Client, error) {
	conds := []string{"c.deleted_at IS NULL"}
	args := []any{}

	if f.AdminID > 0 {
		conds = append(conds, "c.admin_id = ?")
		args = append(args, f.AdminID)
	}
	if f.NodeID > 0 {
		conds = append(conds, "(i.node_id = ? OR EXISTS (SELECT 1 FROM client_inbounds ci2 JOIN inbounds i2 ON i2.id = ci2.inbound_id WHERE ci2.client_id = c.id AND i2.node_id = ?))")
		args = append(args, f.NodeID, f.NodeID)
	}
	if f.InboundID > 0 {
		conds = append(conds, "(c.inbound_id = ? OR EXISTS (SELECT 1 FROM client_inbounds ci3 WHERE ci3.client_id = c.id AND ci3.inbound_id = ?))")
		args = append(args, f.InboundID, f.InboundID)
	}
	if f.GroupID > 0 {
		conds = append(conds, "c.group_id = ?")
		args = append(args, f.GroupID)
	}
	switch f.Status {
	case "active":
		conds = append(conds, "c.enabled = 1")
	case "disabled":
		conds = append(conds, "c.enabled = 0")
	case "online":
		conds = append(conds, "c.online = 1")
	case "on_hold":
		conds = append(conds, "c.on_hold = 1 AND c.first_connected_at IS NULL")
	}
	if rawQ, subTok := ExtractSearchQuery(f.Search); rawQ != "" {
		if subTok != "" {
			patTok := "%" + escapeLikePattern(strings.ToLower(subTok)) + "%"
			conds = append(conds, `(LOWER(c.sub_token) = LOWER(?) OR LOWER(c.sub_token) LIKE ? ESCAPE '\')`)
			args = append(args, subTok, patTok)
		} else {
			pat := "%" + escapeLikePattern(strings.ToLower(rawQ)) + "%"
			conds = append(conds, `(
				LOWER(c.email_or_name) LIKE ? ESCAPE '\'
				OR LOWER(c.note) LIKE ? ESCAPE '\'
				OR LOWER(c.sub_token) LIKE ? ESCAPE '\'
				OR LOWER(i.tag) LIKE ? ESCAPE '\'
				OR EXISTS (SELECT 1 FROM client_inbounds ci4 WHERE ci4.client_id = c.id AND LOWER(ci4.uuid) LIKE ? ESCAPE '\')
			)`)
			args = append(args, pat, pat, pat, pat, pat)
		}
	}

	orderClause, _ := clientSortOrderClause(f.Sort)

	q := clientSelectQuery + " WHERE " + strings.Join(conds, " AND ") + orderClause
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()

	list := make([]models.Client, 0)
	for rows.Next() {
		c, err := s.scanClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.hydrateClientsInbounds(ctx, list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Store) ListActiveClientsByInbound(ctx context.Context, inboundID int64) ([]models.Client, error) {
	rows, err := s.query(ctx, `
		SELECT
			c.id, c.admin_id, a.username, ci.inbound_id, i.tag, i.protocol,
			i.node_id, n.name, c.group_id, COALESCE(g.name, ''), COALESCE(g.color, ''), c.note,
			c.email_or_name, c.sub_token,
			CASE WHEN ci.config_enc != '' THEN ci.config_enc ELSE c.config_enc END,
			c.traffic_limit_bytes, c.traffic_used_bytes, c.upload_bytes, c.download_bytes,
			ci.last_rx_bytes, ci.last_tx_bytes,
			c.expiry_time, c.on_hold, c.on_hold_duration_sec, c.first_connected_at,
			c.max_devices, c.online, c.last_online_at, c.online_ips_json, c.last_handshake,
			c.flapping_count, c.throttled,
			c.enabled, c.deleted_at, c.created_at
		FROM client_inbounds ci
		JOIN clients c ON c.id = ci.client_id
		JOIN admins a ON a.id = c.admin_id
		JOIN inbounds i ON i.id = ci.inbound_id
		JOIN nodes n ON n.id = i.node_id
		LEFT JOIN client_groups g ON g.id = c.group_id
		WHERE ci.inbound_id = ? AND ci.enabled = 1 AND c.deleted_at IS NULL AND c.enabled = 1
		ORDER BY c.id ASC
	`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]models.Client, 0)
	for rows.Next() {
		c, err := s.scanClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, rows.Err()
}

func (s *Store) UpdateClient(ctx context.Context, client *models.Client) error {
	return s.UpdateClientWithQuotaCheck(ctx, client, false)
}

type txExecer interface {
	queryRowExecer
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) UpdateClientWithQuotaCheck(ctx context.Context, client *models.Client, enforceQuota bool) error {
	encCfg, err := s.enc.Encrypt(client.ConfigJSON)
	if err != nil {
		return fmt.Errorf("encrypt client config: %w", err)
	}
	var expiryVal any
	if client.ExpiryTime != nil {
		expiryVal = client.ExpiryTime.UTC().Format(time.RFC3339)
	}
	var groupVal any
	if client.GroupID != nil && *client.GroupID > 0 {
		groupVal = *client.GroupID
	}
	const updateQuery = `
		UPDATE clients
		SET inbound_id = ?, group_id = ?, note = ?, email_or_name = ?, config_enc = ?, traffic_limit_bytes = ?,
			expiry_time = ?, on_hold = ?, on_hold_duration_sec = ?,
			max_devices = ?, enabled = ?
		WHERE id = ? AND deleted_at IS NULL
	`
	updateArgs := []any{
		client.InboundID, groupVal, strings.TrimSpace(client.Note), client.EmailOrName, encCfg, client.TrafficLimitBytes,
		expiryVal, boolToInt(client.OnHold), client.OnHoldDurationSec,
		client.MaxDevices, boolToInt(client.Enabled), client.ID,
	}
	if !enforceQuota {
		res, err := s.exec(ctx, updateQuery, updateArgs...)
		if err != nil {
			return fmt.Errorf("update client: %w", err)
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
	unlock := s.LockAdminQuota(client.AdminID)
	defer unlock()
	apply := func(q txExecer, engine string) error {
		st, err := loadAdminQuotaInTx(ctx, q, engine, client.AdminID)
		if err != nil {
			return err
		}
		if st.role != models.RoleSuperAdmin {
			if err := st.checkActive(); err != nil {
				return err
			}
			if err := st.checkClientExpiry(client); err != nil {
				return err
			}
			if err := checkAggregateAllocationInTx(ctx, q, engine, client.AdminID, st, client.ID, client.TrafficLimitBytes); err != nil {
				return err
			}
		}
		query := updateQuery
		if engine == EnginePostgres {
			query = TranslateQuery(EnginePostgres, query)
		}
		res, err := q.ExecContext(ctx, query, updateArgs...)
		if err != nil {
			return fmt.Errorf("update client: %w", err)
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
	if s.Engine() == EnginePostgres {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin client update tx: %w", err)
		}
		if err := apply(tx, EnginePostgres); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()
	if err := apply(conn, EngineSQLite); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit immediate tx: %w", err)
	}
	committed = true
	return nil
}

func (s *Store) ResetClientTraffic(ctx context.Context, id int64) error {
	return s.ResetClientTrafficWithQuotaCheck(ctx, id, false)
}

func (s *Store) ResetClientTrafficWithQuotaCheck(ctx context.Context, id int64, enforceQuota bool) error {
	if enforceQuota {
		client, err := s.GetClientByID(ctx, id)
		if err != nil {
			return err
		}
		unlock := s.LockAdminQuota(client.AdminID)
		defer unlock()
		var role string
		var trafficLimit, trafficUsed int64
		if err := s.queryRow(ctx, "SELECT role, traffic_limit_bytes, traffic_used_bytes FROM admins WHERE id = ?", client.AdminID).Scan(&role, &trafficLimit, &trafficUsed); err != nil {
			return fmt.Errorf("load admin quota: %w", err)
		}
		if role != models.RoleSuperAdmin && role != models.RoleReseller {
			return ErrAdminDisabled
		}
		if role == models.RoleReseller && trafficLimit > 0 && trafficUsed >= trafficLimit {
			return ErrTrafficQuotaExhausted
		}
	}
	res, err := s.exec(ctx, `
		UPDATE clients
		SET traffic_used_bytes = 0, upload_bytes = 0, download_bytes = 0, last_rx_bytes = 0, last_tx_bytes = 0
		WHERE id = ? AND deleted_at IS NULL
	`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	_, _ = s.exec(ctx, "UPDATE client_inbounds SET last_rx_bytes = 0, last_tx_bytes = 0, upload_bytes = 0, download_bytes = 0 WHERE client_id = ?", id)
	return nil
}

func (s *Store) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	res, err := s.exec(ctx, "UPDATE clients SET enabled = ? WHERE id = ? AND deleted_at IS NULL", boolToInt(enabled), id)
	if err != nil {
		return err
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

func (s *Store) SetClientThrottled(ctx context.Context, id int64, throttled bool) error {
	_, err := s.exec(ctx, "UPDATE clients SET throttled = ? WHERE id = ? AND deleted_at IS NULL", boolToInt(throttled), id)
	return err
}

func (s *Store) SoftDeleteClient(ctx context.Context, id int64) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.exec(ctx, "UPDATE clients SET deleted_at = ?, enabled = 0, online = 0 WHERE id = ? AND deleted_at IS NULL", now, id)
	if err != nil {
		return err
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

func (s *Store) ApplyClientTelemetry(
	ctx context.Context,
	clientID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, err error) {
	deltaBytes, autoDisabled, _, _, err = s.ApplyClientTelemetryDetailed(ctx, clientID, rxBytes, txBytes, online, handshake)
	return deltaBytes, autoDisabled, err
}

var errTelemetryConflict = errors.New("telemetry counter conflict")

func (s *Store) ApplyClientTelemetryDetailed(
	ctx context.Context,
	clientID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, disableReason string, clientName string, err error) {
	for attempt := 0; attempt < 8; attempt++ {
		deltaBytes, autoDisabled, disableReason, clientName, err = s.applyClientTelemetryDetailedOnce(ctx, clientID, rxBytes, txBytes, online, handshake)
		if !errors.Is(err, errTelemetryConflict) {
			return deltaBytes, autoDisabled, disableReason, clientName, err
		}
	}
	return 0, false, "", clientName, errTelemetryConflict
}

func (s *Store) applyClientTelemetryDetailedOnce(
	ctx context.Context,
	clientID int64,
	rxBytes, txBytes int64,
	online bool,
	handshake *time.Time,
) (deltaBytes int64, autoDisabled bool, disableReason string, clientName string, err error) {
	rxBytes = clampCounter(rxBytes)
	txBytes = clampCounter(txBytes)
	c, err := s.GetClientByID(ctx, clientID)
	if err != nil {
		return 0, false, "", "", err
	}
	clientName = c.EmailOrName

	var deltaRx, deltaTx int64
	if rxBytes >= c.LastRxBytes {
		deltaRx = rxBytes - c.LastRxBytes
	} else {
		deltaRx = rxBytes
	}
	if txBytes >= c.LastTxBytes {
		deltaTx = txBytes - c.LastTxBytes
	} else {
		deltaTx = txBytes
	}
	if deltaRx < 0 {
		deltaRx = 0
	}
	if deltaTx < 0 {
		deltaTx = 0
	}
	rawDeltaBytes := saturatingAddInt64(deltaRx, deltaTx)
	effCoeff, _ := s.EffectiveCoefficientForInbound(ctx, c.InboundID)
	scaledRx := scaleBytesByCoefficient(deltaRx, effCoeff)
	scaledTx := scaleBytesByCoefficient(deltaTx, effCoeff)
	deltaBytes = saturatingAddInt64(scaledRx, scaledTx)
	newUsed := saturatingAddInt64(c.TrafficUsedBytes, deltaBytes)

	now := time.Now().UTC()
	firstConn := c.FirstConnectedAt
	expiry := c.ExpiryTime
	if c.OnHold && firstConn == nil && (rawDeltaBytes > 0 || (handshake != nil && !handshake.IsZero()) || online) {
		t := now
		firstConn = &t
		if c.OnHoldDurationSec > 0 {
			exp := now.Add(time.Duration(c.OnHoldDurationSec) * time.Second)
			expiry = &exp
		}
	}

	enabled := c.Enabled
	if enabled && c.TrafficLimitBytes > 0 && newUsed >= c.TrafficLimitBytes {
		enabled = false
		autoDisabled = true
		disableReason = "quota_reached"
	}
	if enabled && expiry != nil && now.After(*expiry) {
		enabled = false
		autoDisabled = true
		disableReason = "expired"
	}

	var firstConnVal, expiryVal, handshakeVal, lastOnlineVal any
	if firstConn != nil {
		firstConnVal = firstConn.UTC().Format(time.RFC3339)
	}
	if expiry != nil {
		expiryVal = expiry.UTC().Format(time.RFC3339)
	}
	if handshake != nil && !handshake.IsZero() {
		handshakeVal = handshake.UTC().Format(time.RFC3339)
	} else if c.LastHandshake != nil {
		handshakeVal = c.LastHandshake.UTC().Format(time.RFC3339)
	}
	if online || rawDeltaBytes > 0 {
		lastOnlineVal = now.Format(time.RFC3339)
	} else if c.LastOnlineAt != nil {
		lastOnlineVal = c.LastOnlineAt.UTC().Format(time.RFC3339)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, "", clientName, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := s.txExec(ctx, tx, `
		UPDATE clients
		SET traffic_used_bytes = traffic_used_bytes + ?,
			upload_bytes = upload_bytes + ?,
			download_bytes = download_bytes + ?,
			last_rx_bytes = ?,
			last_tx_bytes = ?,
			online = ?,
			last_online_at = ?,
			last_handshake = ?,
			first_connected_at = ?,
			expiry_time = ?,
			enabled = ?
		WHERE id = ? AND last_rx_bytes = ? AND last_tx_bytes = ? AND enabled = ?
	`, deltaBytes, scaledTx, scaledRx, rxBytes, txBytes, boolToInt(online), lastOnlineVal, handshakeVal, firstConnVal, expiryVal, boolToInt(enabled), clientID, c.LastRxBytes, c.LastTxBytes, boolToInt(c.Enabled))
	if err != nil {
		return 0, false, "", clientName, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, false, "", clientName, err
	}
	if affected == 0 {
		return 0, false, "", clientName, errTelemetryConflict
	}
	if deltaBytes > 0 {
		if _, err := s.txExec(ctx, tx, "UPDATE admins SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?", deltaBytes, c.AdminID); err != nil {
			return 0, false, "", clientName, err
		}
		if c.InboundID > 0 {
			if _, err := s.txExec(ctx, tx, "UPDATE inbounds SET used_bytes = used_bytes + ? WHERE id = ?", deltaBytes, c.InboundID); err != nil {
				return 0, false, "", clientName, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, false, "", clientName, err
	}
	if deltaBytes > 0 && s.enforceResellerTrafficCap(ctx, c.AdminID) && enabled {
		autoDisabled = true
		disableReason = "quota_reached"
	}
	return deltaBytes, autoDisabled, disableReason, clientName, nil
}

func (s *Store) RecordClientFlapping(ctx context.Context, clientID int64, throttle bool) error {
	_, err := s.exec(ctx, `
		UPDATE clients
		SET flapping_count = flapping_count + 1,
			throttled = CASE WHEN ? = 1 THEN 1 ELSE throttled END
		WHERE id = ?
	`, boolToInt(throttle), clientID)
	return err
}

func (s *Store) CountAdminActiveClients(ctx context.Context, adminID int64) (int64, error) {
	var count int64
	err := s.queryRow(ctx, "SELECT COUNT(1) FROM clients WHERE admin_id = ? AND deleted_at IS NULL", adminID).Scan(&count)
	return count, err
}

func (s *Store) GetDashboardTotals(ctx context.Context, adminID int64) (totalUsers, onlineUsers, deletedClients, totalTraffic int64, err error) {
	if adminID > 0 {
		err = s.queryRow(ctx, `
			SELECT
				COALESCE(SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN deleted_at IS NULL AND online = 1 THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(traffic_used_bytes), 0)
			FROM clients
			WHERE admin_id = ?
		`, adminID).Scan(&totalUsers, &onlineUsers, &deletedClients, &totalTraffic)
		return
	}
	err = s.queryRow(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN deleted_at IS NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NULL AND online = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(traffic_used_bytes), 0)
		FROM clients
	`).Scan(&totalUsers, &onlineUsers, &deletedClients, &totalTraffic)
	return
}

func (s *Store) ListTopTrafficClients(ctx context.Context, adminID int64, limit int) ([]models.TopTrafficClient, error) {
	if limit <= 0 {
		limit = 5
	}
	var (
		rows *sql.Rows
		err  error
	)
	if adminID > 0 {
		rows, err = s.query(ctx, `
			SELECT
				id,
				email_or_name,
				upload_bytes,
				download_bytes,
				CASE WHEN (upload_bytes + download_bytes) > traffic_used_bytes THEN (upload_bytes + download_bytes) ELSE traffic_used_bytes END AS total_traffic,
				traffic_limit_bytes,
				online,
				enabled
			FROM clients
			WHERE deleted_at IS NULL
			  AND admin_id = ?
			  AND (upload_bytes + download_bytes > 0 OR traffic_used_bytes > 0)
			ORDER BY total_traffic DESC, id ASC
			LIMIT ?
		`, adminID, limit)
	} else {
		rows, err = s.query(ctx, `
			SELECT
				id,
				email_or_name,
				upload_bytes,
				download_bytes,
				CASE WHEN (upload_bytes + download_bytes) > traffic_used_bytes THEN (upload_bytes + download_bytes) ELSE traffic_used_bytes END AS total_traffic,
				traffic_limit_bytes,
				online,
				enabled
			FROM clients
			WHERE deleted_at IS NULL
			  AND (upload_bytes + download_bytes > 0 OR traffic_used_bytes > 0)
			ORDER BY total_traffic DESC, id ASC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.TopTrafficClient{}
	for rows.Next() {
		var (
			item      models.TopTrafficClient
			onlineInt int
			enableInt int
		)
		if err := rows.Scan(
			&item.ID,
			&item.EmailOrName,
			&item.UploadBytes,
			&item.DownloadBytes,
			&item.TotalTrafficBytes,
			&item.TrafficLimitBytes,
			&onlineInt,
			&enableInt,
		); err != nil {
			return nil, err
		}
		item.Online = onlineInt != 0
		item.Enabled = enableInt != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

const clientSelectQuery = `
	SELECT
		c.id, c.admin_id, a.username, c.inbound_id, i.tag, i.protocol,
		i.node_id, n.name, c.group_id, COALESCE(g.name, ''), COALESCE(g.color, ''), c.note,
		c.email_or_name, c.sub_token, c.config_enc,
		c.traffic_limit_bytes, c.traffic_used_bytes, c.upload_bytes, c.download_bytes,
		c.last_rx_bytes, c.last_tx_bytes,
		c.expiry_time, c.on_hold, c.on_hold_duration_sec, c.first_connected_at,
		c.max_devices, c.online, c.last_online_at, c.online_ips_json, c.last_handshake,
		c.flapping_count, c.throttled,
		c.enabled, c.deleted_at, c.created_at
	FROM clients c
	JOIN admins a ON a.id = c.admin_id
	JOIN inbounds i ON i.id = c.inbound_id
	JOIN nodes n ON n.id = i.node_id
	LEFT JOIN client_groups g ON g.id = c.group_id
`

func (s *Store) scanClient(scanner rowScanner) (*models.Client, error) {
	var c models.Client
	var groupID sql.NullInt64
	var expiryRaw, firstConnRaw, lastOnlineRaw, handshakeRaw, deletedRaw sql.NullString
	var onlineIPsRaw, createdRaw string
	var onHoldInt, onlineInt, throttledInt, enabledInt int
	err := scanner.Scan(
		&c.ID, &c.AdminID, &c.AdminUsername, &c.InboundID, &c.InboundTag, &c.InboundProtocol,
		&c.NodeID, &c.NodeName, &groupID, &c.GroupName, &c.GroupColor, &c.Note,
		&c.EmailOrName, &c.SubToken, &c.ConfigEnc,
		&c.TrafficLimitBytes, &c.TrafficUsedBytes, &c.UploadBytes, &c.DownloadBytes,
		&c.LastRxBytes, &c.LastTxBytes,
		&expiryRaw, &onHoldInt, &c.OnHoldDurationSec, &firstConnRaw,
		&c.MaxDevices, &onlineInt, &lastOnlineRaw, &onlineIPsRaw, &handshakeRaw,
		&c.FlappingCount, &throttledInt,
		&enabledInt, &deletedRaw, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan client: %w", err)
	}
	if groupID.Valid && groupID.Int64 > 0 {
		gid := groupID.Int64
		c.GroupID = &gid
	}
	c.OnHold = onHoldInt == 1
	c.Online = onlineInt == 1
	c.Throttled = throttledInt == 1
	c.Enabled = enabledInt == 1
	c.CreatedAt = parseSQLiteTime(createdRaw)
	c.OnlineIPs = unmarshalStringList(onlineIPsRaw)
	c.OnlineDeviceCount = len(c.OnlineIPs)
	if expiryRaw.Valid && expiryRaw.String != "" {
		t := parseSQLiteTime(expiryRaw.String)
		if !t.IsZero() {
			c.ExpiryTime = &t
		}
	}
	if firstConnRaw.Valid && firstConnRaw.String != "" {
		t := parseSQLiteTime(firstConnRaw.String)
		if !t.IsZero() {
			c.FirstConnectedAt = &t
		}
	}
	if lastOnlineRaw.Valid && lastOnlineRaw.String != "" {
		t := parseSQLiteTime(lastOnlineRaw.String)
		if !t.IsZero() {
			c.LastOnlineAt = &t
		}
	}
	if handshakeRaw.Valid && handshakeRaw.String != "" {
		t := parseSQLiteTime(handshakeRaw.String)
		if !t.IsZero() {
			c.LastHandshake = &t
		}
	}
	if deletedRaw.Valid && deletedRaw.String != "" {
		t := parseSQLiteTime(deletedRaw.String)
		if !t.IsZero() {
			c.DeletedAt = &t
		}
	}
	if c.ConfigEnc != "" {
		plain, decErr := s.enc.Decrypt(c.ConfigEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt client config: %w", decErr)
		}
		c.ConfigJSON = plain
	} else {
		c.ConfigJSON = "{}"
	}
	return &c, nil
}
