package api

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// handleExportAuditLogs exports audit logs as CSV or JSON (superadmin only).
// CSV cells are formula-injection guarded.
func (s *Server) handleExportAuditLogs(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeError(w, http.StatusBadRequest, "format must be csv or json")
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = v
	}
	if limit > 200 {
		limit = 200
	}
	logs, total, err := s.store.SearchAuditLogs(r.Context(), r.URL.Query().Get("search"), limit, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to export audit logs")
		return
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	if format == "json" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"mixgate-audit-%s.json\"", stamp))
		writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "total": total, "exported": len(logs)})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"mixgate-audit-%s.csv\"", stamp))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "created_at", "admin", "action", "target_type", "target_id", "ip_address", "details_json"})
	for _, l := range logs {
		_ = cw.Write([]string{
			strconv.FormatInt(l.ID, 10), l.CreatedAt.UTC().Format(time.RFC3339),
			csvSafe(l.AdminName), csvSafe(l.Action), csvSafe(l.TargetType),
			csvSafe(l.TargetID), csvSafe(l.IPAddress), csvSafe(l.DetailsJSON),
		})
	}
	cw.Flush()
}

func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}
