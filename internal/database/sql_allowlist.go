package database

import "strings"

var clientSortOrderClauses = map[string]string{
	"":             " ORDER BY c.created_at ASC, c.id ASC",
	"newest":       " ORDER BY c.created_at DESC, c.id DESC",
	"created_desc": " ORDER BY c.created_at DESC, c.id DESC",
	"id_desc":      " ORDER BY c.created_at DESC, c.id DESC",
	"name_asc":     " ORDER BY LOWER(c.email_or_name) ASC, c.id ASC",
	"name_desc":    " ORDER BY LOWER(c.email_or_name) DESC, c.id DESC",
	"traffic_desc": " ORDER BY c.traffic_used_bytes DESC, c.id ASC",
}

func clientSortOrderClause(sort string) (string, bool) {
	clause, ok := clientSortOrderClauses[strings.ToLower(strings.TrimSpace(sort))]
	if !ok {
		return clientSortOrderClauses[""], false
	}
	return clause, true
}

func escapeLikePattern(raw string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(raw)
}
