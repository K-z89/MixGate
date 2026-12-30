package publicapi

import (
	"net/http"
	"strconv"
)

func paginateList[T any](w http.ResponseWriter, r *http.Request, items []T) ([]T, map[string]any, bool) {
	q := r.URL.Query()
	rawLimit := q.Get("limit")
	rawOffset := q.Get("offset")
	if rawLimit == "" && rawOffset == "" {
		return items, nil, true
	}
	limit := 100
	offset := 0
	if rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > 1000 {
			writeError(w, http.StatusBadRequest, "invalid_query", "limit must be between 1 and 1000")
			return nil, nil, false
		}
		limit = v
	}
	if rawOffset != "" {
		v, err := strconv.Atoi(rawOffset)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid_query", "offset must be 0 or positive")
			return nil, nil, false
		}
		offset = v
	}
	total := len(items)
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Limit", strconv.Itoa(limit))
	w.Header().Set("X-Offset", strconv.Itoa(offset))
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := items[offset:end]
	if page == nil {
		page = []T{}
	}
	return page, map[string]any{"total": total, "limit": limit, "offset": offset}, true
}

func mergePagination(payload map[string]any, meta map[string]any) map[string]any {
	for k, v := range meta {
		payload[k] = v
	}
	return payload
}
