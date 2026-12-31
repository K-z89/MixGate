package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"net/url"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"mixgate/internal/database"
)

const RequestIDHeader = "X-Request-ID"

const ctxRequestIDKey contextKey = "request_id"

func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxRequestIDKey).(string)
	return v
}

func validRequestID(v string) bool {
	if len(v) < 8 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func newRequestID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "req-unavailable"
	}
	return hex.EncodeToString(buf)
}

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get(RequestIDHeader))
		if !validRequestID(id) {
			id = newRequestID()
		}
		w.Header().Set(RequestIDHeader, id)
		ctx := context.WithValue(r.Context(), ctxRequestIDKey, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type trackingWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (tw *trackingWriter) WriteHeader(code int) {
	if tw.wroteHeader {
		return
	}
	tw.status = code
	tw.wroteHeader = true
	tw.ResponseWriter.Header().Del("Server")
	tw.ResponseWriter.Header().Del("X-Powered-By")
	tw.ResponseWriter.WriteHeader(code)
}

func (tw *trackingWriter) Write(data []byte) (int, error) {
	if !tw.wroteHeader {
		tw.WriteHeader(http.StatusOK)
	}
	return tw.ResponseWriter.Write(data)
}

func (tw *trackingWriter) Unwrap() http.ResponseWriter {
	return tw.ResponseWriter
}

func (tw *trackingWriter) Flush() {
	if !tw.wroteHeader {
		tw.WriteHeader(http.StatusOK)
	}
	if flusher, ok := tw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &trackingWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if rec := recover(); rec != nil {
				id := RequestIDFromContext(r.Context())
				if id == "" {
					id = w.Header().Get(RequestIDHeader)
				}
				log.Printf("panic recovered request_id=%s method=%s path=%s error=%v\n%s", id, r.Method, RedactPath(r.URL), rec, string(debug.Stack()))
				if !tw.wroteHeader {
					tw.Header().Set("Content-Type", "application/json")
					tw.WriteHeader(http.StatusInternalServerError)
					_, _ = tw.Write([]byte(`{"error":"internal server error","request_id":"` + id + `"}` + "\n"))
				}
			}
		}()
		next.ServeHTTP(tw, r)
	})
}

var sensitiveHeaderNames = map[string]bool{
	"authorization":           true,
	"cookie":                  true,
	"set-cookie":              true,
	"x-api-key":               true,
	"x-webhook-signature":     true,
	"x-mixgate-signature":     true,
	"x-mixgate-signature-256": true,
	"proxy-authorization":     true,
	"x-csrf-token":            true,
	"x-step-up-token":         true,
	"x-backup-passphrase":     true,
	"x-mixgate-step-up":       true,
}

func RedactHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for name, values := range h {
		if sensitiveHeaderNames[strings.ToLower(name)] {
			out[name] = []string{"[REDACTED]"}
			continue
		}
		copied := make([]string, len(values))
		copy(copied, values)
		out[name] = copied
	}
	return out
}

func redactSensitivePath(path string) string {
	if path == "" {
		return path
	}
	segments := strings.Split(path, "/")
	knownFirst := map[string]bool{"api": true, "sub": true, "assets": true, "static": true, "health": true, "healthz": true, "favicon.ico": true, "robots.txt": true}
	first := 0
	if len(segments) > 0 && segments[0] == "" {
		first = 1
	}
	if first < len(segments) && segments[first] != "" && !knownFirst[strings.ToLower(segments[first])] {
		segments[first] = "[REDACTED]"
	}
	for i := 0; i < len(segments); i++ {
		lower := strings.ToLower(segments[i])
		if lower == "sub" && i+1 < len(segments) && segments[i+1] != "" {
			segments[i+1] = "[REDACTED]"
			i++
			continue
		}
    if (lower == "bootstrap" || lower == "enroll") && i+1 < len(segments) && segments[i+1] != "" && segments[i+1] != "node" && segments[i+1] != "mixel" { segments[i+1] = "[REDACTED]"; i++; continue }
    if (lower == "bootstrap" || lower == "enroll") && i+2 < len(segments) && (segments[i+1] == "node" || segments[i+1] == "mixel") && segments[i+2] != "" {
			segments[i+2] = "[REDACTED]"
			i += 2
			continue
		}
		if (strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "signature") || lower == "key" || lower == "auth") && i+1 < len(segments) && segments[i+1] != "" {
			segments[i+1] = "[REDACTED]"
			i++
		}
	}
	return strings.Join(segments, "/")
}

func RedactPath(u *url.URL) string {
	if u == nil {
		return ""
	}
	path := redactSensitivePath(u.Path)
	if u.RawQuery == "" {
		return path
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "key") || strings.Contains(lower, "password") || strings.Contains(lower, "signature") || strings.Contains(lower, "auth") {
			parts = append(parts, url.QueryEscape(k)+"=[REDACTED]")
			continue
		}
		for _, v := range q[k] {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return path + "?" + strings.Join(parts, "&")
}

func AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		tw := &trackingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(tw, r)
		redacted := RedactHeaders(r.Header)
		log.Printf("http request_id=%s method=%s path=%s status=%d duration_ms=%d remote=%s authorization=%s cookie=%s x_api_key=%s x_webhook_signature=%s",
			RequestIDFromContext(r.Context()),
			r.Method,
			RedactPath(r.URL),
			tw.status,
			time.Since(start).Milliseconds(),
			r.RemoteAddr,
			redacted.Get("Authorization"),
			redacted.Get("Cookie"),
			redacted.Get("X-Api-Key"),
			redacted.Get("X-Webhook-Signature"),
		)
	})
}

func ParseCORSAllowlist(raw string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		origin := normalizeOrigin(part)
		if origin == "" || seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	return out
}

func normalizeOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	if u.Path != "" && u.Path != "/" {
		return ""
	}
	return scheme + "://" + strings.ToLower(u.Host)
}

var corsAllowedRequestHeaders = map[string]string{
	"authorization": "Authorization",
	"content-type":  "Content-Type",
	"x-csrf-token":  "X-CSRF-Token",
	"x-api-key":     "X-API-Key",
	"x-request-id":  "X-Request-ID",
}

func CORS(configured []string, store *database.Store, next http.Handler) http.Handler {
	base := ParseCORSAllowlist(strings.Join(configured, ","))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		normalized := normalizeOrigin(origin)
		if normalized == "" {
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if originHost := strings.TrimPrefix(strings.TrimPrefix(normalized, "https://"), "http://"); strings.EqualFold(originHost, r.Host) {
			next.ServeHTTP(w, r)
			return
		}
		allowed := false
		for _, entry := range base {
			if entry == normalized {
				allowed = true
				break
			}
		}
		if !allowed && store != nil {
			for _, entry := range ParseCORSAllowlist(store.GetSettingOrDefault(r.Context(), "cors_allowed_origins", "")) {
				if entry == normalized {
					allowed = true
					break
				}
			}
		}
		isPreflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
		if !allowed {
			if isPreflight {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", normalized)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Add("Vary", "Origin")
		if isPreflight {
			method := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
			default:
				writeJSONError(w, http.StatusForbidden, "method not allowed")
				return
			}
			allowHeaders := []string{}
			for _, h := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
				if canonical, ok := corsAllowedRequestHeaders[strings.ToLower(strings.TrimSpace(h))]; ok {
					allowHeaders = append(allowHeaders, canonical)
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
			if len(allowHeaders) > 0 {
				w.Header().Set("Access-Control-Allow-Headers", strings.Join(allowHeaders, ", "))
			}
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
