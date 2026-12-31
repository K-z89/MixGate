package middleware

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

type contextKey string

const (
	ctxRouteAdminKey contextKey = "route_admin"
	ctxAuthAdminKey  contextKey = "auth_admin"
	ctxAuthClaimsKey contextKey = "auth_claims"
	ctxBasePathKey   contextKey = "base_path"
	ctxBearerAuthKey contextKey = "bearer_auth"
)

func RouteAdminFromContext(ctx context.Context) (*models.Admin, bool) {
	v, ok := ctx.Value(ctxRouteAdminKey).(*models.Admin)
	return v, ok && v != nil
}

func AuthAdminFromContext(ctx context.Context) (*models.Admin, bool) {
	v, ok := ctx.Value(ctxAuthAdminKey).(*models.Admin)
	return v, ok && v != nil
}

func AuthClaimsFromContext(ctx context.Context) (*auth.Claims, bool) {
	v, ok := ctx.Value(ctxAuthClaimsKey).(*auth.Claims)
	return v, ok && v != nil
}

func BasePathFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxBasePathKey).(string)
	return v
}

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Del("Server")
		w.Header().Del("X-Powered-By")
		next.ServeHTTP(w, r)
	})
}

func StrictDomainLock(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store != nil && strings.EqualFold(store.GetSettingOrDefault(r.Context(), "strict_domain_lock", "false"), "true") {
			panelDomain := strings.ToLower(strings.TrimSpace(store.GetSettingOrDefault(r.Context(), "panel_domain", "")))
			if panelDomain != "" {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if h, _, err := net.SplitHostPort(reqHost); err == nil {
					reqHost = h
				}
				if reqHost != panelDomain {
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func DynamicPathRouter(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.Path
		if r.Method == http.MethodPost && rawPath == "/api/enroll" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && rawPath == "/api/version" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && (strings.HasPrefix(rawPath, "/api/bootstrap/node/") || strings.HasPrefix(rawPath, "/api/bootstrap/mixel/")) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(rawPath, "/api/federation/") || rawPath == "/api/federation" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(rawPath, "/api/v1/") || rawPath == "/api/v1" || (r.Method == http.MethodGet && rawPath == "/api/openapi.json") {
			next.ServeHTTP(w, r)
			return
		}
		if rawPath == "" || rawPath == "/" {
			http.NotFound(w, r)
			return
		}

		trimmed := strings.TrimPrefix(rawPath, "/")
		segment, rest, hasSlash := strings.Cut(trimmed, "/")
		if segment == "" {
			http.NotFound(w, r)
			return
		}

		customPath := "/" + segment
		routeAdmin, err := store.GetAdminByCustomPath(r.Context(), customPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		rewritten := "/"
		if hasSlash && rest != "" {
			rewritten = "/" + rest
		}

		reqCopy := r.Clone(r.Context())
		reqCopy.URL.Path = rewritten
		reqCopy.URL.RawPath = ""
		ctx := context.WithValue(reqCopy.Context(), ctxRouteAdminKey, routeAdmin)
		ctx = context.WithValue(ctx, ctxBasePathKey, customPath)
		next.ServeHTTP(w, reqCopy.WithContext(ctx))
	})
}

func RequireAuth(store *database.Store, authMgr *auth.Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawToken := ""
		usedBearer := false
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
			cand := strings.TrimSpace(authz[7:])
			if cand != "" && !strings.HasPrefix(cand, "mgapi_") {
				rawToken = cand
				usedBearer = true
			}
		}
		if rawToken == "" {
			cookie, err := r.Cookie(auth.SessionCookieName)
			if err != nil || strings.TrimSpace(cookie.Value) == "" {
				writeJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			rawToken = cookie.Value
		}

		claims, err := authMgr.VerifyToken(rawToken)
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}

		revoked, revErr := authMgr.IsRevoked(r.Context(), claims)
		if revErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to verify session")
			return
		}
		if !revoked && store != nil && !authMgr.HasRevocationChecker() {
			issuedAt := time.Time{}
			if claims.IssuedAt != nil {
				issuedAt = claims.IssuedAt.Time
			}
			revoked, revErr = store.IsTokenRevoked(r.Context(), claims.ID, claims.AdminID, issuedAt)
			if revErr != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to verify session")
				return
			}
			if revoked {
				expiresAt := time.Now().UTC().Add(24 * time.Hour)
				if claims.ExpiresAt != nil {
					expiresAt = claims.ExpiresAt.Time
				}
				authMgr.MarkTokenRevoked(claims.ID, expiresAt)
			}
		}
		if revoked {
			writeJSONError(w, http.StatusUnauthorized, "session has been revoked")
			return
		}

		basePath := BasePathFromContext(r.Context())
		if basePath != "" && claims.CustomPath != basePath {
			writeJSONError(w, http.StatusForbidden, "session path mismatch")
			return
		}

		admin, err := store.GetAdminByID(r.Context(), claims.AdminID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeJSONError(w, http.StatusUnauthorized, "account no longer exists")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "failed to load account")
			return
		}

		expectedVersion := admin.TokenVersion
		if expectedVersion <= 0 {
			expectedVersion = 1
		}
		if claims.TokenVersion != expectedVersion {
			writeJSONError(w, http.StatusUnauthorized, "session has been invalidated")
			return
		}

		if admin.Role != models.RoleSuperAdmin && admin.Role != models.RoleReseller {
			writeJSONError(w, http.StatusForbidden, "account role is not recognized")
			return
		}
		if !admin.Enabled {
			writeJSONError(w, http.StatusForbidden, "account is disabled")
			return
		}

		if admin.ExpiresAt != nil && time.Now().UTC().After(*admin.ExpiresAt) {
			writeJSONError(w, http.StatusForbidden, "account has expired")
			return
		}

		if admin.Role != models.RoleSuperAdmin && store.GetSettingOrDefault(r.Context(), "panel_enabled", "true") == "false" {
			writeJSONError(w, http.StatusServiceUnavailable, "panel is temporarily disabled by super admin")
			return
		}

		ctx := context.WithValue(r.Context(), ctxAuthAdminKey, admin)
		ctx = context.WithValue(ctx, ctxAuthClaimsKey, claims)
		if usedBearer {
			ctx = context.WithValue(ctx, ctxBearerAuthKey, true)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if v, _ := r.Context().Value(ctxBearerAuthKey).(bool); v {
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(auth.CSRFCookieName)
		if err != nil || cookie.Value == "" {
			writeJSONError(w, http.StatusForbidden, "missing csrf cookie")
			return
		}
		headerVal := r.Header.Get(auth.CSRFHeaderName)
		if headerVal == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(headerVal)) != 1 {
			writeJSONError(w, http.StatusForbidden, "invalid csrf token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin, ok := AuthAdminFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if admin.Role != models.RoleSuperAdmin {
			writeJSONError(w, http.StatusForbidden, "super admin privileges required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequirePermission(check func(models.AdminPermissions) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admin, ok := AuthAdminFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if admin.Role == models.RoleSuperAdmin || (admin.Role == models.RoleReseller && check != nil && check(admin.Permissions)) {
			next.ServeHTTP(w, r)
			return
		}
		writeJSONError(w, http.StatusForbidden, "insufficient permissions")
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.status = code
	sr.wroteHeader = true
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(data []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(data)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (sr *statusRecorder) Flush() {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	if flusher, ok := sr.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func AuditMutations(store *database.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		var adminID *int64
		if admin, ok := AuthAdminFromContext(r.Context()); ok {
			id := admin.ID
			adminID = &id
		} else if routeAdmin, ok := RouteAdminFromContext(r.Context()); ok {
			id := routeAdmin.ID
			adminID = &id
		}

		if store == nil {
			return
		}
		redactedPath := RedactPath(r.URL)
		_ = store.InsertAuditLog(
			r.Context(),
			adminID,
			r.Method+" "+redactedPath,
			"http_api",
			redactedPath,
			auth.ClientIP(r),
			map[string]any{
				"method": r.Method,
				"path":   redactedPath,
				"status": rec.status,
			},
		)
	})
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": msg,
	})
}
