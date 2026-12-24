package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

const (
	sessionCookieName    = "wafd_admin_session"
	maxLoginRequestBytes = 8 << 10
	maxSessionTokenBytes = 256
	maxLoginFieldBytes   = 1024
	loginStoreTimeout    = 5 * time.Second

	localActor     = "local"
	anonymousActor = "anonymous"
)

// AuthOptions configures single-admin session authentication for the control
// API. Enabled false keeps the historical unauthenticated local behavior.
type AuthOptions struct {
	Enabled           bool
	AdminUsername     string
	PasswordHash      string
	SessionTTL        time.Duration
	CookieSecure      bool
	MaxFailedAttempts int
	LockoutDuration   time.Duration
	// InitialPasswordFile, when set by the container entrypoint, is removed
	// after the first successful login so the one-time plaintext bootstrap
	// password is not retained for the lifetime of the volume.
	InitialPasswordFile string
	// MaxConcurrentKDF bounds concurrent Argon2id verifications globally.
	// Zero or negative values use the bounded default.
	MaxConcurrentKDF int
	// MaxConcurrentKDFPerClient bounds concurrent Argon2id verifications for
	// one client key (usually the peer IP).
	MaxConcurrentKDFPerClient int
	// MaxConcurrentKDFPerAccount bounds concurrent Argon2id verifications for
	// one submitted account name.
	MaxConcurrentKDFPerAccount int
}

type authRuntime struct {
	enabled             bool
	available           bool
	adminUsername       string
	passwordHash        string
	sessionTTL          time.Duration
	cookieSecure        bool
	maxFailedAttempts   int
	lockoutDuration     time.Duration
	initialPasswordFile string
	kdfLimiter          *loginKDFLimiter
	verifyPassword      passwordVerifier
}

type authContext struct {
	Session   store.AdminSession
	CSRFToken string
	APIKey    bool
}

type authDecision uint8

const (
	authNotApplicable authDecision = iota
	authAllowed
	authRejected
)

func newAuthRuntime(options AuthOptions) authRuntime {
	runtime := authRuntime{
		enabled:             options.Enabled,
		available:           true,
		adminUsername:       options.AdminUsername,
		passwordHash:        options.PasswordHash,
		sessionTTL:          options.SessionTTL,
		cookieSecure:        options.CookieSecure,
		maxFailedAttempts:   options.MaxFailedAttempts,
		lockoutDuration:     options.LockoutDuration,
		initialPasswordFile: options.InitialPasswordFile,
		kdfLimiter: newLoginKDFLimiter(
			options.MaxConcurrentKDF,
			options.MaxConcurrentKDFPerClient,
			options.MaxConcurrentKDFPerAccount,
		),
		verifyPassword: auth.VerifyPassword,
	}
	if !runtime.enabled {
		return runtime
	}
	if runtime.adminUsername == "" {
		runtime.adminUsername = auth.DefaultAdminUsername
	}
	if runtime.sessionTTL <= 0 {
		runtime.sessionTTL = auth.DefaultSessionTTL
	}
	if runtime.maxFailedAttempts <= 0 {
		runtime.maxFailedAttempts = auth.DefaultMaxFailedAttempts
	}
	if runtime.lockoutDuration <= 0 {
		runtime.lockoutDuration = auth.DefaultLockout
	}
	if runtime.passwordHash == "" || auth.ValidatePasswordHash(runtime.passwordHash) != nil {
		runtime.available = false
	}
	return runtime
}

func (a *API) enforcePublicRoute(
	w http.ResponseWriter,
	r *http.Request,
) (*http.Request, authDecision) {
	// Logout is idempotent: resolve a session when present so the handler can
	// enforce CSRF and revoke it, but do not require one.
	if r.URL.Path == "/api/v1/auth/logout" && a.auth.enabled {
		session, ok, err := a.resolveSession(r)
		if err != nil {
			a.logger.Error("resolve session for logout", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法校验会话")
			return r, authRejected
		}
		if ok {
			r = r.WithContext(contextWithAuth(r, session))
		}
	}
	return r, authAllowed
}

// enforceCertificateAPIKey applies the external certificate API key gate.
// required is true for PATCH requests, which never fall back to a session.
func (a *API) enforceCertificateAPIKey(
	w http.ResponseWriter,
	r *http.Request,
	required bool,
) (*http.Request, authDecision) {
	values := r.Header.Values(certificateAPIKeyHeader)
	if len(values) == 0 {
		if required {
			a.writeProblem(w, r, http.StatusUnauthorized, "API Key 无效")
			return r, authRejected
		}
		return r, authNotApplicable
	}
	meta := requestMetaFrom(r.Context())
	now := a.now()
	allowed, retryAfter := a.certKeys.allow(meta.ClientIP, now)
	if !allowed {
		setRetryAfter(w.Header(), retryAfter)
		a.writeProblem(w, r, http.StatusTooManyRequests, "API Key 验证失败次数过多，请稍后重试")
		return r, authRejected
	}
	present, valid, err := a.verifyCertificateAPIKey(r)
	if err != nil {
		a.logger.Error("verify certificate API key", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法校验 API Key")
		return r, authRejected
	}
	if valid {
		a.certKeys.recordSuccess(meta.ClientIP)
		r = r.WithContext(contextWithAuth(r, authContext{
			Session: store.AdminSession{Actor: certificateAPIKeyActor},
			APIKey:  true,
		}))
		return r, authAllowed
	}
	if required || present {
		locked, lockDuration := a.certKeys.recordFailure(meta.ClientIP, now)
		if locked {
			a.logger.Warn(
				"certificate API key verification locked out after repeated failures",
				"client_ip", meta.ClientIP,
				"lockout_seconds", int(lockDuration/time.Second),
			)
			setRetryAfter(w.Header(), lockDuration)
			a.writeProblem(w, r, http.StatusTooManyRequests, "API Key 验证失败次数过多，请稍后重试")
			return r, authRejected
		}
		a.writeProblem(w, r, http.StatusUnauthorized, "API Key 无效")
		return r, authRejected
	}
	return r, authNotApplicable
}

func setRetryAfter(header http.Header, duration time.Duration) {
	seconds := int((duration + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	header.Set("Retry-After", strconv.Itoa(seconds))
}

func (a *API) enforceAdminSession(
	w http.ResponseWriter,
	r *http.Request,
) (*http.Request, authDecision) {
	session, ok, err := a.resolveSession(r)
	if err != nil {
		a.logger.Error("resolve admin session", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法校验会话")
		return r, authRejected
	}
	if !ok {
		a.writeProblem(w, r, http.StatusUnauthorized, "需要登录认证")
		return r, authRejected
	}
	if isStateChanging(r.Method) && !csrfMatches(r, session.CSRFToken) {
		a.writeProblem(w, r, http.StatusForbidden, "CSRF 令牌缺失或无效")
		return r, authRejected
	}
	return r.WithContext(contextWithAuth(r, session)), authAllowed
}

// enforceAuth applies session/CSRF authentication and the external certificate
// API key gate to /api/v1 requests. It returns the possibly updated request
// with the authenticated session attached to its context.
func (a *API) enforceAuth(w http.ResponseWriter, r *http.Request) (*http.Request, authDecision) {
	if !isAPIPath(r.URL.Path) {
		return r, authAllowed
	}
	route, ok := findRoute(r.URL.Path)
	if !ok {
		if !a.auth.enabled {
			return r, authAllowed
		}
		return a.enforceAdminSession(w, r)
	}
	switch route.authFor(r.Method) {
	case routeAuthPublic:
		return a.enforcePublicRoute(w, r)
	case routeAuthCertificateOptionalAPIKey:
		r, decision := a.enforceCertificateAPIKey(w, r, false)
		if decision != authNotApplicable {
			return r, decision
		}
	case routeAuthCertificateRequiredAPIKey:
		return a.enforceCertificateAPIKey(w, r, true)
	}
	if !a.auth.enabled {
		return r, authAllowed
	}
	return a.enforceAdminSession(w, r)
}

func contextWithAuth(r *http.Request, session authContext) context.Context {
	return context.WithValue(r.Context(), authContextKey{}, session)
}

func (a *API) resolveSession(r *http.Request) (authContext, bool, error) {
	if !a.auth.enabled {
		return authContext{}, false, nil
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" || len(cookie.Value) > maxSessionTokenBytes {
		return authContext{}, false, nil
	}
	tokenHash := auth.HashSessionToken(cookie.Value)
	now := a.now()
	session, err := a.store.GetActiveAdminSession(r.Context(), tokenHash, now)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrSessionInvalid) {
		return authContext{}, false, nil
	}
	if err != nil {
		return authContext{}, false, err
	}
	if session.Actor == "" || session.Actor != a.auth.adminUsername {
		return authContext{}, false, nil
	}
	if now.Sub(session.LastSeenAt) >= time.Minute || now.Before(session.LastSeenAt) {
		if err := a.store.TouchAdminSession(r.Context(), tokenHash, now); err != nil {
			a.logger.Warn("touch admin session", "error", err)
		}
	}
	return authContext{
		Session:   session,
		CSRFToken: auth.CSRFToken(cookie.Value),
	}, true, nil
}

func csrfMatches(r *http.Request, expected string) bool {
	provided := r.Header.Get(csrfHeaderName)
	return provided != "" && auth.ConstantTimeEqual(provided, expected)
}

func (a *API) setSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		MaxAge:   int(a.auth.sessionTTL / time.Second),
		HttpOnly: true,
		Secure:   a.auth.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *API) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.auth.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type sessionResponse struct {
	AuthEnabled   bool   `json:"auth_enabled"`
	Authenticated bool   `json:"authenticated"`
	Actor         string `json:"actor,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	CSRFToken     string `json:"csrf_token,omitempty"`
}

type csrfResponse struct {
	CSRFToken string `json:"csrf_token"`
}

func (a *API) recordLoginFailure(
	r *http.Request,
	actor string,
	errorCode string,
	detail map[string]any,
) {
	a.recordRateLimitedAuthAudit(
		r,
		actor,
		"auth.login",
		"session",
		store.AuditResultFailure,
		errorCode,
		detail,
	)
}

func (a *API) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !a.auth.enabled {
		a.recordLoginFailure(r, localActor, "authentication_disabled", nil)
		a.writeProblem(w, r, http.StatusForbidden, "认证已禁用")
		return
	}
	if !a.auth.available {
		a.recordLoginFailure(r, anonymousActor, "auth_unavailable", nil)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "认证服务不可用")
		return
	}

	var input loginRequest
	ok, errorCode := a.decodeLoginJSON(w, r, &input)
	if !ok {
		a.recordLoginFailure(r, anonymousActor, errorCode, nil)
		return
	}

	clientKey := a.loginClientKey(r)
	accountKey := loginAccountKey(input.Username)
	permit, acquired := a.auth.kdfLimiter.tryAcquire(clientKey, accountKey)
	if !acquired {
		w.Header().Set("Retry-After", "1")
		a.recordLoginFailure(
			r,
			anonymousActor,
			"rate_limited",
			map[string]any{"reason": "kdf_concurrency_limit"},
		)
		a.writeProblem(
			w,
			r,
			http.StatusServiceUnavailable,
			"登录验证并发已达上限，请稍后重试",
		)
		return
	}
	defer permit.release()

	now := a.now()
	state, reserveErr := a.store.ReserveLoginAttempt(
		r.Context(),
		clientKey,
		now,
		a.auth.maxFailedAttempts,
		a.auth.lockoutDuration,
	)
	if reserveErr != nil {
		a.writeLoginReservationError(w, r, state, reserveErr, now)
		return
	}

	finalized := false
	defer func() {
		if finalized {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), loginStoreTimeout)
		defer cancel()
		if err := a.store.CancelLoginAttempt(ctx, clientKey, now); err != nil {
			a.logger.Error("cancel login attempt reservation", "error", err)
		}
	}()

	// Always run the Argon2id verification even when the username is wrong so
	// timing does not distinguish unknown usernames from bad passwords.
	passwordOK, verifyErr := a.auth.verifyPassword(a.auth.passwordHash, input.Password)
	permit.release()
	usernameOK := auth.ConstantTimeEqual(input.Username, a.auth.adminUsername)
	if verifyErr != nil {
		a.logger.Error("verify configured admin password hash", "error", verifyErr)
		a.recordLoginFailure(r, anonymousActor, "auth_unavailable", nil)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "认证服务不可用")
		return
	}
	if !usernameOK || !passwordOK || input.Username == "" || input.Password == "" {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), loginStoreTimeout)
		state, recordErr := a.store.FinalizeLoginFailure(
			ctx,
			clientKey,
			now,
			a.auth.maxFailedAttempts,
			a.auth.lockoutDuration,
		)
		cancel()
		if recordErr == nil {
			finalized = true
		}
		if recordErr != nil {
			a.logger.Error("record login failure", "error", recordErr)
		}
		detail := map[string]any{}
		if recordErr == nil && !state.LockedUntil.IsZero() {
			detail["locked"] = true
			a.logger.Warn(
				"admin login locked after repeated failures",
				"client_ip", clientKey,
				"locked_until", state.LockedUntil.UTC().Format(time.RFC3339),
			)
		}
		a.recordLoginFailure(r, anonymousActor, "invalid_credentials", detail)
		a.writeProblem(w, r, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), loginStoreTimeout)
	resetErr := a.store.FinalizeLoginSuccess(ctx, clientKey)
	cancel()
	if resetErr == nil {
		finalized = true
	} else {
		a.logger.Warn("reset login failures after success", "error", resetErr)
	}
	a.createSession(w, r, now)
}

// writeLoginReservationError writes the fast rejection response for a locked
// client or a fully reserved failure budget.
func (a *API) writeLoginReservationError(
	w http.ResponseWriter,
	r *http.Request,
	state store.LoginFailureState,
	err error,
	now time.Time,
) {
	switch {
	case errors.Is(err, store.ErrLoginLocked):
		retryAfter := loginRetryAfterSeconds(state.LockedUntil, now)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		a.recordLoginFailure(
			r,
			anonymousActor,
			"locked_out",
			map[string]any{"retry_after_seconds": retryAfter},
		)
		a.writeProblem(w, r, http.StatusTooManyRequests, "登录失败次数过多，请稍后重试")
	case errors.Is(err, store.ErrLoginBusy):
		w.Header().Set("Retry-After", "1")
		a.recordLoginFailure(
			r,
			anonymousActor,
			"rate_limited",
			map[string]any{"reason": "failure_budget_reserved"},
		)
		a.writeProblem(w, r, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后重试")
	default:
		a.logger.Error("reserve login attempt", "error", err)
		a.recordLoginFailure(r, anonymousActor, "internal_error", nil)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法校验登录状态")
	}
}

func loginRetryAfterSeconds(lockedUntil, now time.Time) int {
	retryAfter := int((lockedUntil.Sub(now) + time.Second - 1) / time.Second)
	if retryAfter < 1 {
		retryAfter = 1
	}
	return retryAfter
}

// createSession creates a session for the admin and writes the success
// response, or writes an error response if the session cannot be created.
func (a *API) createSession(
	w http.ResponseWriter,
	r *http.Request,
	now time.Time,
) {
	token, tokenHash, err := auth.NewSessionToken()
	if err != nil {
		a.logger.Error("generate admin session token", "error", err)
		a.recordLoginFailure(r, anonymousActor, "internal_error", nil)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法创建会话")
		return
	}
	expiresAt := now.Add(a.auth.sessionTTL)
	if err := a.store.CreateAdminSession(
		r.Context(),
		tokenHash,
		a.auth.adminUsername,
		now,
		expiresAt,
	); err != nil {
		a.logger.Error("create admin session", "error", err)
		a.recordLoginFailure(r, a.auth.adminUsername, "internal_error", nil)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法创建会话")
		return
	}
	a.removeInitialPasswordFile()

	csrfToken := auth.CSRFToken(token)
	a.setSessionCookie(w, token, expiresAt)
	a.recordAuthAudit(
		r,
		a.auth.adminUsername,
		"auth.login",
		"session",
		store.AuditResultSuccess,
		"",
		nil,
	)
	a.writeJSON(w, http.StatusOK, sessionResponse{
		AuthEnabled:   true,
		Authenticated: true,
		Actor:         a.auth.adminUsername,
		ExpiresAt:     expiresAt.UTC().Format(time.RFC3339Nano),
		CSRFToken:     csrfToken,
	})
}

// removeInitialPasswordFile deletes the one-time plaintext bootstrap password
// after the first successful login. The file is created by the container
// entrypoint as root-only and lives in a directory owned by the control user,
// so removal does not require reading its contents.
func (a *API) removeInitialPasswordFile() {
	path := a.auth.initialPasswordFile
	if path == "" {
		return
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		a.logger.Warn("inspect initial admin password file", "error", err)
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		a.logger.Warn(
			"initial admin password path is not a regular file; leaving it in place",
			"path", path,
		)
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.logger.Warn("remove initial admin password file", "error", err, "path", path)
	}
}

func (a *API) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if !a.auth.enabled {
		a.clearSessionCookie(w)
		a.recordRateLimitedAuthAudit(
			r,
			localActor,
			"auth.logout",
			"session",
			store.AuditResultSuccess,
			"",
			map[string]any{"revoked": false},
		)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	session, ok := authContextFrom(r)
	if !ok {
		a.clearSessionCookie(w)
		a.recordRateLimitedAuthAudit(
			r,
			anonymousActor,
			"auth.logout",
			"session",
			store.AuditResultSuccess,
			"",
			map[string]any{"revoked": false},
		)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !csrfMatches(r, session.CSRFToken) {
		a.recordAuthAudit(
			r,
			session.Session.Actor,
			"auth.logout",
			"session",
			store.AuditResultFailure,
			"csrf_invalid",
			nil,
		)
		a.writeProblem(w, r, http.StatusForbidden, "CSRF 令牌缺失或无效")
		return
	}

	if _, err := a.store.RevokeAdminSession(r.Context(), session.Session.TokenHash, a.now()); err != nil {
		a.logger.Error("revoke admin session", "error", err)
		a.recordAuthAudit(
			r,
			session.Session.Actor,
			"auth.logout",
			"session",
			store.AuditResultFailure,
			"internal_error",
			nil,
		)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法注销会话")
		return
	}
	a.clearSessionCookie(w)
	a.recordAuthAudit(
		r,
		session.Session.Actor,
		"auth.logout",
		"session",
		store.AuditResultSuccess,
		"",
		map[string]any{"revoked": true},
	)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	if !a.auth.enabled {
		a.writeJSON(w, http.StatusOK, sessionResponse{
			AuthEnabled:   false,
			Authenticated: false,
		})
		return
	}
	session, ok, err := a.resolveSession(r)
	if err != nil {
		a.logger.Error("resolve admin session", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法校验会话")
		return
	}
	if !ok {
		a.writeJSON(w, http.StatusOK, sessionResponse{
			AuthEnabled:   true,
			Authenticated: false,
		})
		return
	}
	a.writeJSON(w, http.StatusOK, sessionResponse{
		AuthEnabled:   true,
		Authenticated: true,
		Actor:         session.Session.Actor,
		ExpiresAt:     session.Session.ExpiresAt.UTC().Format(time.RFC3339Nano),
		CSRFToken:     session.CSRFToken,
	})
}

func (a *API) handleAuthCSRF(w http.ResponseWriter, r *http.Request) {
	if !a.auth.enabled {
		a.writeProblem(w, r, http.StatusUnauthorized, "需要登录认证：认证已禁用")
		return
	}
	session, ok, err := a.resolveSession(r)
	if err != nil {
		a.logger.Error("resolve admin session", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法校验会话")
		return
	}
	if !ok {
		a.writeProblem(w, r, http.StatusUnauthorized, "需要登录认证")
		return
	}
	a.writeJSON(w, http.StatusOK, csrfResponse{CSRFToken: session.CSRFToken})
}

func (a *API) decodeLoginJSON(
	w http.ResponseWriter,
	r *http.Request,
	input *loginRequest,
) (bool, string) {
	data, failure := readBoundedJSONBody(w, r, maxLoginRequestBytes)
	if failure != nil {
		a.writeProblem(w, r, failure.status, failure.detail)
		switch failure.status {
		case http.StatusUnsupportedMediaType:
			return false, "unsupported_media_type"
		case http.StatusRequestEntityTooLarge:
			return false, "request_too_large"
		default:
			return false, "invalid_request"
		}
	}
	if !a.decodeStrictJSON(w, r, data, input) {
		return false, "invalid_request"
	}
	if len(input.Username) > maxLoginFieldBytes || len(input.Password) > maxLoginFieldBytes {
		a.writeProblem(w, r, http.StatusBadRequest, "用户名或密码超过最大长度")
		return false, "invalid_request"
	}
	return true, ""
}

func (a *API) loginClientKey(r *http.Request) string {
	key := requestMetaFrom(r.Context()).ClientIP
	if key == "" {
		key = "unknown"
	}
	if len(key) > 128 {
		key = key[:128]
	}
	return key
}

type authStatusResponse struct {
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
}

func (a *API) authStatus() authStatusResponse {
	if !a.auth.enabled {
		return authStatusResponse{
			Enabled:   false,
			Available: true,
			Status:    statusDisabled,
			Detail:    "authentication is disabled; the control API is local and unauthenticated",
		}
	}
	if !a.auth.available {
		return authStatusResponse{
			Enabled:   true,
			Available: false,
			Status:    statusUnavailable,
			Detail:    "authentication is enabled but the configured password hash is unavailable",
		}
	}
	return authStatusResponse{
		Enabled:   true,
		Available: true,
		Status:    statusEnabled,
		Detail:    "single-admin session, cookie, and CSRF protection are enabled",
	}
}
