package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

type loginVerifierGate struct {
	active    atomic.Int32
	maxActive atomic.Int32
	calls     atomic.Int32
	entered   chan struct{}
	release   chan struct{}
}

func newLoginVerifierGate() *loginVerifierGate {
	return &loginVerifierGate{
		entered: make(chan struct{}, 64),
		release: make(chan struct{}),
	}
}

func (g *loginVerifierGate) verifier(correctPassword string) passwordVerifier {
	return func(_ string, password string) (bool, error) {
		g.calls.Add(1)
		current := g.active.Add(1)
		for {
			previous := g.maxActive.Load()
			if current <= previous || g.maxActive.CompareAndSwap(previous, current) {
				break
			}
		}
		if g.entered != nil {
			select {
			case g.entered <- struct{}{}:
			default:
			}
		}
		if g.release != nil {
			select {
			case <-g.release:
			case <-time.After(5 * time.Second):
			}
		}
		g.active.Add(-1)
		return password == correctPassword, nil
	}
}

func newLoginConcurrencyEnv(
	t *testing.T,
	options AuthOptions,
	verifier passwordVerifier,
) *API {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	clock := &authTestClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	base := t.TempDir()
	api := NewAPIWithOptions(st, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		Now:  clock.Now,
		Auth: options,
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                &fakeDeployer{},
		},
	})
	api.auth.verifyPassword = verifier
	return api
}

type loginCallResult struct {
	status int
	header http.Header
	body   string
}

func performLoginCall(api *API, remoteAddr, username, password string) loginCallResult {
	requestBody := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(requestBody))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return loginCallResult{
		status: rec.Code,
		header: rec.Header().Clone(),
		body:   rec.Body.String(),
	}
}

func waitForVerifierEntries(t *testing.T, gate *loginVerifierGate, want int) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for i := 0; i < want; i++ {
		select {
		case <-gate.entered:
		case <-deadline:
			t.Fatalf("timed out waiting for verifier entry %d/%d", i+1, want)
		}
	}
}

func TestLoginKDFGlobalConcurrencyLimit(t *testing.T) {
	t.Parallel()

	gate := newLoginVerifierGate()
	api := newLoginConcurrencyEnv(t, AuthOptions{
		Enabled:                    true,
		AdminUsername:              "admin",
		PasswordHash:               testArgonHash(t, "correct-password"),
		SessionTTL:                 time.Hour,
		MaxFailedAttempts:          10,
		LockoutDuration:            5 * time.Minute,
		MaxConcurrentKDF:           2,
		MaxConcurrentKDFPerClient:  10,
		MaxConcurrentKDFPerAccount: 10,
	}, gate.verifier("correct-password"))

	results := make(chan loginCallResult, 6)
	for i := 0; i < 6; i++ {
		i := i
		go func() {
			results <- performLoginCall(
				api,
				fmt.Sprintf("198.51.100.%d:1234", i+10),
				fmt.Sprintf("unknown-%d", i),
				"wrong-password",
			)
		}()
	}

	waitForVerifierEntries(t, gate, 2)
	for i := 0; i < 4; i++ {
		select {
		case result := <-results:
			if result.status != http.StatusServiceUnavailable {
				t.Fatalf("overloaded login status = %d, want 503, body = %s", result.status, result.body)
			}
			if result.header.Get("Retry-After") != "1" {
				t.Fatalf("overloaded login Retry-After = %q, want 1", result.header.Get("Retry-After"))
			}
			if !strings.Contains(result.header.Get("Content-Type"), "application/problem+json") {
				t.Fatalf("overloaded login Content-Type = %q", result.header.Get("Content-Type"))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("overloaded login did not fail fast while KDF slots were full")
		}
	}
	if got := gate.calls.Load(); got != 2 {
		t.Fatalf("KDF calls while full = %d, want 2", got)
	}

	close(gate.release)
	for i := 0; i < 2; i++ {
		select {
		case result := <-results:
			if result.status != http.StatusUnauthorized {
				t.Fatalf("admitted login status = %d, want 401, body = %s", result.status, result.body)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admitted login did not finish after release")
		}
	}
	if got := gate.maxActive.Load(); got != 2 {
		t.Fatalf("max concurrent KDF = %d, want 2", got)
	}
	if got := gate.active.Load(); got != 0 {
		t.Fatalf("active KDF after completion = %d, want 0", got)
	}
}

func TestDefaultLoginKDFLimiterBounds(t *testing.T) {
	t.Parallel()

	limiter := newLoginKDFLimiter(0, 0, 0)
	if limiter.maxGlobal != defaultMaxConcurrentKDF ||
		limiter.maxPerClient != defaultMaxConcurrentKDFPerClient ||
		limiter.maxPerAccount != defaultMaxConcurrentKDFPerAccount {
		t.Fatalf("default limiter bounds = %+v", limiter)
	}
	first, ok := limiter.tryAcquire("client-a", "account-a")
	if !ok {
		t.Fatal("first default limiter acquisition was rejected")
	}
	if _, ok := limiter.tryAcquire("client-a", "account-b"); ok {
		t.Fatal("default per-client bound was not enforced")
	}
	if _, ok := limiter.tryAcquire("client-b", "account-a"); ok {
		t.Fatal("default per-account bound was not enforced")
	}
	second, ok := limiter.tryAcquire("client-b", "account-b")
	if !ok {
		t.Fatal("second global limiter acquisition was rejected")
	}
	if _, ok := limiter.tryAcquire("client-c", "account-c"); ok {
		t.Fatal("default global bound was not enforced")
	}
	first.release()
	first.release()
	second.release()
	third, ok := limiter.tryAcquire("client-c", "account-c")
	if !ok {
		t.Fatal("limiter slot was not released")
	}
	third.release()
}

func TestLoginKDFPerClientAndPerAccountLimits(t *testing.T) {
	t.Parallel()

	t.Run("per client", func(t *testing.T) {
		t.Parallel()

		gate := newLoginVerifierGate()
		api := newLoginConcurrencyEnv(t, AuthOptions{
			Enabled:                    true,
			AdminUsername:              "admin",
			PasswordHash:               testArgonHash(t, "correct-password"),
			SessionTTL:                 time.Hour,
			MaxFailedAttempts:          10,
			LockoutDuration:            time.Minute,
			MaxConcurrentKDF:           4,
			MaxConcurrentKDFPerClient:  1,
			MaxConcurrentKDFPerAccount: 4,
		}, gate.verifier("correct-password"))

		first := make(chan loginCallResult, 1)
		go func() {
			first <- performLoginCall(api, "203.0.113.50:1000", "user-a", "wrong-password")
		}()
		waitForVerifierEntries(t, gate, 1)

		second := performLoginCall(api, "203.0.113.50:2000", "user-b", "wrong-password")
		if second.status != http.StatusServiceUnavailable {
			t.Fatalf("same-client concurrent login status = %d, want 503", second.status)
		}
		if got := gate.calls.Load(); got != 1 {
			t.Fatalf("KDF calls with per-client limit = %d, want 1", got)
		}
		close(gate.release)
		select {
		case result := <-first:
			if result.status != http.StatusUnauthorized {
				t.Fatalf("first login status = %d, want 401", result.status)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("first login did not finish")
		}
	})

	t.Run("per account", func(t *testing.T) {
		t.Parallel()

		gate := newLoginVerifierGate()
		api := newLoginConcurrencyEnv(t, AuthOptions{
			Enabled:                    true,
			AdminUsername:              "admin",
			PasswordHash:               testArgonHash(t, "correct-password"),
			SessionTTL:                 time.Hour,
			MaxFailedAttempts:          10,
			LockoutDuration:            time.Minute,
			MaxConcurrentKDF:           4,
			MaxConcurrentKDFPerClient:  4,
			MaxConcurrentKDFPerAccount: 1,
		}, gate.verifier("correct-password"))

		first := make(chan loginCallResult, 1)
		go func() {
			first <- performLoginCall(api, "203.0.113.51:1000", "admin", "wrong-password")
		}()
		waitForVerifierEntries(t, gate, 1)

		second := performLoginCall(api, "203.0.113.52:1000", "admin", "wrong-password")
		if second.status != http.StatusServiceUnavailable {
			t.Fatalf("same-account concurrent login status = %d, want 503", second.status)
		}
		if got := gate.calls.Load(); got != 1 {
			t.Fatalf("KDF calls with per-account limit = %d, want 1", got)
		}
		close(gate.release)
		select {
		case result := <-first:
			if result.status != http.StatusUnauthorized {
				t.Fatalf("first login status = %d, want 401", result.status)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("first login did not finish")
		}
	})
}

func TestLoginBurstCannotBypassFailureBudgetOrLockout(t *testing.T) {
	t.Parallel()

	gate := newLoginVerifierGate()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	clock := &authTestClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	base := t.TempDir()
	api := NewAPIWithOptions(st, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		Now: clock.Now,
		Auth: AuthOptions{
			Enabled:                    true,
			AdminUsername:              "admin",
			PasswordHash:               testArgonHash(t, "correct-password"),
			SessionTTL:                 time.Hour,
			MaxFailedAttempts:          3,
			LockoutDuration:            5 * time.Minute,
			MaxConcurrentKDF:           16,
			MaxConcurrentKDFPerClient:  16,
			MaxConcurrentKDFPerAccount: 16,
		},
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                &fakeDeployer{},
		},
	})
	api.auth.verifyPassword = gate.verifier("correct-password")

	const burstSize = 10
	results := make(chan loginCallResult, burstSize)
	for i := 0; i < burstSize; i++ {
		go func() {
			results <- performLoginCall(api, "203.0.113.60:1000", "admin", "wrong-password")
		}()
	}

	waitForVerifierEntries(t, gate, 3)
	rejected := 0
	for rejected < burstSize-3 {
		select {
		case result := <-results:
			if result.status != http.StatusTooManyRequests {
				t.Fatalf("over-budget burst login status = %d, want 429, body = %s", result.status, result.body)
			}
			if result.header.Get("Retry-After") == "" {
				t.Fatal("over-budget burst login response is missing Retry-After")
			}
			rejected++
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d/%d over-budget login requests failed fast", rejected, burstSize-3)
		}
	}
	if got := gate.calls.Load(); got != 3 {
		t.Fatalf("KDF calls during burst = %d, want 3 (failure budget)", got)
	}

	close(gate.release)
	for i := 0; i < 3; i++ {
		select {
		case result := <-results:
			if result.status != http.StatusUnauthorized {
				t.Fatalf("admitted burst login status = %d, want 401, body = %s", result.status, result.body)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admitted burst login did not finish after release")
		}
	}

	lockedUntil, locked, err := st.LoginLockStatus(t.Context(), "203.0.113.60", clock.Now())
	if err != nil {
		t.Fatalf("LoginLockStatus: %v", err)
	}
	if !locked || !lockedUntil.Equal(clock.Now().Add(5*time.Minute)) {
		t.Fatalf("burst lock status = locked %v until %s", locked, lockedUntil)
	}

	lockedResult := performLoginCall(api, "203.0.113.60:2000", "admin", "correct-password")
	if lockedResult.status != http.StatusTooManyRequests {
		t.Fatalf("login while locked status = %d, want 429, body = %s", lockedResult.status, lockedResult.body)
	}
	if lockedResult.header.Get("Retry-After") == "" {
		t.Fatal("login while locked is missing Retry-After")
	}
	if got := gate.calls.Load(); got != 3 {
		t.Fatalf("locked login executed KDF: calls = %d, want 3", got)
	}

	clock.Advance(5 * time.Minute)
	success := performLoginCall(api, "203.0.113.60:3000", "admin", "correct-password")
	if success.status != http.StatusOK {
		t.Fatalf("login after lockout expiry status = %d, want 200, body = %s", success.status, success.body)
	}
	if !strings.Contains(success.header.Get("Set-Cookie"), sessionCookieName+"=") {
		t.Fatalf("successful login Set-Cookie = %q", success.header.Get("Set-Cookie"))
	}
	if got := gate.calls.Load(); got != 4 {
		t.Fatalf("KDF calls after lockout expiry = %d, want 4", got)
	}
}

func TestLoginUnknownUserStillRunsDummyKDF(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	api := newLoginConcurrencyEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "correct-password"),
		SessionTTL:        time.Hour,
		MaxFailedAttempts: 5,
		LockoutDuration:   time.Minute,
	}, func(_, _ string) (bool, error) {
		calls.Add(1)
		return false, nil
	})

	result := performLoginCall(api, "203.0.113.70:1000", "unknown-user", "correct-password")
	if result.status != http.StatusUnauthorized {
		t.Fatalf("unknown user login status = %d, want 401, body = %s", result.status, result.body)
	}
	if calls.Load() != 1 {
		t.Fatalf("unknown user KDF calls = %d, want 1 dummy verification", calls.Load())
	}
	if strings.Contains(result.body, "correct-password") {
		t.Fatal("login error body reflected the password")
	}
}

func TestLoginSuccessRemovesInitialPasswordFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "initial-admin-password")
	if err := os.WriteFile(passwordFile, []byte("bootstrap-password-test-only\n"), 0o600); err != nil {
		t.Fatalf("write initial password file: %v", err)
	}
	api := newLoginConcurrencyEnv(t, AuthOptions{
		Enabled:             true,
		AdminUsername:       "admin",
		PasswordHash:        testArgonHash(t, "correct-password"),
		SessionTTL:          time.Hour,
		MaxFailedAttempts:   5,
		LockoutDuration:     time.Minute,
		InitialPasswordFile: passwordFile,
	}, func(_, password string) (bool, error) {
		return password == "correct-password", nil
	})

	failed := performLoginCall(api, "203.0.113.80:1000", "admin", "wrong-password")
	if failed.status != http.StatusUnauthorized {
		t.Fatalf("failed login status = %d, want 401", failed.status)
	}
	if _, err := os.Lstat(passwordFile); err != nil {
		t.Fatalf("initial password file removed by failed login: %v", err)
	}

	success := performLoginCall(api, "203.0.113.80:2000", "admin", "correct-password")
	if success.status != http.StatusOK {
		t.Fatalf("successful login status = %d, want 200, body = %s", success.status, success.body)
	}
	if _, err := os.Lstat(passwordFile); !os.IsNotExist(err) {
		t.Fatalf("initial password file after first login: err = %v, want not exist", err)
	}
}

func TestLoginRemovalIgnoresSymlinkInitialPasswordPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "keep-me")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "initial-admin-password")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink initial password path: %v", err)
	}
	api := newLoginConcurrencyEnv(t, AuthOptions{
		Enabled:             true,
		AdminUsername:       "admin",
		PasswordHash:        testArgonHash(t, "correct-password"),
		SessionTTL:          time.Hour,
		MaxFailedAttempts:   5,
		LockoutDuration:     time.Minute,
		InitialPasswordFile: link,
	}, func(_, password string) (bool, error) {
		return password == "correct-password", nil
	})
	success := performLoginCall(api, "203.0.113.81:1000", "admin", "correct-password")
	if success.status != http.StatusOK {
		t.Fatalf("successful login status = %d, want 200", success.status)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("symlink was removed: %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep\n" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}
