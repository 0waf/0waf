package auth

import (
	"encoding/base64"
	"testing"
)

func TestNewSessionToken(t *testing.T) {
	t.Parallel()

	token, hash, err := NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("session token is not raw URL base64: %v", err)
	}
	if len(raw) != SessionTokenBytes {
		t.Fatalf("session token bytes = %d, want %d", len(raw), SessionTokenBytes)
	}
	if len(hash) != 64 || hash != HashSessionToken(token) {
		t.Fatalf("session token hash = %q", hash)
	}
	if hash == token {
		t.Fatal("session token hash equals the raw token")
	}

	other, otherHash, err := NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken second: %v", err)
	}
	if other == token || otherHash == hash {
		t.Fatal("NewSessionToken generated a duplicate token")
	}
}

func TestCSRFTokenDerivation(t *testing.T) {
	t.Parallel()

	first := CSRFToken("session-token-a")
	if first == "" || first == "session-token-a" {
		t.Fatalf("unexpected CSRF token %q", first)
	}
	if again := CSRFToken("session-token-a"); again != first {
		t.Fatalf("CSRF derivation is not deterministic: %q != %q", again, first)
	}
	if other := CSRFToken("session-token-b"); other == first {
		t.Fatal("different sessions produced the same CSRF token")
	}
}

func TestConstantTimeEqual(t *testing.T) {
	t.Parallel()

	if !ConstantTimeEqual("admin", "admin") {
		t.Fatal("ConstantTimeEqual rejected equal strings")
	}
	if ConstantTimeEqual("admin", "admins") {
		t.Fatal("ConstantTimeEqual accepted different lengths")
	}
	if ConstantTimeEqual("admin", "Admin") {
		t.Fatal("ConstantTimeEqual accepted different case")
	}
	if ConstantTimeEqual("", "admin") {
		t.Fatal("ConstantTimeEqual accepted empty vs non-empty")
	}
}
