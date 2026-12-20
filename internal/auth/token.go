package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const (
	SessionTokenBytes = 32
	csrfDomain        = "wafd-admin-csrf-v1"
)

// NewSessionToken returns a random 256-bit session token and its SHA-256 hex
// hash. Only the hash is persisted.
func NewSessionToken() (token string, tokenHash string, err error) {
	var raw [SessionTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw[:])
	return token, HashSessionToken(token), nil
}

// HashSessionToken returns the SHA-256 hex digest of a raw session token.
func HashSessionToken(token string) string {
	return hashToken(token)
}

// HashAPIToken returns the SHA-256 hex digest of a raw API token.
func HashAPIToken(token string) string {
	return hashToken(token)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CSRFToken derives the per-session CSRF token from the raw session token.
// The raw session token is never stored; the derived CSRF token is returned
// to authenticated clients and compared in constant time on writes.
func CSRFToken(sessionToken string) string {
	mac := hmac.New(sha256.New, []byte(sessionToken))
	_, _ = mac.Write([]byte(csrfDomain))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ConstantTimeEqual compares two strings by their SHA-256 digests in constant
// time so differing lengths do not short-circuit.
func ConstantTimeEqual(a, b string) bool {
	sumA := sha256.Sum256([]byte(a))
	sumB := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(sumA[:], sumB[:]) == 1
}
