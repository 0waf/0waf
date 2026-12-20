package rulefeed

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Build-time defaults injected with:
//
//	-ldflags "-X github.com/0waf/0waf/internal/rulefeed.buildDefaultKeyID=v1 \
//	          -X github.com/0waf/0waf/internal/rulefeed.buildDefaultPublicKey=<hex-or-base64-or-PEM>"
//
// Public builds leave both values empty and no production key is committed.
// When no configured environment/config key overrides them, online feed
// verification fails closed with ErrPublicKeyUnavailable.
var (
	buildDefaultKeyID     = ""
	buildDefaultPublicKey = ""
)

// BuildDefaultPublicKey returns the optional build-time default key ID and
// encoded Ed25519 public key. Both are empty in public builds.
func BuildDefaultPublicKey() (keyID, spec string) {
	return buildDefaultKeyID, buildDefaultPublicKey
}

// BuildDefaultPublicKeyIsConfigured reports whether a build-time default key
// was injected. Public builds return false.
func BuildDefaultPublicKeyIsConfigured() bool {
	return buildDefaultPublicKey != ""
}

// ParsePublicKey parses an Ed25519 public key from one of:
//   - 64 hexadecimal characters (32 raw bytes)
//   - standard/raw/URL base64 of 32 raw bytes
//   - PKIX PEM public key (-----BEGIN PUBLIC KEY-----)
//
// Errors never echo the supplied key material.
func ParsePublicKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("feed public key is empty")
	}
	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("feed public key PEM block could not be decoded")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("feed public key is not a valid PKIX public key")
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("feed public key is not an Ed25519 public key")
		}
		return append(ed25519.PublicKey(nil), key...), nil
	}
	if len(trimmed) == ed25519.PublicKeySize*2 {
		if raw, err := hex.DecodeString(trimmed); err == nil {
			return ed25519.PublicKey(raw), nil
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		raw, err := encoding.DecodeString(trimmed)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf(
		"feed public key must be %d hex/base64 bytes or a PKIX PEM Ed25519 public key",
		ed25519.PublicKeySize,
	)
}
