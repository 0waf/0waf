// Package auth implements single-admin password hashing, session tokens, and
// CSRF token derivation for the control plane.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	MaxPasswordBytes = 1024

	minSaltBytes = 8
	maxSaltBytes = 64
	minKeyBytes  = 16
	maxKeyBytes  = 64

	maxMemoryKiB   = 1 << 20 // 1 GiB ceiling for configured hashes
	maxTimeCost    = 100
	maxParallelism = 16
)

var (
	// ErrInvalidPasswordHash reports a malformed or unsupported Argon2id PHC
	// string.
	ErrInvalidPasswordHash = errors.New("invalid Argon2id password hash")
	// ErrPasswordTooLong reports a password that exceeds MaxPasswordBytes.
	ErrPasswordTooLong = errors.New("password exceeds maximum length")
)

// Params controls Argon2id password hashing. Memory is in KiB.
type Params struct {
	Memory     uint32
	Time       uint32
	Threads    uint8
	SaltLength uint32
	KeyLength  uint32
}

// DefaultParams returns the startup bootstrap Argon2id parameters.
func DefaultParams() Params {
	return Params{
		Memory:     64 * 1024,
		Time:       3,
		Threads:    2,
		SaltLength: 16,
		KeyLength:  32,
	}
}

// PasswordHash is a parsed Argon2id PHC string.
type PasswordHash struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	Salt    []byte
	Key     []byte
}

// String encodes the hash as an Argon2id PHC string.
func (h PasswordHash) String() string {
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.Memory,
		h.Time,
		h.Threads,
		base64.RawStdEncoding.EncodeToString(h.Salt),
		base64.RawStdEncoding.EncodeToString(h.Key),
	)
}

// ParsePasswordHash parses and validates an Argon2id PHC string. Parameters
// are bounded so a malformed configuration cannot cause unbounded allocation.
func ParsePasswordHash(encoded string) (PasswordHash, error) {
	if encoded == "" || len(encoded) > 1024 {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return PasswordHash{}, ErrInvalidPasswordHash
	}

	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	var (
		memory     uint64
		timeCost   uint64
		parallel   uint64
		seenMemory bool
		seenTime   bool
		seenPar    bool
	)
	for _, item := range paramParts {
		name, value, ok := strings.Cut(item, "=")
		if !ok {
			return PasswordHash{}, ErrInvalidPasswordHash
		}
		parsed, ok := parseDecimal(value)
		if !ok {
			return PasswordHash{}, ErrInvalidPasswordHash
		}
		switch name {
		case "m":
			if seenMemory {
				return PasswordHash{}, ErrInvalidPasswordHash
			}
			seenMemory = true
			memory = parsed
		case "t":
			if seenTime {
				return PasswordHash{}, ErrInvalidPasswordHash
			}
			seenTime = true
			timeCost = parsed
		case "p":
			if seenPar {
				return PasswordHash{}, ErrInvalidPasswordHash
			}
			seenPar = true
			parallel = parsed
		default:
			return PasswordHash{}, ErrInvalidPasswordHash
		}
	}
	if !seenMemory || !seenTime || !seenPar {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	if !validateArgon2CostBounds(memory, timeCost, parallel) {
		return PasswordHash{}, ErrInvalidPasswordHash
	}

	salt, err := decodeHashPart(parts[4])
	if err != nil {
		return PasswordHash{}, ErrInvalidPasswordHash
	}
	key, err := decodeHashPart(parts[5])
	if err != nil || !validateKeyMaterialLengths(len(salt), len(key)) {
		return PasswordHash{}, ErrInvalidPasswordHash
	}

	return PasswordHash{
		Memory:  uint32(memory),
		Time:    uint32(timeCost),
		Threads: uint8(parallel),
		Salt:    salt,
		Key:     key,
	}, nil
}

// validateArgon2CostBounds checks the memory/time/parallelism ceilings shared
// by hash generation and PHC parsing.
func validateArgon2CostBounds(memory, timeCost, parallel uint64) bool {
	return memory >= 1 && memory <= maxMemoryKiB &&
		timeCost >= 1 && timeCost <= maxTimeCost &&
		parallel >= 1 && parallel <= maxParallelism
}

// validateKeyMaterialLengths checks salt and derived-key lengths.
func validateKeyMaterialLengths(saltLen, keyLen int) bool {
	return saltLen >= minSaltBytes && saltLen <= maxSaltBytes &&
		keyLen >= minKeyBytes && keyLen <= maxKeyBytes
}

// ValidatePasswordHash checks that encoded is a supported Argon2id PHC string.
func ValidatePasswordHash(encoded string) error {
	_, err := ParsePasswordHash(encoded)
	return err
}

// HashPassword hashes password with Argon2id and returns an Argon2id PHC
// string.
func HashPassword(password string, params Params) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if !validateArgon2CostBounds(
		uint64(params.Memory), uint64(params.Time), uint64(params.Threads),
	) || !validateKeyMaterialLengths(int(params.SaltLength), int(params.KeyLength)) {
		return "", errors.New("invalid Argon2id parameters")
	}

	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey(
		[]byte(password),
		salt,
		params.Time,
		params.Memory,
		params.Threads,
		params.KeyLength,
	)
	return PasswordHash{
		Memory:  params.Memory,
		Time:    params.Time,
		Threads: params.Threads,
		Salt:    salt,
		Key:     key,
	}.String(), nil
}

// VerifyPassword verifies password against an Argon2id PHC string in constant
// time with respect to the derived key comparison.
func VerifyPassword(encoded, password string) (bool, error) {
	parsed, err := ParsePasswordHash(encoded)
	if err != nil {
		return false, err
	}
	if len(password) > MaxPasswordBytes {
		return false, nil
	}
	derived := argon2.IDKey(
		[]byte(password),
		parsed.Salt,
		parsed.Time,
		parsed.Memory,
		parsed.Threads,
		uint32(len(parsed.Key)),
	)
	return subtle.ConstantTimeCompare(derived, parsed.Key) == 1, nil
}

func parseDecimal(value string) (uint64, bool) {
	if value == "" {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func decodeHashPart(value string) ([]byte, error) {
	if value == "" {
		return nil, ErrInvalidPasswordHash
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.StdEncoding.DecodeString(value)
}
