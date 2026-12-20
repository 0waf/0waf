// Package certificate implements strict PEM validation, AES-256-GCM private
// key encryption, and safe on-disk materialization for control-plane
// certificates.
package certificate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MasterKeyBytes is the required decoded master key length.
	MasterKeyBytes = 32
	// MasterKeyFileMaxBytes bounds how much data is read from a key file.
	MasterKeyFileMaxBytes = 4096
	// MasterKeyVersion identifies the encryption scheme stored with each row.
	MasterKeyVersion = "aes-256-gcm-v1"

	masterKeyHexLength = 64
	gcmNonceBytes      = 12
)

var (
	// ErrMasterKeyUnavailable reports that no valid master key is configured.
	ErrMasterKeyUnavailable = errors.New("certificate master key is not configured")
	// ErrInvalidMasterKey reports a malformed key file or encoding.
	ErrInvalidMasterKey = errors.New("invalid certificate master key")
)

// MasterKey is a 32-byte AES-256 key loaded from an operator-provided file.
// The raw key bytes are never formatted or logged.
type MasterKey struct {
	raw         [MasterKeyBytes]byte
	fingerprint string
}

// NewMasterKey wraps exactly 32 raw key bytes.
func NewMasterKey(raw []byte) (*MasterKey, error) {
	if len(raw) != MasterKeyBytes {
		return nil, fmt.Errorf(
			"%w: decoded key is %d bytes, want %d",
			ErrInvalidMasterKey,
			len(raw),
			MasterKeyBytes,
		)
	}
	sum := sha256.Sum256(raw)
	key := &MasterKey{fingerprint: hex.EncodeToString(sum[:])}
	copy(key.raw[:], raw)
	return key, nil
}

// ParseMasterKey parses a 32-byte key encoded as either:
//   - 64 hexadecimal characters (lowercase or uppercase), or
//   - standard RFC 4648 base64 with padding (44 characters) or without
//     padding (43 characters).
//
// Leading and trailing ASCII whitespace (for example a trailing newline in a
// key file) is ignored. Any other encoding, whitespace, or decoded length is
// rejected. URL-safe base64 is not accepted.
func ParseMasterKey(data []byte) (*MasterKey, error) {
	text := strings.Trim(string(data), " \t\r\n")
	if text == "" {
		return nil, fmt.Errorf("%w: key is empty", ErrInvalidMasterKey)
	}
	if strings.ContainsAny(text, " \t\r\n") {
		return nil, fmt.Errorf("%w: key must be a single line with no internal whitespace", ErrInvalidMasterKey)
	}

	var decoded []byte
	var err error
	if len(text) == masterKeyHexLength {
		decoded, err = hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("%w: 64-character key is not valid hexadecimal", ErrInvalidMasterKey)
		}
	} else {
		if strings.ContainsAny(text, "-_") {
			return nil, fmt.Errorf("%w: URL-safe base64 is not accepted; use standard base64 or 64 hex characters", ErrInvalidMasterKey)
		}
		if strings.HasSuffix(text, "=") {
			decoded, err = base64.StdEncoding.DecodeString(text)
		} else {
			decoded, err = base64.RawStdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: key must be 64 hex characters or standard base64 of %d bytes", ErrInvalidMasterKey, MasterKeyBytes)
		}
	}
	return NewMasterKey(decoded)
}

// LoadMasterKeyFile reads and validates a master key file. The path must be
// absolute and clean. The target must be a regular, non-symlink file with
// permissions exactly 0400 or 0600 (no group, other, or execute bits).
func LoadMasterKeyFile(path string) (*MasterKey, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: key file path is empty", ErrInvalidMasterKey)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: key file path must be absolute", ErrInvalidMasterKey)
	}
	if filepath.Clean(path) != path || path == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: key file path must be clean and non-root", ErrInvalidMasterKey)
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect key file: %v", ErrInvalidMasterKey, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: key file must not be a symbolic link", ErrInvalidMasterKey)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file must be a regular file", ErrInvalidMasterKey)
	}
	if err := checkMasterKeyFileMode(info.Mode().Perm()); err != nil {
		return nil, err
	}
	if info.Size() <= 0 || info.Size() > MasterKeyFileMaxBytes {
		return nil, fmt.Errorf(
			"%w: key file must contain between 1 and %d bytes",
			ErrInvalidMasterKey,
			MasterKeyFileMaxBytes,
		)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open key file: %v", ErrInvalidMasterKey, err)
	}
	defer file.Close()

	openInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: inspect opened key file: %v", ErrInvalidMasterKey, err)
	}
	if !os.SameFile(info, openInfo) || !openInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file changed while being opened", ErrInvalidMasterKey)
	}
	if err := checkMasterKeyFileMode(openInfo.Mode().Perm()); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(file, MasterKeyFileMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read key file: %v", ErrInvalidMasterKey, err)
	}
	if len(data) > MasterKeyFileMaxBytes {
		return nil, fmt.Errorf(
			"%w: key file exceeds %d bytes",
			ErrInvalidMasterKey,
			MasterKeyFileMaxBytes,
		)
	}
	return ParseMasterKey(data)
}

func checkMasterKeyFileMode(perm os.FileMode) error {
	if perm != 0o400 && perm != 0o600 {
		return fmt.Errorf(
			"%w: key file permissions must be 0400 or 0600 (got %04o)",
			ErrInvalidMasterKey,
			perm,
		)
	}
	return nil
}

// Fingerprint returns the lowercase SHA-256 hex fingerprint of the key. The
// fingerprint is safe to store as metadata and never reveals the key.
func (k *MasterKey) Fingerprint() string {
	if k == nil {
		return ""
	}
	return k.fingerprint
}

// Version returns the encryption scheme identifier stored with ciphertexts.
func (k *MasterKey) Version() string {
	return MasterKeyVersion
}

// DeriveKey derives a domain-separated 32-byte AES-256 key from the master
// key using HKDF-SHA256. The label identifies the purpose (for example rule
// feed token encryption) so ciphertexts encrypted with different purposes do
// not share the same key. The derived key is returned as a MasterKey and never
// exposes the underlying bytes.
func (k *MasterKey) DeriveKey(label string) (*MasterKey, error) {
	if k == nil {
		return nil, ErrMasterKeyUnavailable
	}
	if label == "" {
		return nil, errors.New("key derivation label is required")
	}
	derived, err := hkdf.Key(sha256.New, k.raw[:], nil, label, MasterKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return NewMasterKey(derived)
}

func (k *MasterKey) newGCM() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.raw[:])
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}

// Encrypt seals plaintext with AES-256-GCM using a fresh random 96-bit nonce.
// It returns the ciphertext (including the GCM authentication tag) and nonce.
func (k *MasterKey) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	if k == nil {
		return nil, nil, ErrMasterKeyUnavailable
	}
	gcm, err := k.newGCM()
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// Decrypt opens an AES-256-GCM ciphertext produced by Encrypt.
func (k *MasterKey) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrMasterKeyUnavailable
	}
	gcm, err := k.newGCM()
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid encryption nonce length")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decrypt certificate private key")
	}
	return plaintext, nil
}

// String prevents accidental logging of key material via fmt.
func (k *MasterKey) String() string {
	if k == nil {
		return "<nil>"
	}
	return "[REDACTED]"
}

// GoString prevents accidental logging of key material via %#v.
func (k *MasterKey) GoString() string {
	return k.String()
}
