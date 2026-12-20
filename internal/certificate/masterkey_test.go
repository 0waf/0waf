package certificate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testMasterKeyBytes() []byte {
	raw := make([]byte, MasterKeyBytes)
	for index := range raw {
		raw[index] = byte(index + 1)
	}
	return raw
}

func TestParseMasterKeyEncodings(t *testing.T) {
	t.Parallel()

	raw := testMasterKeyBytes()
	hexLower := hex.EncodeToString(raw)
	hexUpper := strings.ToUpper(hexLower)
	base64Padded := base64.StdEncoding.EncodeToString(raw)
	base64Raw := base64.RawStdEncoding.EncodeToString(raw)
	wantFingerprintBytes := sha256.Sum256(raw)
	wantFingerprint := hex.EncodeToString(wantFingerprintBytes[:])

	for _, test := range []struct {
		name string
		text string
	}{
		{name: "lowercase hex", text: hexLower},
		{name: "uppercase hex", text: hexUpper},
		{name: "hex with newline", text: hexLower + "\n"},
		{name: "padded base64", text: base64Padded},
		{name: "unpadded base64", text: base64Raw},
		{name: "base64 with whitespace", text: "  " + base64Padded + "\r\n"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			key, err := ParseMasterKey([]byte(test.text))
			if err != nil {
				t.Fatalf("ParseMasterKey: %v", err)
			}
			if key.Fingerprint() != wantFingerprint {
				t.Fatalf("fingerprint = %q, want %q", key.Fingerprint(), wantFingerprint)
			}
			if key.Version() != MasterKeyVersion {
				t.Fatalf("version = %q", key.Version())
			}
			if key.String() != "[REDACTED]" || key.GoString() != "[REDACTED]" {
				t.Fatalf("key formatting leaked: %q / %q", key.String(), key.GoString())
			}
		})
	}
}

func TestParseMasterKeyRejectsInvalidEncodings(t *testing.T) {
	t.Parallel()

	raw := testMasterKeyBytes()
	short := raw[:31]
	long := append(append([]byte{}, raw...), 0x00)
	wrapped := base64.StdEncoding.EncodeToString(raw)
	wrapped = wrapped[:20] + "\n" + wrapped[20:]
	urlSafe := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))

	invalid := []string{
		"",
		"   \n",
		"abc",
		strings.Repeat("g", 64),
		hex.EncodeToString(short),
		hex.EncodeToString(long),
		base64.StdEncoding.EncodeToString(short),
		base64.StdEncoding.EncodeToString(long),
		urlSafe,
		wrapped,
		"not base64 !!!",
		hex.EncodeToString(raw) + " \n " + hex.EncodeToString(raw),
	}
	for index, text := range invalid {
		text := text
		t.Run("case_"+string(rune('a'+index)), func(t *testing.T) {
			t.Parallel()
			if _, err := ParseMasterKey([]byte(text)); !errors.Is(err, ErrInvalidMasterKey) {
				t.Fatalf("ParseMasterKey(%q) error = %v, want ErrInvalidMasterKey", text, err)
			}
		})
	}
}

func TestMasterKeyEncryptDecrypt(t *testing.T) {
	t.Parallel()

	key, err := NewMasterKey(testMasterKeyBytes())
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	plaintext := []byte("-----BEGIN PRIVATE KEY-----\nsecret-key-material\n-----END PRIVATE KEY-----\n")

	ciphertext, nonce, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(nonce) != gcmNonceBytes {
		t.Fatalf("nonce length = %d, want %d", len(nonce), gcmNonceBytes)
	}
	if bytes.Contains(ciphertext, []byte("secret-key-material")) {
		t.Fatal("ciphertext contains plaintext")
	}
	decrypted, err := key.Decrypt(ciphertext, nonce)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted = %q", decrypted)
	}

	ciphertext2, nonce2, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt second: %v", err)
	}
	if bytes.Equal(nonce, nonce2) || bytes.Equal(ciphertext, ciphertext2) {
		t.Fatal("Encrypt reused a nonce or produced identical ciphertext")
	}

	other, err := NewMasterKey(bytes.Repeat([]byte{0x99}, MasterKeyBytes))
	if err != nil {
		t.Fatalf("NewMasterKey other: %v", err)
	}
	if _, err := other.Decrypt(ciphertext, nonce); err == nil {
		t.Fatal("Decrypt with a different key succeeded")
	}

	var nilKey *MasterKey
	if _, _, err := nilKey.Encrypt(plaintext); !errors.Is(err, ErrMasterKeyUnavailable) {
		t.Fatalf("nil Encrypt error = %v", err)
	}
	if _, err := nilKey.Decrypt(ciphertext, nonce); !errors.Is(err, ErrMasterKeyUnavailable) {
		t.Fatalf("nil Decrypt error = %v", err)
	}
}

func TestLoadMasterKeyFilePermissionsAndContent(t *testing.T) {
	raw := testMasterKeyBytes()
	keyText := hex.EncodeToString(raw)
	wantFingerprint := sha256.Sum256(raw)

	writeKey := func(t *testing.T, mode os.FileMode, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "master.key")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		return path
	}

	for _, mode := range []os.FileMode{0o400, 0o600} {
		path := writeKey(t, mode, keyText+"\n")
		key, err := LoadMasterKeyFile(path)
		if err != nil {
			t.Fatalf("LoadMasterKeyFile(%04o): %v", mode, err)
		}
		if key.Fingerprint() != hex.EncodeToString(wantFingerprint[:]) {
			t.Fatalf("fingerprint = %q", key.Fingerprint())
		}
	}

	base64Path := writeKey(t, 0o600, base64.StdEncoding.EncodeToString(raw)+"\n")
	if _, err := LoadMasterKeyFile(base64Path); err != nil {
		t.Fatalf("LoadMasterKeyFile base64: %v", err)
	}

	for _, mode := range []os.FileMode{0o640, 0o644, 0o660, 0o700, 0o440, 0o444, 0o500} {
		path := writeKey(t, mode, keyText)
		_, err := LoadMasterKeyFile(path)
		if err == nil || !errors.Is(err, ErrInvalidMasterKey) ||
			!strings.Contains(err.Error(), "permissions must be 0400 or 0600") {
			t.Fatalf("LoadMasterKeyFile(%04o) error = %v", mode, err)
		}
	}

	validPath := writeKey(t, 0o600, keyText)
	linkPath := filepath.Join(t.TempDir(), "master-link.key")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := LoadMasterKeyFile(linkPath); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink error = %v", err)
	}

	dirPath := t.TempDir()
	if _, err := LoadMasterKeyFile(dirPath); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory error = %v", err)
	}

	missing := filepath.Join(t.TempDir(), "missing.key")
	if _, err := LoadMasterKeyFile(missing); err == nil || !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("missing error = %v", err)
	}

	emptyPath := writeKey(t, 0o600, "")
	if _, err := LoadMasterKeyFile(emptyPath); err == nil {
		t.Fatal("empty key file was accepted")
	}

	largePath := writeKey(t, 0o600, strings.Repeat("a", MasterKeyFileMaxBytes+1))
	if _, err := LoadMasterKeyFile(largePath); err == nil || !strings.Contains(err.Error(), "between 1 and") {
		t.Fatalf("oversized key file error = %v", err)
	}

	for _, invalidPath := range []string{"", "relative.key", "/etc/../etc/master.key", "/"} {
		if _, err := LoadMasterKeyFile(invalidPath); err == nil {
			t.Fatalf("LoadMasterKeyFile(%q) accepted invalid path", invalidPath)
		}
	}

	// Error messages must not include the key contents.
	badContentPath := writeKey(t, 0o600, strings.Repeat("f", 64))
	if _, err := LoadMasterKeyFile(badContentPath); err != nil && strings.Contains(err.Error(), strings.Repeat("f", 64)) {
		t.Fatalf("key material leaked in error: %v", err)
	}
}
