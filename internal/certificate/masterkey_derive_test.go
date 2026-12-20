package certificate

import (
	"bytes"
	"errors"
	"testing"
)

func TestMasterKeyDeriveKey(t *testing.T) {
	t.Parallel()
	key, err := NewMasterKey(bytes.Repeat([]byte{0x21}, MasterKeyBytes))
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	first, err := key.DeriveKey("0waf:rule-feed-token:v1")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	second, err := key.DeriveKey("0waf:rule-feed-token:v1")
	if err != nil {
		t.Fatalf("DeriveKey second: %v", err)
	}
	if first.Fingerprint() != second.Fingerprint() ||
		first.Fingerprint() == key.Fingerprint() {
		t.Fatalf("derived fingerprints = %q/%q parent=%q",
			first.Fingerprint(), second.Fingerprint(), key.Fingerprint())
	}
	other, err := key.DeriveKey("0waf:other-purpose:v1")
	if err != nil {
		t.Fatalf("DeriveKey other: %v", err)
	}
	if other.Fingerprint() == first.Fingerprint() {
		t.Fatal("different labels produced the same derived key")
	}
	ciphertext, nonce, err := first.Encrypt([]byte("secret-token"))
	if err != nil {
		t.Fatalf("Encrypt derived: %v", err)
	}
	plaintext, err := first.Decrypt(ciphertext, nonce)
	if err != nil || string(plaintext) != "secret-token" {
		t.Fatalf("Decrypt derived = %q, %v", plaintext, err)
	}
	if _, err := key.Decrypt(ciphertext, nonce); err == nil {
		t.Fatal("parent key decrypted a derived-key ciphertext")
	}
	if _, err := key.DeriveKey(""); err == nil {
		t.Fatal("DeriveKey accepted an empty label")
	}
	var nilKey *MasterKey
	if _, err := nilKey.DeriveKey("label"); !errors.Is(err, ErrMasterKeyUnavailable) {
		t.Fatalf("nil DeriveKey error = %v", err)
	}
}
