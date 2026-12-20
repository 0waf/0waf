package store

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/certificate"
)

func newTestStoreCertificate(id, name, baseDir string) Certificate {
	sum := sha256.Sum256([]byte(id))
	hexSum := hex.EncodeToString(sum[:])
	dir := filepath.Join(baseDir, id)
	return Certificate{
		ID:                       id,
		Name:                     name,
		CommonName:               "example.com",
		SANsJSON:                 `{"dns_names":["example.com"],"ip_addresses":[],"email_addresses":[],"uris":[]}`,
		Issuer:                   "CN=Test CA",
		Serial:                   "1234abcd",
		NotBefore:                "2026-12-01T00:00:00Z",
		NotAfter:                 "2027-12-01T00:00:00Z",
		FingerprintSHA256:        hexSum,
		ChainLength:              1,
		CertificatePEM:           "-----BEGIN CERTIFICATE-----\nPUBLICCERT\n-----END CERTIFICATE-----\n",
		CertSHA256:               hexSum,
		PrivateKeyCiphertext:     []byte("encrypted-key-" + id),
		EncryptionNonce:          bytes.Repeat([]byte{0x01}, 12),
		EncryptionKeyFingerprint: hexSum,
		EncryptionKeyVersion:     certificate.MasterKeyVersion,
		MaterializedDir:          dir,
		CertificatePath:          filepath.Join(dir, "fullchain.pem"),
		KeyPath:                  filepath.Join(dir, "key.pem"),
	}
}

func TestCertificateStoreCRUDAndConflicts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	first := newTestStoreCertificate("cert_first", "first", "/var/lib/waf/certs")
	first.CreatedAt = "2026-12-15T10:00:00.000000000Z"
	first.UpdatedAt = first.CreatedAt
	created, err := st.CreateCertificate(ctx, first)
	if err != nil {
		t.Fatalf("CreateCertificate first: %v", err)
	}
	if !reflect.DeepEqual(created, first) {
		t.Fatalf("created = %+v, want %+v", created, first)
	}

	second := newTestStoreCertificate("cert_second", "second", "/var/lib/waf/certs")
	second.CreatedAt = "2026-12-15T10:05:00.000000000Z"
	second.UpdatedAt = second.CreatedAt
	if _, err := st.CreateCertificate(ctx, second); err != nil {
		t.Fatalf("CreateCertificate second: %v", err)
	}

	got, err := st.GetCertificate(ctx, first.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if !reflect.DeepEqual(got, first) {
		t.Fatalf("GetCertificate = %+v, want %+v", got, first)
	}
	byName, err := st.GetCertificateByName(ctx, first.Name)
	if err != nil || byName.ID != first.ID {
		t.Fatalf("GetCertificateByName = %+v, %v", byName, err)
	}

	list, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(list) != 2 || list[0].ID != first.ID || list[1].ID != second.ID {
		t.Fatalf("ListCertificates = %+v, want creation order", list)
	}

	duplicateName := newTestStoreCertificate("cert_dup", first.Name, "/var/lib/waf/certs")
	if _, err := st.CreateCertificate(ctx, duplicateName); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name error = %v, want ErrConflict", err)
	}
	duplicateID := newTestStoreCertificate(first.ID, "other-name", "/var/lib/waf/certs")
	if _, err := st.CreateCertificate(ctx, duplicateID); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate id error = %v, want ErrConflict", err)
	}

	missing := newTestStoreCertificate("cert_missing", "missing", "/var/lib/waf/certs")
	missing.ID = ""
	if _, err := st.CreateCertificate(ctx, missing); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid record error = %v, want ErrInvalidInput", err)
	}

	if err := st.DeleteCertificate(ctx, first.ID, "stale-updated-at"); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale delete error = %v, want ErrPreconditionFailed", err)
	}
	if err := st.DeleteCertificate(ctx, first.ID, first.UpdatedAt); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if _, err := st.GetCertificate(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCertificate after delete error = %v, want ErrNotFound", err)
	}
	if _, err := st.GetCertificateByName(ctx, first.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCertificateByName after delete error = %v, want ErrNotFound", err)
	}
	if err := st.DeleteCertificate(ctx, first.ID, first.UpdatedAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteCertificate missing error = %v, want ErrNotFound", err)
	}
}

func TestCertificateStoreDeleteIsIndependentOfListeners(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	cert := newTestStoreCertificate("cert_unbound", "unbound", "/var/lib/waf/certs")
	cert.CreatedAt = "2026-12-15T12:00:00.000000000Z"
	cert.UpdatedAt = cert.CreatedAt
	if _, err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if _, err := st.CreateListener(ctx, Listener{
		ID:          "listener_https_idle",
		BindAddress: "127.0.0.1",
		Port:        19443,
		Protocol:    "https",
	}); err != nil {
		t.Fatalf("CreateListener: %v", err)
	}
	if err := st.DeleteCertificate(ctx, cert.ID, cert.UpdatedAt); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if _, err := st.GetCertificate(ctx, cert.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCertificate after delete error = %v, want ErrNotFound", err)
	}
}

func TestCertificatePrivateKeyEncryptedAtRest(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	masterRaw := bytes.Repeat([]byte{0x5a}, certificate.MasterKeyBytes)
	masterKey, err := certificate.NewMasterKey(masterRaw)
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	ciphertext, nonce, err := masterKey.Encrypt(keyPEM)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(ciphertext, keyPEM) {
		t.Fatal("ciphertext contains the plaintext private key PEM")
	}

	record := newTestStoreCertificate("cert_encrypted", "encrypted", "/var/lib/waf/certs")
	record.PrivateKeyCiphertext = ciphertext
	record.EncryptionNonce = nonce
	record.EncryptionKeyFingerprint = masterKey.Fingerprint()
	record.EncryptionKeyVersion = masterKey.Version()
	if _, err := st.CreateCertificate(ctx, record); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	var (
		storedCipher []byte
		storedNonce  []byte
	)
	if err := st.db.QueryRowContext(ctx, `
		SELECT private_key_ciphertext, encryption_nonce
		FROM certificates
		WHERE id = ?
	`, record.ID).Scan(&storedCipher, &storedNonce); err != nil {
		t.Fatalf("query encrypted columns: %v", err)
	}
	if !bytes.Equal(storedCipher, ciphertext) || !bytes.Equal(storedNonce, nonce) {
		t.Fatal("stored ciphertext or nonce does not match encrypted input")
	}
	decrypted, err := masterKey.Decrypt(storedCipher, storedNonce)
	if err != nil || !bytes.Equal(decrypted, keyPEM) {
		t.Fatalf("decrypt stored key = %v, %v", decrypted, err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Inspect every SQLite file, including any WAL/SHM sidecar, for raw key
	// material. Neither the PEM text nor its base64 body lines may appear.
	pemLines := strings.Split(strings.TrimSpace(string(keyPEM)), "\n")
	needles := [][]byte{
		keyPEM,
		[]byte(strings.TrimSpace(pemLines[1])),
		[]byte(strings.TrimSpace(pemLines[2])),
	}
	matches, err := filepath.Glob(dbPath + "*")
	if err != nil {
		t.Fatalf("glob db files: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("no SQLite database files found")
	}
	for _, match := range matches {
		data, err := os.ReadFile(match)
		if err != nil {
			t.Fatalf("read %s: %v", match, err)
		}
		for _, needle := range needles {
			if len(needle) > 0 && bytes.Contains(data, needle) {
				t.Fatalf("database file %s contains raw private key material", match)
			}
		}
	}
}

func TestCertificateStoreUpdateOptimisticConcurrencyAndPreservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	original := newTestStoreCertificate("cert_update", "original-name", "/var/lib/waf/certs")
	original.CreatedAt = "2026-12-15T10:00:00.000000000Z"
	original.UpdatedAt = original.CreatedAt
	created, err := st.CreateCertificate(ctx, original)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	next := created
	next.Name = "attempted-rename"
	next.CreatedAt = "1999-01-01T00:00:00.000000000Z"
	next.CommonName = "rotated.example.com"
	next.SANsJSON = `{"dns_names":["rotated.example.com"],"ip_addresses":["192.0.2.30"],"email_addresses":[],"uris":[]}`
	next.Issuer = "CN=Rotated CA"
	next.Serial = "deadbeef"
	next.NotBefore = "2026-12-16T00:00:00Z"
	next.NotAfter = "2027-12-16T00:00:00Z"
	next.FingerprintSHA256 = strings.Repeat("a", 64)
	next.ChainLength = 2
	next.CertificatePEM = "-----BEGIN CERTIFICATE-----\nNEWCERT\n-----END CERTIFICATE-----\n"
	next.CertSHA256 = strings.Repeat("b", 64)
	next.PrivateKeyCiphertext = []byte("new-encrypted-key")
	next.EncryptionNonce = bytes.Repeat([]byte{0x07}, 12)
	next.EncryptionKeyFingerprint = strings.Repeat("c", 64)
	next.EncryptionKeyVersion = certificate.MasterKeyVersion
	next.MaterializedDir = "/var/lib/waf/certs/cert_update"
	next.CertificatePath = filepath.Join(next.MaterializedDir, "fullchain.pem")
	next.KeyPath = filepath.Join(next.MaterializedDir, "key.pem")
	next.UpdatedAt = "2026-12-15T11:00:00.000000000Z"

	updated, err := st.UpdateCertificate(ctx, next, created.UpdatedAt)
	if err != nil {
		t.Fatalf("UpdateCertificate: %v", err)
	}
	if updated.ID != created.ID || updated.Name != created.Name ||
		updated.CreatedAt != created.CreatedAt {
		t.Fatalf(
			"identity fields changed: id=%q name=%q created_at=%q",
			updated.ID,
			updated.Name,
			updated.CreatedAt,
		)
	}
	if updated.CommonName != next.CommonName ||
		updated.SANsJSON != next.SANsJSON ||
		updated.Issuer != next.Issuer ||
		updated.Serial != next.Serial ||
		updated.NotBefore != next.NotBefore ||
		updated.NotAfter != next.NotAfter ||
		updated.FingerprintSHA256 != next.FingerprintSHA256 ||
		updated.ChainLength != next.ChainLength ||
		updated.CertificatePEM != next.CertificatePEM ||
		updated.CertSHA256 != next.CertSHA256 ||
		!bytes.Equal(updated.PrivateKeyCiphertext, next.PrivateKeyCiphertext) ||
		!bytes.Equal(updated.EncryptionNonce, next.EncryptionNonce) ||
		updated.EncryptionKeyFingerprint != next.EncryptionKeyFingerprint ||
		updated.EncryptionKeyVersion != next.EncryptionKeyVersion ||
		updated.MaterializedDir != next.MaterializedDir ||
		updated.CertificatePath != next.CertificatePath ||
		updated.KeyPath != next.KeyPath ||
		updated.UpdatedAt != next.UpdatedAt {
		t.Fatalf("updated record = %+v, want metadata from %+v", updated, next)
	}

	got, err := st.GetCertificate(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetCertificate after update: %v", err)
	}
	if !reflect.DeepEqual(got, updated) {
		t.Fatalf("stored record = %+v, want %+v", got, updated)
	}

	// A stale expected updated_at must fail without modifying the row.
	stale := updated
	stale.CommonName = "stale.example.com"
	stale.UpdatedAt = "2026-12-15T12:00:00.000000000Z"
	if _, err := st.UpdateCertificate(ctx, stale, created.UpdatedAt); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale UpdateCertificate error = %v, want ErrPreconditionFailed", err)
	}
	got, err = st.GetCertificate(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetCertificate after stale update: %v", err)
	}
	if !reflect.DeepEqual(got, updated) {
		t.Fatalf("stale update modified record: %+v", got)
	}

	// Missing IDs and invalid records keep their store errors.
	missing := updated
	missing.ID = "cert_missing"
	if _, err := st.UpdateCertificate(ctx, missing, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing UpdateCertificate error = %v, want ErrNotFound", err)
	}
	invalid := updated
	invalid.PrivateKeyCiphertext = nil
	if _, err := st.UpdateCertificate(ctx, invalid, updated.UpdatedAt); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid UpdateCertificate error = %v, want ErrInvalidInput", err)
	}

	// Passing the current updated_at (as happens when a fixed clock does not
	// advance) bumps the timestamp so concurrent updates still conflict.
	bumpedInput := updated
	bumpedInput.CommonName = "bumped.example.com"
	bumpedInput.UpdatedAt = updated.UpdatedAt
	bumped, err := st.UpdateCertificate(ctx, bumpedInput, updated.UpdatedAt)
	if err != nil {
		t.Fatalf("bumped UpdateCertificate: %v", err)
	}
	if bumped.UpdatedAt == updated.UpdatedAt {
		t.Fatalf("updated_at was not bumped: %q", bumped.UpdatedAt)
	}
	if _, err := st.UpdateCertificate(ctx, updated, updated.UpdatedAt); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale UpdateCertificate after bump error = %v, want ErrPreconditionFailed", err)
	}
}
