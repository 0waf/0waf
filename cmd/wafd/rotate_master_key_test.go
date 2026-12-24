package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/store"
)

type rotateMasterKeyKeyFile struct {
	path    string
	content []byte
	mode    os.FileMode
	key     *certificate.MasterKey
}

type rotateMasterKeyCertSpec struct {
	id        string
	name      string
	notBefore time.Time
	notAfter  time.Time
	createdAt time.Time
}

type rotateMasterKeyFixture struct {
	dir        string
	dbPath     string
	certRoot   string
	configPath string
	oldKeyFile rotateMasterKeyKeyFile
	oldRaw     []byte
	original   []store.Certificate
	keyPEMs    map[string]string
	allKeyPEMs []string
}

func rotateMasterKeyTestRaw(start byte) []byte {
	raw := make([]byte, certificate.MasterKeyBytes)
	for index := range raw {
		raw[index] = byte((int(start) + index*7) & 0xff)
	}
	return raw
}

func writeRotateMasterKeyKey(
	t *testing.T,
	dir, filename string,
	raw []byte,
	mode os.FileMode,
	encoding string,
) rotateMasterKeyKeyFile {
	t.Helper()
	var text string
	switch encoding {
	case "hex":
		text = hex.EncodeToString(raw) + "\n"
	case "base64":
		text = base64.StdEncoding.EncodeToString(raw) + "\n"
	default:
		t.Fatalf("unknown key encoding %q", encoding)
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	key, err := certificate.NewMasterKey(raw)
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	return rotateMasterKeyKeyFile{
		path:    path,
		content: []byte(text),
		mode:    mode,
		key:     key,
	}
}

func writeRotateMasterKeyFile(
	t *testing.T,
	dir, filename, content string,
	mode os.FileMode,
) string {
	t.Helper()
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", filename, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", filename, err)
	}
	return path
}

func assertRotateMasterKeyFileUnchanged(
	t *testing.T,
	keyFile rotateMasterKeyKeyFile,
) {
	t.Helper()
	content, err := os.ReadFile(keyFile.path)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if !bytes.Equal(content, keyFile.content) {
		t.Fatal("key file content was modified")
	}
	info, err := os.Stat(keyFile.path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if info.Mode().Perm() != keyFile.mode {
		t.Fatalf("key file mode = %04o, want %04o", info.Mode().Perm(), keyFile.mode)
	}
}

func writeRotateMasterKeyConfig(
	t *testing.T,
	dir, dbPath, masterKeyPath string,
) string {
	t.Helper()
	content := fmt.Sprintf(`control:
  listen: 127.0.0.1:8443
  database: %q
  certificates:
    master_key_file: %q
`, dbPath, masterKeyPath)
	return writeRotateMasterKeyFile(t, dir, "waf.yaml", content, 0o600)
}

func executeRotateMasterKeyCLI(
	args []string,
	stdout, stderr io.Writer,
) error {
	err := run(args, stdout, stderr)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stderr, "wafd:", err)
	}
	return err
}

func rotateMasterKeyRawKeyNeedles(raw []byte) []string {
	lowerHex := hex.EncodeToString(raw)
	return []string{
		lowerHex,
		strings.ToUpper(lowerHex),
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
	}
}

func rotateMasterKeyPEMNeedles(pemText string) []string {
	needles := []string{pemText}
	for _, line := range strings.Split(strings.TrimSpace(pemText), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		needles = append(needles, line)
	}
	return needles
}

func assertRotateMasterKeyRedacted(
	t *testing.T,
	label string,
	data []byte,
	secrets ...string,
) {
	t.Helper()
	needles := []string{"PRIVATE KEY-----"}
	needles = append(needles, secrets...)
	for _, needle := range needles {
		if needle != "" && bytes.Contains(data, []byte(needle)) {
			t.Fatalf("%s leaked secret material %q in %s", label, needle, data)
		}
	}
}

func defaultRotateMasterKeySpecs(count int) []rotateMasterKeyCertSpec {
	now := time.Now().UTC()
	specs := make([]rotateMasterKeyCertSpec, 0, count)
	for index := 0; index < count; index++ {
		specs = append(specs, rotateMasterKeyCertSpec{
			id:        fmt.Sprintf("cert_rotate_%02d", index+1),
			name:      fmt.Sprintf("rotate-%d", index+1),
			notBefore: now.Add(-time.Hour),
			notAfter:  now.Add(24 * time.Hour),
			createdAt: now.Add(time.Duration(index) * time.Second),
		})
	}
	return specs
}

func buildRotateMasterKeyRecords(
	t *testing.T,
	baseDir string,
	oldKey *certificate.MasterKey,
	specs []rotateMasterKeyCertSpec,
) ([]store.Certificate, map[string]string, []string) {
	t.Helper()
	records := make([]store.Certificate, 0, len(specs))
	keyPEMs := make(map[string]string, len(specs))
	allKeyPEMs := make([]string, 0, len(specs))
	for index, spec := range specs {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(index + 1)),
			Subject: pkix.Name{
				CommonName:   spec.name + ".example.com",
				Organization: []string{"WAF Rotate CLI Test"},
			},
			NotBefore:             spec.notBefore,
			NotAfter:              spec.notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{spec.name + ".example.com"},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		validated, err := certificate.ValidatePEM(
			certPEM,
			keyPEM,
			spec.notBefore.Add(time.Minute),
		)
		if err != nil {
			t.Fatalf("ValidatePEM(%s): %v", spec.id, err)
		}
		ciphertext, nonce, err := oldKey.Encrypt(keyPEM)
		if err != nil {
			t.Fatalf("Encrypt(%s): %v", spec.id, err)
		}
		dir := filepath.Join(baseDir, spec.id)
		records = append(records, store.Certificate{
			ID:                       spec.id,
			Name:                     spec.name,
			CommonName:               validated.CommonName,
			SANsJSON:                 string(validated.SANsJSON),
			Issuer:                   validated.Issuer,
			Serial:                   validated.Serial,
			NotBefore:                validated.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:                 validated.NotAfter.UTC().Format(time.RFC3339),
			FingerprintSHA256:        validated.FingerprintSHA256,
			ChainLength:              validated.ChainLength,
			CertificatePEM:           string(validated.CertificatePEM),
			CertSHA256:               validated.CertSHA256,
			PrivateKeyCiphertext:     ciphertext,
			EncryptionNonce:          nonce,
			EncryptionKeyFingerprint: oldKey.Fingerprint(),
			EncryptionKeyVersion:     oldKey.Version(),
			MaterializedDir:          dir,
			CertificatePath:          filepath.Join(dir, certificate.FullchainFilename),
			KeyPath:                  filepath.Join(dir, certificate.PrivateKeyFilename),
			CreatedAt:                spec.createdAt.UTC().Format(time.RFC3339Nano),
			UpdatedAt:                spec.createdAt.UTC().Format(time.RFC3339Nano),
		})
		keyPEMs[spec.id] = string(keyPEM)
		allKeyPEMs = append(allKeyPEMs, string(keyPEM))
	}
	return records, keyPEMs, allKeyPEMs
}

func createRotateMasterKeyRecords(
	t *testing.T,
	dbPath string,
	records []store.Certificate,
) []store.Certificate {
	t.Helper()
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	created := make([]store.Certificate, 0, len(records))
	for _, record := range records {
		got, err := st.CreateCertificate(t.Context(), record)
		if err != nil {
			_ = st.Close()
			t.Fatalf("CreateCertificate(%s): %v", record.ID, err)
		}
		created = append(created, got)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return created
}

func newRotateMasterKeyFixture(
	t *testing.T,
	specs []rotateMasterKeyCertSpec,
) *rotateMasterKeyFixture {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control.db")
	certRoot := filepath.Join(dir, "certs")
	oldRaw := rotateMasterKeyTestRaw(0x31)
	oldKeyFile := writeRotateMasterKeyKey(t, dir, "old.key", oldRaw, 0o400, "hex")
	configPath := writeRotateMasterKeyConfig(t, dir, dbPath, oldKeyFile.path)
	records, keyPEMs, allKeyPEMs := buildRotateMasterKeyRecords(
		t,
		certRoot,
		oldKeyFile.key,
		specs,
	)
	original := createRotateMasterKeyRecords(t, dbPath, records)
	return &rotateMasterKeyFixture{
		dir:        dir,
		dbPath:     dbPath,
		certRoot:   certRoot,
		configPath: configPath,
		oldKeyFile: oldKeyFile,
		oldRaw:     oldRaw,
		original:   original,
		keyPEMs:    keyPEMs,
		allKeyPEMs: allKeyPEMs,
	}
}

func inspectRotateMasterKeyDB(
	t *testing.T,
	dbPath string,
) ([]store.Certificate, []store.AuditEntry) {
	t.Helper()
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
	}()
	certificates, err := st.ListCertificates(t.Context())
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	page, err := st.QueryAuditLogs(t.Context(), store.AuditQuery{Limit: 100})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	return certificates, page.AuditLogs
}

func openRotateMasterKeyRawDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: dbPath}
	q := u.Query()
	q.Set("_journal_mode", "wal")
	q.Set("_foreign_keys", "1")
	q.Set("_busy_timeout", "5000")
	q.Set("_synchronous", "full")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(t.Context()); err != nil {
		_ = db.Close()
		t.Fatalf("ping raw sqlite: %v", err)
	}
	return db
}

func assertRotateMasterKeyMetadataPreserved(
	t *testing.T,
	original, rotated store.Certificate,
) {
	t.Helper()
	want := original
	want.PrivateKeyCiphertext = nil
	want.EncryptionNonce = nil
	want.EncryptionKeyFingerprint = ""
	want.EncryptionKeyVersion = ""
	want.UpdatedAt = ""
	got := rotated
	got.PrivateKeyCiphertext = nil
	got.EncryptionNonce = nil
	got.EncryptionKeyFingerprint = ""
	got.EncryptionKeyVersion = ""
	got.UpdatedAt = ""
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rotated certificate metadata changed:\ngot  = %+v\nwant = %+v", got, want)
	}
}

func TestRotateMasterKeyUsageAndFlagValidation(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"help"}, &stdout, &stderr); err != nil {
		t.Fatalf("run help: %v", err)
	}
	help := stdout.String()
	for _, want := range []string{
		"wafd rotate-master-key --config <path> --new-master-key-file <path>",
		"Offline operator command",
		"requires wafd control to be stopped",
		"one SQLite transaction",
		"failure leaves the database unchanged",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("help text missing %q:\n%s", want, help)
		}
	}

	fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(1))
	newKeyFile := writeRotateMasterKeyKey(
		t,
		fx.dir,
		"new.key",
		rotateMasterKeyTestRaw(0x62),
		0o600,
		"base64",
	)

	tests := []struct {
		name      string
		args      []string
		wantError string
	}{
		{
			name:      "missing config flag",
			args:      []string{"rotate-master-key"},
			wantError: "--config is required",
		},
		{
			name:      "missing new key flag",
			args:      []string{"rotate-master-key", "--config", fx.configPath},
			wantError: "--new-master-key-file is required",
		},
		{
			name: "extra argument",
			args: []string{
				"rotate-master-key",
				"--config", fx.configPath,
				"--new-master-key-file", newKeyFile.path,
				"extra",
			},
			wantError: "unexpected arguments",
		},
		{
			name: "unknown flag",
			args: []string{
				"rotate-master-key",
				"--config", fx.configPath,
				"--new-master-key-file", newKeyFile.path,
				"--bogus",
			},
			wantError: "flag provided but not defined",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			err := executeRotateMasterKeyCLI(test.args, &out, &errOut)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want substring %q", err, test.wantError)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", out.String())
			}
			if errOut.Len() == 0 {
				t.Fatal("stderr is empty, want diagnostic")
			}
		})
	}
}

func newRotateMasterKeySuccessFixture(
	t *testing.T,
) (*rotateMasterKeyFixture, rotateMasterKeyKeyFile, []byte, time.Time, time.Time, bytes.Buffer) {
	t.Helper()
	now := time.Now().UTC()
	fx := newRotateMasterKeyFixture(t, []rotateMasterKeyCertSpec{
		{
			id:        "cert_valid_one",
			name:      "valid-one",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.Add(24 * time.Hour),
			createdAt: now.Add(-4 * time.Minute),
		},
		{
			id:        "cert_valid_two",
			name:      "valid-two",
			notBefore: now.Add(-2 * time.Hour),
			notAfter:  now.Add(48 * time.Hour),
			createdAt: now.Add(-3 * time.Minute),
		},
		{
			id:        "cert_expired",
			name:      "expired",
			notBefore: now.Add(-72 * time.Hour),
			notAfter:  now.Add(-24 * time.Hour),
			createdAt: now.Add(-2 * time.Minute),
		},
		{
			id:        "cert_future",
			name:      "future",
			notBefore: now.Add(24 * time.Hour),
			notAfter:  now.Add(72 * time.Hour),
			createdAt: now.Add(-time.Minute),
		},
	})
	newRaw := rotateMasterKeyTestRaw(0x62)
	newKeyFile := writeRotateMasterKeyKey(t, fx.dir, "new.key", newRaw, 0o600, "base64")
	startedAt := time.Now().UTC()
	var stdout, stderr bytes.Buffer
	if err := executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", newKeyFile.path,
		},
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("rotate-master-key: %v\nstderr: %s", err, stderr.String())
	}
	finishedAt := time.Now().UTC()
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	return fx, newKeyFile, newRaw, startedAt, finishedAt, stdout
}

func assertRotateMasterKeyCLIOutput(
	t *testing.T,
	stdout bytes.Buffer,
	fx *rotateMasterKeyFixture,
	newKeyFile rotateMasterKeyKeyFile,
	newRaw []byte,
) {
	t.Helper()
	wantSummary := fmt.Sprintf(
		"{\"rotated\":%d,\"rule_feed_token_rotated\":false,"+
			"\"old_key_fingerprint\":%q,\"new_key_fingerprint\":%q,"+
			"\"old_key_version\":%q,\"new_key_version\":%q}\n",
		len(fx.original),
		fx.oldKeyFile.key.Fingerprint(),
		newKeyFile.key.Fingerprint(),
		fx.oldKeyFile.key.Version(),
		newKeyFile.key.Version(),
	)
	if stdout.String() != wantSummary {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantSummary)
	}

	stdoutSecrets := []string{
		"-----BEGIN",
		fx.oldKeyFile.path,
		newKeyFile.path,
		fx.configPath,
		fx.dbPath,
	}
	stdoutSecrets = append(stdoutSecrets, rotateMasterKeyRawKeyNeedles(fx.oldRaw)...)
	stdoutSecrets = append(stdoutSecrets, rotateMasterKeyRawKeyNeedles(newRaw)...)
	for _, keyPEM := range fx.allKeyPEMs {
		stdoutSecrets = append(stdoutSecrets, rotateMasterKeyPEMNeedles(keyPEM)...)
	}
	assertRotateMasterKeyRedacted(t, "stdout", stdout.Bytes(), stdoutSecrets...)
}

func assertRotateMasterKeyRotatedRows(
	t *testing.T,
	fx *rotateMasterKeyFixture,
	newKeyFile rotateMasterKeyKeyFile,
	after []store.Certificate,
	startedAt, finishedAt time.Time,
) string {
	t.Helper()
	if len(after) != len(fx.original) {
		t.Fatalf("certificate count = %d, want %d", len(after), len(fx.original))
	}
	originalByID := make(map[string]store.Certificate, len(fx.original))
	for _, record := range fx.original {
		originalByID[record.ID] = record
	}
	var sharedUpdatedAt string
	for _, rotated := range after {
		original, ok := originalByID[rotated.ID]
		if !ok {
			t.Fatalf("unexpected certificate %q", rotated.ID)
		}
		assertRotateMasterKeyMetadataPreserved(t, original, rotated)
		if sharedUpdatedAt == "" {
			sharedUpdatedAt = rotated.UpdatedAt
		} else if rotated.UpdatedAt != sharedUpdatedAt {
			t.Fatalf(
				"%s updated_at = %q, want shared %q",
				rotated.ID,
				rotated.UpdatedAt,
				sharedUpdatedAt,
			)
		}
		parsedUpdatedAt, err := time.Parse(time.RFC3339Nano, rotated.UpdatedAt)
		if err != nil {
			t.Fatalf("%s updated_at %q is not RFC3339: %v", rotated.ID, rotated.UpdatedAt, err)
		}
		if parsedUpdatedAt.Before(startedAt.Add(-time.Second)) ||
			parsedUpdatedAt.After(finishedAt.Add(time.Second)) {
			t.Fatalf(
				"%s updated_at = %s, outside command window %s..%s",
				rotated.ID,
				parsedUpdatedAt,
				startedAt,
				finishedAt,
			)
		}
		if bytes.Equal(rotated.PrivateKeyCiphertext, original.PrivateKeyCiphertext) {
			t.Fatalf("%s ciphertext did not change", rotated.ID)
		}
		if bytes.Equal(rotated.EncryptionNonce, original.EncryptionNonce) {
			t.Fatalf("%s nonce did not change", rotated.ID)
		}
		if rotated.EncryptionKeyFingerprint != newKeyFile.key.Fingerprint() {
			t.Fatalf("%s key fingerprint = %q", rotated.ID, rotated.EncryptionKeyFingerprint)
		}
		if rotated.EncryptionKeyVersion != newKeyFile.key.Version() {
			t.Fatalf("%s key version = %q", rotated.ID, rotated.EncryptionKeyVersion)
		}
		if _, err := fx.oldKeyFile.key.Decrypt(
			rotated.PrivateKeyCiphertext,
			rotated.EncryptionNonce,
		); err == nil {
			t.Fatalf("%s ciphertext still decrypts with the old key", rotated.ID)
		}
		decrypted, err := newKeyFile.key.Decrypt(
			rotated.PrivateKeyCiphertext,
			rotated.EncryptionNonce,
		)
		if err != nil {
			t.Fatalf("%s decrypt with new key: %v", rotated.ID, err)
		}
		if string(decrypted) != fx.keyPEMs[rotated.ID] {
			t.Fatalf("%s private key plaintext changed", rotated.ID)
		}
	}
	return sharedUpdatedAt
}

func assertRotateMasterKeyAuditEntry(
	t *testing.T,
	fx *rotateMasterKeyFixture,
	newKeyFile rotateMasterKeyKeyFile,
	newRaw []byte,
	audits []store.AuditEntry,
	sharedUpdatedAt string,
) {
	t.Helper()
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1", len(audits))
	}
	audit := audits[0]
	auditTS, err := time.Parse(time.RFC3339Nano, audit.TS)
	if err != nil {
		t.Fatalf("audit ts %q is not RFC3339: %v", audit.TS, err)
	}
	certUpdatedAt, err := time.Parse(time.RFC3339Nano, sharedUpdatedAt)
	if err != nil {
		t.Fatalf("certificate updated_at %q is not RFC3339: %v", sharedUpdatedAt, err)
	}
	if !auditTS.Equal(certUpdatedAt) ||
		audit.Actor != "local" ||
		audit.Action != "certificate.master_key_rotate" ||
		audit.ResourceType != "certificate" ||
		audit.ResourceID != "" ||
		audit.Result != store.AuditResultSuccess ||
		audit.ErrorCode != "" {
		t.Fatalf("audit entry = %+v", audit)
	}
	var detail map[string]any
	if err := json.Unmarshal(audit.Detail, &detail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if len(detail) != 6 ||
		detail["rotated"] != float64(len(fx.original)) ||
		detail["rule_feed_token_rotated"] != false ||
		detail["old_key_fingerprint"] != fx.oldKeyFile.key.Fingerprint() ||
		detail["new_key_fingerprint"] != newKeyFile.key.Fingerprint() ||
		detail["old_key_version"] != fx.oldKeyFile.key.Version() ||
		detail["new_key_version"] != newKeyFile.key.Version() {
		t.Fatalf("audit detail = %v", detail)
	}
	auditJSON, err := json.Marshal(audit)
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	auditSecrets := []string{"-----BEGIN", fx.oldKeyFile.path, newKeyFile.path}
	auditSecrets = append(auditSecrets, rotateMasterKeyRawKeyNeedles(fx.oldRaw)...)
	auditSecrets = append(auditSecrets, rotateMasterKeyRawKeyNeedles(newRaw)...)
	for _, keyPEM := range fx.allKeyPEMs {
		auditSecrets = append(auditSecrets, rotateMasterKeyPEMNeedles(keyPEM)...)
	}
	assertRotateMasterKeyRedacted(t, "audit row", auditJSON, auditSecrets...)
}

func assertRotateMasterKeyStorageRedacted(
	t *testing.T,
	fx *rotateMasterKeyFixture,
	newRaw []byte,
) {
	t.Helper()
	dbSecrets := append(
		rotateMasterKeyRawKeyNeedles(fx.oldRaw),
		rotateMasterKeyRawKeyNeedles(newRaw)...,
	)
	for _, keyPEM := range fx.allKeyPEMs {
		dbSecrets = append(dbSecrets, rotateMasterKeyPEMNeedles(keyPEM)...)
	}
	matches, err := filepath.Glob(fx.dbPath + "*")
	if err != nil {
		t.Fatalf("glob database files: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("no database files found")
	}
	for _, match := range matches {
		data, err := os.ReadFile(match)
		if err != nil {
			t.Fatalf("read database file %s: %v", match, err)
		}
		assertRotateMasterKeyRedacted(t, "database "+match, data, dbSecrets...)
	}
}

func TestRotateMasterKeyCLISuccess(t *testing.T) {
	t.Parallel()

	fx, newKeyFile, newRaw, startedAt, finishedAt, stdout :=
		newRotateMasterKeySuccessFixture(t)
	assertRotateMasterKeyCLIOutput(t, stdout, fx, newKeyFile, newRaw)
	after, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
	sharedUpdatedAt := assertRotateMasterKeyRotatedRows(
		t,
		fx,
		newKeyFile,
		after,
		startedAt,
		finishedAt,
	)
	assertRotateMasterKeyAuditEntry(t, fx, newKeyFile, newRaw, audits, sharedUpdatedAt)
	assertRotateMasterKeyStorageRedacted(t, fx, newRaw)
	assertRotateMasterKeyFileUnchanged(t, fx.oldKeyFile)
	assertRotateMasterKeyFileUnchanged(t, newKeyFile)
}

func seedRotateMasterKeyRuleFeedToken(
	t *testing.T,
	dbPath string,
	key *certificate.MasterKey,
	token string,
) store.RuleFeedConfig {
	t.Helper()
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open for rule feed token: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
	}()
	service, err := rulefeed.New(rulefeed.Options{
		Store:     st,
		MasterKey: key,
	})
	if err != nil {
		t.Fatalf("rulefeed.New: %v", err)
	}
	if _, err := service.Configure(t.Context(), rulefeed.ConfigureInput{
		Token: &token,
	}); err != nil {
		t.Fatalf("Configure token: %v", err)
	}
	config, err := st.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	return config
}

func TestRotateMasterKeyCLIRotatesRuleFeedToken(t *testing.T) {
	t.Parallel()

	fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(2))
	const token = "wrm_live_rotate_cli_secret_token_9876"
	before := seedRotateMasterKeyRuleFeedToken(t, fx.dbPath, fx.oldKeyFile.key, token)
	newRaw := rotateMasterKeyTestRaw(0x62)
	newKeyFile := writeRotateMasterKeyKey(t, fx.dir, "new.key", newRaw, 0o600, "hex")

	var stdout, stderr bytes.Buffer
	if err := executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", newKeyFile.path,
		},
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("rotate-master-key: %v\nstderr: %s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	if strings.Contains(stdout.String(), token) {
		t.Fatal("stdout leaked rule feed token")
	}
	var summary rotateMasterKeySummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v (%s)", err, stdout.String())
	}
	if summary.Rotated != len(fx.original) || !summary.RuleFeedTokenRotated {
		t.Fatalf("summary = %+v", summary)
	}

	_, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1", len(audits))
	}
	var auditDetail map[string]any
	if err := json.Unmarshal(audits[0].Detail, &auditDetail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if auditDetail["rule_feed_token_rotated"] != true {
		t.Fatalf("audit detail = %v", auditDetail)
	}

	matches, err := filepath.Glob(fx.dbPath + "*")
	if err != nil {
		t.Fatalf("glob database files: %v", err)
	}
	for _, match := range matches {
		data, err := os.ReadFile(match)
		if err != nil {
			t.Fatalf("read %s: %v", match, err)
		}
		if bytes.Contains(data, []byte(token)) {
			t.Fatalf("database file %s contains plaintext rule feed token", match)
		}
	}

	authHeader := make(chan string, 1)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer feed.Close()

	st, err := store.Open(t.Context(), fx.dbPath)
	if err != nil {
		t.Fatalf("store.Open after rotation: %v", err)
	}
	defer func() { _ = st.Close() }()
	after, err := st.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig after rotation: %v", err)
	}
	if bytes.Equal(after.TokenCiphertext, before.TokenCiphertext) ||
		bytes.Equal(after.TokenNonce, before.TokenNonce) ||
		after.TokenKeyFingerprint == before.TokenKeyFingerprint ||
		after.TokenKeyVersion != newKeyFile.key.Version() ||
		after.TokenMasked != before.TokenMasked ||
		after.URLOverride != before.URLOverride {
		t.Fatalf("rotated rule feed config = %+v; before = %+v", after, before)
	}

	newService, err := rulefeed.New(rulefeed.Options{
		Store:         st,
		MasterKey:     newKeyFile.key,
		DefaultURL:    feed.URL,
		AllowInsecure: true,
	})
	if err != nil {
		t.Fatalf("rulefeed.New new key: %v", err)
	}
	_, _ = newService.Check(t.Context())
	select {
	case got := <-authHeader:
		if got != "Bearer "+token {
			t.Fatalf("feed Authorization = %q, want rotated token", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rotated token was not sent to the feed")
	}

	oldService, err := rulefeed.New(rulefeed.Options{
		Store:         st,
		MasterKey:     fx.oldKeyFile.key,
		DefaultURL:    feed.URL,
		AllowInsecure: true,
	})
	if err != nil {
		t.Fatalf("rulefeed.New old key: %v", err)
	}
	oldStatus, err := oldService.Status(t.Context())
	if err != nil {
		t.Fatalf("old key Status: %v", err)
	}
	if !oldStatus.HasToken || oldStatus.TokenAvailable {
		t.Fatalf("old key still decrypts rotated token: %+v", oldStatus)
	}
}

func TestRotateMasterKeyCLIInvalidRuleFeedTokenRollsBack(t *testing.T) {
	t.Parallel()

	fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(2))
	seedRotateMasterKeyRuleFeedToken(t, fx.dbPath, fx.oldKeyFile.key, "wrm_live_invalid_rotation_token")
	rawDB := openRotateMasterKeyRawDB(t, fx.dbPath)
	if _, err := rawDB.ExecContext(
		t.Context(),
		"UPDATE rule_feed_config SET token_ciphertext = X'00' WHERE id = 1",
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("corrupt rule feed token: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}
	st, err := store.Open(t.Context(), fx.dbPath)
	if err != nil {
		t.Fatalf("store.Open before rotation: %v", err)
	}
	corrupted, err := st.GetRuleFeedConfig(t.Context())
	if err != nil {
		_ = st.Close()
		t.Fatalf("GetRuleFeedConfig corrupted: %v", err)
	}
	_ = st.Close()

	newKeyFile := writeRotateMasterKeyKey(
		t,
		fx.dir,
		"new.key",
		rotateMasterKeyTestRaw(0x62),
		0o600,
		"hex",
	)
	var stdout, stderr bytes.Buffer
	err = executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", newKeyFile.path,
		},
		&stdout,
		&stderr,
	)
	if err == nil || !strings.Contains(err.Error(), "rule feed token") {
		t.Fatalf("error = %v, want rule feed token failure", err)
	}
	if stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	afterCerts, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
	if !reflect.DeepEqual(afterCerts, fx.original) {
		t.Fatal("failed token rotation modified certificate rows")
	}
	if len(audits) != 0 {
		t.Fatalf("failed token rotation left audits: %+v", audits)
	}
	st, err = store.Open(t.Context(), fx.dbPath)
	if err != nil {
		t.Fatalf("store.Open after failure: %v", err)
	}
	defer func() { _ = st.Close() }()
	after, err := st.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig after failure: %v", err)
	}
	if !reflect.DeepEqual(after, corrupted) {
		t.Fatalf("failed rotation changed rule feed config:\nafter  = %+v\nbefore = %+v", after, corrupted)
	}
}

func TestRotateMasterKeyCLIRerunWithOldKeyRejected(t *testing.T) {
	t.Parallel()

	fx, newKeyFile, newRaw, _, _, _ := newRotateMasterKeySuccessFixture(t)
	after, _ := inspectRotateMasterKeyDB(t, fx.dbPath)

	// Re-running with the old key configured must fail closed and leave the
	// already-rotated rows and audit entry untouched.
	var rerunStdout, rerunStderr bytes.Buffer
	err := executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", newKeyFile.path,
		},
		&rerunStdout,
		&rerunStderr,
	)
	if err == nil || !strings.Contains(err.Error(), "decrypt certificate") {
		t.Fatalf("rerun error = %v, want decryption failure", err)
	}
	if rerunStdout.Len() != 0 {
		t.Fatalf("rerun stdout = %q, want empty", rerunStdout.String())
	}
	if rerunStderr.Len() == 0 {
		t.Fatal("rerun stderr is empty, want diagnostic")
	}
	rerunSecrets := append(
		rotateMasterKeyRawKeyNeedles(fx.oldRaw),
		rotateMasterKeyRawKeyNeedles(newRaw)...,
	)
	for _, keyPEM := range fx.allKeyPEMs {
		rerunSecrets = append(rerunSecrets, rotateMasterKeyPEMNeedles(keyPEM)...)
	}
	assertRotateMasterKeyRedacted(t, "rerun stderr", rerunStderr.Bytes(), rerunSecrets...)
	afterRerun, auditsAfterRerun := inspectRotateMasterKeyDB(t, fx.dbPath)
	if !reflect.DeepEqual(afterRerun, after) {
		t.Fatal("failed rerun modified certificate rows")
	}
	if len(auditsAfterRerun) != 1 {
		t.Fatalf("audit count after failed rerun = %d, want 1", len(auditsAfterRerun))
	}
}

func TestRotateMasterKeyCLIEmptyDatabase(t *testing.T) {
	t.Parallel()

	fx := newRotateMasterKeyFixture(t, nil)
	newRaw := rotateMasterKeyTestRaw(0x62)
	newKeyFile := writeRotateMasterKeyKey(t, fx.dir, "new.key", newRaw, 0o600, "hex")

	var stdout, stderr bytes.Buffer
	err := executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", newKeyFile.path,
		},
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("rotate-master-key empty: %v\nstderr: %s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	wantSummary := fmt.Sprintf(
		"{\"rotated\":0,\"rule_feed_token_rotated\":false,"+
			"\"old_key_fingerprint\":%q,\"new_key_fingerprint\":%q,"+
			"\"old_key_version\":%q,\"new_key_version\":%q}\n",
		fx.oldKeyFile.key.Fingerprint(),
		newKeyFile.key.Fingerprint(),
		fx.oldKeyFile.key.Version(),
		newKeyFile.key.Version(),
	)
	if stdout.String() != wantSummary {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantSummary)
	}
	certificates, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
	if len(certificates) != 0 {
		t.Fatalf("certificate count = %d, want 0", len(certificates))
	}
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1", len(audits))
	}
	audit := audits[0]
	if audit.Action != "certificate.master_key_rotate" ||
		audit.Actor != "local" ||
		audit.Result != store.AuditResultSuccess {
		t.Fatalf("audit entry = %+v", audit)
	}
	var detail map[string]any
	if err := json.Unmarshal(audit.Detail, &detail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if detail["rotated"] != float64(0) {
		t.Fatalf("audit detail = %v", detail)
	}
	assertRotateMasterKeyFileUnchanged(t, fx.oldKeyFile)
	assertRotateMasterKeyFileUnchanged(t, newKeyFile)
}

func TestRotateMasterKeyCLISameKeyRejectedWithoutWrites(t *testing.T) {
	t.Parallel()

	fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(1))
	sameKeyFile := writeRotateMasterKeyKey(
		t,
		fx.dir,
		"same.key",
		fx.oldRaw,
		0o600,
		"base64",
	)
	if sameKeyFile.key.Fingerprint() != fx.oldKeyFile.key.Fingerprint() {
		t.Fatal("test setup produced different fingerprints for identical key material")
	}

	var stdout, stderr bytes.Buffer
	err := executeRotateMasterKeyCLI(
		[]string{
			"rotate-master-key",
			"--config", fx.configPath,
			"--new-master-key-file", sameKeyFile.path,
		},
		&stdout,
		&stderr,
	)
	if err == nil || !strings.Contains(err.Error(), "identical") {
		t.Fatalf("error = %v, want identical-key rejection", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if stderr.Len() == 0 || !strings.Contains(stderr.String(), "identical") {
		t.Fatalf("stderr = %q, want identical-key diagnostic", stderr.String())
	}
	secrets := append(
		rotateMasterKeyRawKeyNeedles(fx.oldRaw),
		rotateMasterKeyRawKeyNeedles(fx.oldRaw)...,
	)
	for _, keyPEM := range fx.allKeyPEMs {
		secrets = append(secrets, rotateMasterKeyPEMNeedles(keyPEM)...)
	}
	assertRotateMasterKeyRedacted(t, "stdout", stdout.Bytes(), secrets...)
	assertRotateMasterKeyRedacted(t, "stderr", stderr.Bytes(), secrets...)

	after, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
	if !reflect.DeepEqual(after, fx.original) {
		t.Fatal("same-key rejection modified certificate rows")
	}
	if len(audits) != 0 {
		t.Fatalf("audit count = %d, want 0", len(audits))
	}
	assertRotateMasterKeyFileUnchanged(t, fx.oldKeyFile)
	assertRotateMasterKeyFileUnchanged(t, sameKeyFile)
}

func TestRotateMasterKeyCLIInvalidNewKeyLeavesDatabaseUnchanged(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		buildKey  func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string)
		wantError string
	}{
		{
			name: "loose permissions",
			buildKey: func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string) {
				keyFile := writeRotateMasterKeyKey(
					t,
					fx.dir,
					"loose.key",
					rotateMasterKeyTestRaw(0x62),
					0o644,
					"hex",
				)
				return keyFile.path, rotateMasterKeyRawKeyNeedles(rotateMasterKeyTestRaw(0x62))
			},
			wantError: "permissions must be 0400 or 0600",
		},
		{
			name: "malformed content",
			buildKey: func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string) {
				bad := strings.Repeat("z", 64)
				path := writeRotateMasterKeyFile(t, fx.dir, "bad.key", bad+"\n", 0o600)
				return path, []string{bad}
			},
			wantError: "invalid certificate master key",
		},
		{
			name: "wrong decoded length",
			buildKey: func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string) {
				short := rotateMasterKeyTestRaw(0x62)[:31]
				text := hex.EncodeToString(short)
				path := writeRotateMasterKeyFile(t, fx.dir, "short.key", text+"\n", 0o600)
				return path, []string{text}
			},
			wantError: "want 32",
		},
		{
			name: "missing file",
			buildKey: func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string) {
				return filepath.Join(fx.dir, "missing.key"), nil
			},
			wantError: "inspect key file",
		},
		{
			name: "relative path",
			buildKey: func(t *testing.T, fx *rotateMasterKeyFixture) (string, []string) {
				return "relative.key", nil
			},
			wantError: "must be absolute",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(2))
			newKeyPath, extraSecrets := test.buildKey(t, fx)

			var stdout, stderr bytes.Buffer
			err := executeRotateMasterKeyCLI(
				[]string{
					"rotate-master-key",
					"--config", fx.configPath,
					"--new-master-key-file", newKeyPath,
				},
				&stdout,
				&stderr,
			)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want substring %q", err, test.wantError)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want diagnostic")
			}
			secrets := append(
				rotateMasterKeyRawKeyNeedles(fx.oldRaw),
				rotateMasterKeyRawKeyNeedles(rotateMasterKeyTestRaw(0x62))...,
			)
			secrets = append(secrets, extraSecrets...)
			for _, keyPEM := range fx.allKeyPEMs {
				secrets = append(secrets, rotateMasterKeyPEMNeedles(keyPEM)...)
			}
			assertRotateMasterKeyRedacted(t, "stdout", stdout.Bytes(), secrets...)
			assertRotateMasterKeyRedacted(t, "stderr", stderr.Bytes(), secrets...)

			after, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
			if !reflect.DeepEqual(after, fx.original) {
				t.Fatal("invalid new key modified certificate rows")
			}
			if len(audits) != 0 {
				t.Fatalf("audit count = %d, want 0", len(audits))
			}
			assertRotateMasterKeyFileUnchanged(t, fx.oldKeyFile)
		})
	}
}

func TestRotateMasterKeyCLIConfigErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	oldKeyFile := writeRotateMasterKeyKey(
		t,
		dir,
		"old.key",
		rotateMasterKeyTestRaw(0x31),
		0o400,
		"hex",
	)
	newKeyFile := writeRotateMasterKeyKey(
		t,
		dir,
		"new.key",
		rotateMasterKeyTestRaw(0x62),
		0o600,
		"base64",
	)
	missingConfig := filepath.Join(dir, "missing.yaml")

	tests := []struct {
		name       string
		configPath func(t *testing.T, dbPath string) string
		dbPath     func(t *testing.T, subdir string) string
		wantError  string
	}{
		{
			name: "missing master key file setting",
			configPath: func(t *testing.T, dbPath string) string {
				content := fmt.Sprintf(`control:
  listen: 127.0.0.1:8443
  database: %q
`, dbPath)
				return writeRotateMasterKeyFile(t, t.TempDir(), "waf.yaml", content, 0o600)
			},
			dbPath: func(t *testing.T, subdir string) string {
				return filepath.Join(subdir, "control.db")
			},
			wantError: "control.certificates.master_key_file is required",
		},
		{
			name: "unknown config field",
			configPath: func(t *testing.T, dbPath string) string {
				content := fmt.Sprintf(`control:
  listen: 127.0.0.1:8443
  database: %q
  bogus_field: true
  certificates:
    master_key_file: %q
`, dbPath, oldKeyFile.path)
				return writeRotateMasterKeyFile(t, t.TempDir(), "waf.yaml", content, 0o600)
			},
			dbPath: func(t *testing.T, subdir string) string {
				return filepath.Join(subdir, "control.db")
			},
			wantError: "bogus_field",
		},
		{
			name: "empty database setting",
			configPath: func(t *testing.T, dbPath string) string {
				content := fmt.Sprintf(`control:
  listen: 127.0.0.1:8443
  database: ""
  certificates:
    master_key_file: %q
`, oldKeyFile.path)
				return writeRotateMasterKeyFile(t, t.TempDir(), "waf.yaml", content, 0o600)
			},
			dbPath: func(t *testing.T, subdir string) string {
				return filepath.Join(subdir, "control.db")
			},
			wantError: "control.database must not be empty",
		},
		{
			name: "missing config file",
			configPath: func(t *testing.T, dbPath string) string {
				return missingConfig
			},
			dbPath: func(t *testing.T, subdir string) string {
				return filepath.Join(subdir, "control.db")
			},
			wantError: "open config",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			subdir := t.TempDir()
			dbPath := test.dbPath(t, subdir)
			configPath := test.configPath(t, dbPath)

			var stdout, stderr bytes.Buffer
			err := executeRotateMasterKeyCLI(
				[]string{
					"rotate-master-key",
					"--config", configPath,
					"--new-master-key-file", newKeyFile.path,
				},
				&stdout,
				&stderr,
			)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want substring %q", err, test.wantError)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want diagnostic")
			}
			if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
				t.Fatalf("config failure touched database path %s: %v", dbPath, statErr)
			}
			assertRotateMasterKeyFileUnchanged(t, oldKeyFile)
			assertRotateMasterKeyFileUnchanged(t, newKeyFile)
		})
	}
}

func TestRotateMasterKeyCLICorruptOrMismatchedRowLeavesAllUnchanged(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		corrupt   func(t *testing.T, records []store.Certificate, oldKey *certificate.MasterKey)
		wantError string
	}{
		{
			name: "corrupt ciphertext",
			corrupt: func(t *testing.T, records []store.Certificate, oldKey *certificate.MasterKey) {
				records[1].PrivateKeyCiphertext = []byte("corrupt-ciphertext")
			},
			wantError: "decrypt certificate",
		},
		{
			name: "mismatched private key",
			corrupt: func(t *testing.T, records []store.Certificate, oldKey *certificate.MasterKey) {
				otherSpecs := defaultRotateMasterKeySpecs(1)
				otherSpecs[0].id = "cert_other"
				otherSpecs[0].name = "other"
				other, _, _ := buildRotateMasterKeyRecords(
					t,
					t.TempDir(),
					oldKey,
					otherSpecs,
				)
				records[1].PrivateKeyCiphertext = other[0].PrivateKeyCiphertext
				records[1].EncryptionNonce = other[0].EncryptionNonce
			},
			wantError: "does not match",
		},
		{
			name: "malformed certificate PEM",
			corrupt: func(t *testing.T, records []store.Certificate, oldKey *certificate.MasterKey) {
				records[1].CertificatePEM = "-----BEGIN CERTIFICATE-----\nnot-valid\n-----END CERTIFICATE-----\n"
			},
			wantError: "validate certificate",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "control.db")
			certRoot := filepath.Join(dir, "certs")
			oldRaw := rotateMasterKeyTestRaw(0x31)
			oldKeyFile := writeRotateMasterKeyKey(t, dir, "old.key", oldRaw, 0o400, "hex")
			configPath := writeRotateMasterKeyConfig(t, dir, dbPath, oldKeyFile.path)
			records, _, allKeyPEMs := buildRotateMasterKeyRecords(
				t,
				certRoot,
				oldKeyFile.key,
				defaultRotateMasterKeySpecs(2),
			)
			test.corrupt(t, records, oldKeyFile.key)
			original := createRotateMasterKeyRecords(t, dbPath, records)
			newRaw := rotateMasterKeyTestRaw(0x62)
			newKeyFile := writeRotateMasterKeyKey(t, dir, "new.key", newRaw, 0o600, "base64")

			var stdout, stderr bytes.Buffer
			err := executeRotateMasterKeyCLI(
				[]string{
					"rotate-master-key",
					"--config", configPath,
					"--new-master-key-file", newKeyFile.path,
				},
				&stdout,
				&stderr,
			)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want substring %q", err, test.wantError)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want diagnostic")
			}
			secrets := append(
				rotateMasterKeyRawKeyNeedles(oldRaw),
				rotateMasterKeyRawKeyNeedles(newRaw)...,
			)
			for _, keyPEM := range allKeyPEMs {
				secrets = append(secrets, rotateMasterKeyPEMNeedles(keyPEM)...)
			}
			assertRotateMasterKeyRedacted(t, "stdout", stdout.Bytes(), secrets...)
			assertRotateMasterKeyRedacted(t, "stderr", stderr.Bytes(), secrets...)

			after, audits := inspectRotateMasterKeyDB(t, dbPath)
			if !reflect.DeepEqual(after, original) {
				t.Fatal("corrupt row failure modified certificate rows")
			}
			if len(audits) != 0 {
				t.Fatalf("audit count = %d, want 0", len(audits))
			}
			assertRotateMasterKeyFileUnchanged(t, oldKeyFile)
			assertRotateMasterKeyFileUnchanged(t, newKeyFile)
		})
	}
}

func TestRotateMasterKeyCLIDatabaseFailuresRollback(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		triggerSQL string
		wantError  string
	}{
		{
			name: "certificate update failure midway",
			triggerSQL: `
				CREATE TRIGGER reject_second_certificate_rotation
				BEFORE UPDATE ON certificates
				WHEN OLD.id = 'cert_rotate_02'
				BEGIN
					SELECT RAISE(ABORT, 'injected certificate update failure');
				END
			`,
			wantError: "injected certificate update failure",
		},
		{
			name: "audit insert failure",
			triggerSQL: `
				CREATE TRIGGER reject_master_key_rotation_audit
				BEFORE INSERT ON audit_logs
				BEGIN
					SELECT RAISE(ABORT, 'injected audit insert failure');
				END
			`,
			wantError: "injected audit insert failure",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			fx := newRotateMasterKeyFixture(t, defaultRotateMasterKeySpecs(2))
			rawDB := openRotateMasterKeyRawDB(t, fx.dbPath)
			if _, err := rawDB.ExecContext(t.Context(), test.triggerSQL); err != nil {
				_ = rawDB.Close()
				t.Fatalf("create failure trigger: %v", err)
			}
			if err := rawDB.Close(); err != nil {
				t.Fatalf("close raw db: %v", err)
			}
			newRaw := rotateMasterKeyTestRaw(0x62)
			newKeyFile := writeRotateMasterKeyKey(t, fx.dir, "new.key", newRaw, 0o600, "hex")

			var stdout, stderr bytes.Buffer
			err := executeRotateMasterKeyCLI(
				[]string{
					"rotate-master-key",
					"--config", fx.configPath,
					"--new-master-key-file", newKeyFile.path,
				},
				&stdout,
				&stderr,
			)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error = %v, want substring %q", err, test.wantError)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want diagnostic")
			}
			secrets := append(
				rotateMasterKeyRawKeyNeedles(fx.oldRaw),
				rotateMasterKeyRawKeyNeedles(newRaw)...,
			)
			for _, keyPEM := range fx.allKeyPEMs {
				secrets = append(secrets, rotateMasterKeyPEMNeedles(keyPEM)...)
			}
			assertRotateMasterKeyRedacted(t, "stdout", stdout.Bytes(), secrets...)
			assertRotateMasterKeyRedacted(t, "stderr", stderr.Bytes(), secrets...)

			after, audits := inspectRotateMasterKeyDB(t, fx.dbPath)
			if !reflect.DeepEqual(after, fx.original) {
				t.Fatal("database failure did not roll back certificate rows")
			}
			if len(audits) != 0 {
				t.Fatalf("audit count = %d, want 0", len(audits))
			}
			assertRotateMasterKeyFileUnchanged(t, fx.oldKeyFile)
			assertRotateMasterKeyFileUnchanged(t, newKeyFile)
		})
	}
}
