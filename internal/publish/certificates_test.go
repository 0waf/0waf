package publish_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/publish"
)

func TestPreviewCertificateBoundListenerRendersInstallPathsAndManifest(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	certID := "cert_publish_bound"
	installRoot := filepath.Join(t.TempDir(), "install")
	sourceDir := filepath.Join(t.TempDir(), "materialized", certID)
	addBoundCertificateListener(&input, certID)
	input.CertificateInstallRoot = installRoot
	input.Certificates = []publish.CertificateSource{{
		CertificateID:  certID,
		SourceCertPath: filepath.Join(sourceDir, "fullchain.pem"),
		SourceKeyPath:  filepath.Join(sourceDir, "key.pem"),
		CertSHA256:     "sha256:" + strings.Repeat("a", 64),
		CertSizeBytes:  1234,
		KeySHA256:      "sha256:" + strings.Repeat("b", 64),
		KeySizeBytes:   567,
	}}

	first, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	targetCert := filepath.Join(installRoot, "certs", certID, "fullchain.pem")
	targetKey := filepath.Join(installRoot, "certs", certID, "key.pem")
	configBytes := combinedConfigBytes(first)
	for _, wanted := range []string{
		"ssl_certificate " + targetCert + ";",
		"ssl_certificate_key " + targetKey + ";",
	} {
		if !bytes.Contains(configBytes, []byte(wanted)) {
			t.Fatalf("config missing %q:\n%s", wanted, configBytes)
		}
	}
	if bytes.Contains(configBytes, []byte(sourceDir)) {
		t.Fatalf("config references control materialized source path:\n%s", configBytes)
	}
	if len(first.Manifest.Certificates) != 1 {
		t.Fatalf("manifest certificates = %+v", first.Manifest.Certificates)
	}
	got := first.Manifest.Certificates[0]
	want := publish.CertificateInstall{
		CertificateID:         certID,
		SourceCertificatePath: filepath.Join(sourceDir, "fullchain.pem"),
		SourceKeyPath:         filepath.Join(sourceDir, "key.pem"),
		TargetCertificatePath: targetCert,
		TargetKeyPath:         targetKey,
		CertificateSHA256:     "sha256:" + strings.Repeat("a", 64),
		CertificateSizeBytes:  1234,
		KeySHA256:             "sha256:" + strings.Repeat("b", 64),
		KeySizeBytes:          567,
	}
	if got != want {
		t.Fatalf("manifest certificate = %+v, want %+v", got, want)
	}
	if bytes.Contains(first.ManifestBytes, []byte("created_at")) ||
		bytes.Contains(first.ManifestBytes, []byte("evaluation_time")) {
		t.Fatalf("manifest contains non-deterministic metadata:\n%s", first.ManifestBytes)
	}

	repeated, err := preview(input)
	if err != nil {
		t.Fatalf("repeated Preview: %v", err)
	}
	if repeated.ConfigSHA256 != first.ConfigSHA256 ||
		repeated.ManifestSHA256 != first.ManifestSHA256 ||
		!bytes.Equal(repeated.ConfigBytes, first.ConfigBytes) ||
		!bytes.Equal(repeated.ManifestBytes, first.ManifestBytes) {
		t.Fatal("certificate-bound preview is not deterministic")
	}

	parsed, err := publish.ParseManifest(first.ManifestBytes)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if len(parsed.Certificates) != 1 || parsed.Certificates[0] != want {
		t.Fatalf("parsed manifest certificates = %+v", parsed.Certificates)
	}

	if _, err := publish.WritePlan(input.ArtifactRoot, first); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
}

func TestPreviewHTTPOnlySiteHashesUnchangedByInstallRoot(t *testing.T) {
	t.Parallel()

	base := validInput(t)
	withoutInstallRoot, err := preview(base)
	if err != nil {
		t.Fatalf("Preview HTTP-only: %v", err)
	}
	if len(withoutInstallRoot.Manifest.Certificates) != 0 {
		t.Fatalf("HTTP-only site produced certificate installs: %+v", withoutInstallRoot.Manifest.Certificates)
	}

	withInstallRoot := base
	withInstallRoot.CertificateInstallRoot = filepath.Join(t.TempDir(), "install")
	got, err := preview(withInstallRoot)
	if err != nil {
		t.Fatalf("Preview HTTP-only with install root: %v", err)
	}
	if got.ConfigSHA256 != withoutInstallRoot.ConfigSHA256 ||
		got.ManifestSHA256 != withoutInstallRoot.ManifestSHA256 {
		t.Fatalf(
			"HTTP-only site hashes changed with install root: config %s/%s manifest %s/%s",
			got.ConfigSHA256,
			withoutInstallRoot.ConfigSHA256,
			got.ManifestSHA256,
			withoutInstallRoot.ManifestSHA256,
		)
	}
}

func TestPreviewRejectsInvalidCertificateInputs(t *testing.T) {
	t.Parallel()

	validSource := func(t *testing.T) publish.CertificateSource {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "materialized", "cert_bound")
		return publish.CertificateSource{
			CertificateID:  "cert_bound",
			SourceCertPath: filepath.Join(dir, "fullchain.pem"),
			SourceKeyPath:  filepath.Join(dir, "key.pem"),
			CertSHA256:     "sha256:" + strings.Repeat("a", 64),
			CertSizeBytes:  100,
			KeySHA256:      "sha256:" + strings.Repeat("b", 64),
			KeySizeBytes:   50,
		}
	}
	baseBound := func(t *testing.T) previewInput {
		t.Helper()
		input := validInput(t)
		addBoundCertificateListener(&input, "cert_bound")
		input.CertificateInstallRoot = filepath.Join(t.TempDir(), "install")
		input.Certificates = []publish.CertificateSource{validSource(t)}
		return input
	}

	tests := []struct {
		name   string
		mutate func(t *testing.T, input *previewInput)
	}{
		{
			name: "missing source",
			mutate: func(_ *testing.T, input *previewInput) {
				input.Certificates = nil
			},
		},
		{
			name: "duplicate source",
			mutate: func(t *testing.T, input *previewInput) {
				input.Certificates = append(input.Certificates, input.Certificates[0])
			},
		},
		{
			name: "unreferenced source",
			mutate: func(t *testing.T, input *previewInput) {
				src := validSource(t)
				src.CertificateID = "cert_extra"
				dir := filepath.Join(t.TempDir(), "cert_extra")
				src.SourceCertPath = filepath.Join(dir, "fullchain.pem")
				src.SourceKeyPath = filepath.Join(dir, "key.pem")
				input.Certificates = append(input.Certificates, src)
			},
		},
		{
			name: "missing install root",
			mutate: func(_ *testing.T, input *previewInput) {
				input.CertificateInstallRoot = ""
			},
		},
		{
			name: "relative install root",
			mutate: func(_ *testing.T, input *previewInput) {
				input.CertificateInstallRoot = "relative/install"
			},
		},
		{
			name: "wrong source filename",
			mutate: func(t *testing.T, input *previewInput) {
				input.Certificates[0].SourceCertPath = filepath.Join(
					filepath.Dir(input.Certificates[0].SourceCertPath),
					"wrong.pem",
				)
			},
		},
		{
			name: "bad certificate digest",
			mutate: func(_ *testing.T, input *previewInput) {
				input.Certificates[0].CertSHA256 = "not-a-digest"
			},
		},
		{
			name: "zero key size",
			mutate: func(_ *testing.T, input *previewInput) {
				input.Certificates[0].KeySizeBytes = 0
			},
		},
		{
			name: "oversized certificate",
			mutate: func(_ *testing.T, input *previewInput) {
				input.Certificates[0].CertSizeBytes = publish.MaxCertificateSizeBytes + 1
			},
		},
		{
			name: "certificate id without HTTPS listener",
			mutate: func(_ *testing.T, input *previewInput) {
				input.ListenerIDs = []string{"listener_http"}
			},
		},
		{
			name: "HTTPS listener without certificate id",
			mutate: func(_ *testing.T, input *previewInput) {
				input.CertificateID = ""
			},
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input := baseBound(t)
			tt.mutate(t, &input)
			if _, err := preview(input); !errors.Is(err, publish.ErrInvalidInput) {
				t.Fatalf("Preview error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestReadCertificateSource(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "certs")
	certID := "cert_read_source"
	dir := filepath.Join(root, certID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	certBytes := []byte("-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n")
	keyBytes := []byte("-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n")
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certBytes, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	source, err := publish.ReadCertificateSource(root, certID, dir, certPath, keyPath)
	if err != nil {
		t.Fatalf("ReadCertificateSource: %v", err)
	}
	certSum := sha256.Sum256(certBytes)
	keySum := sha256.Sum256(keyBytes)
	if source.CertificateID != certID ||
		source.SourceCertPath != certPath ||
		source.SourceKeyPath != keyPath ||
		source.CertSHA256 != "sha256:"+hex.EncodeToString(certSum[:]) ||
		source.CertSizeBytes != int64(len(certBytes)) ||
		source.KeySHA256 != "sha256:"+hex.EncodeToString(keySum[:]) ||
		source.KeySizeBytes != int64(len(keyBytes)) {
		t.Fatalf("source = %+v", source)
	}

	t.Run("symlink source", func(t *testing.T) {
		t.Parallel()
		base := filepath.Join(t.TempDir(), "certs")
		dir := filepath.Join(base, certID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		outside := filepath.Join(t.TempDir(), "outside.pem")
		if err := os.WriteFile(outside, certBytes, 0o644); err != nil {
			t.Fatalf("write outside: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "fullchain.pem")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyBytes, 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if _, err := publish.ReadCertificateSource(
			base,
			certID,
			dir,
			filepath.Join(dir, "fullchain.pem"),
			filepath.Join(dir, "key.pem"),
		); err == nil {
			t.Fatal("ReadCertificateSource accepted a symlink source")
		}
	})

	t.Run("missing source", func(t *testing.T) {
		t.Parallel()
		base := filepath.Join(t.TempDir(), "certs")
		dir := filepath.Join(base, certID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if _, err := publish.ReadCertificateSource(
			base,
			certID,
			dir,
			filepath.Join(dir, "fullchain.pem"),
			filepath.Join(dir, "key.pem"),
		); err == nil {
			t.Fatal("ReadCertificateSource accepted missing source files")
		}
	})

	t.Run("oversized source", func(t *testing.T) {
		t.Parallel()
		base := filepath.Join(t.TempDir(), "certs")
		dir := filepath.Join(base, certID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		big := bytes.Repeat([]byte("a"), int(publish.MaxCertificateSizeBytes)+1)
		if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), big, 0o644); err != nil {
			t.Fatalf("write big cert: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyBytes, 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if _, err := publish.ReadCertificateSource(
			base,
			certID,
			dir,
			filepath.Join(dir, "fullchain.pem"),
			filepath.Join(dir, "key.pem"),
		); err == nil {
			t.Fatal("ReadCertificateSource accepted an oversized source file")
		}
	})

	t.Run("wrong materialized directory", func(t *testing.T) {
		t.Parallel()
		base := filepath.Join(t.TempDir(), "certs")
		dir := filepath.Join(base, certID)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		certPath := filepath.Join(dir, "fullchain.pem")
		keyPath := filepath.Join(dir, "key.pem")
		if err := os.WriteFile(certPath, certBytes, 0o644); err != nil {
			t.Fatalf("write cert: %v", err)
		}
		if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if _, err := publish.ReadCertificateSource(
			base,
			certID,
			filepath.Join(t.TempDir(), certID),
			certPath,
			keyPath,
		); err == nil {
			t.Fatal("ReadCertificateSource accepted a mismatched materialized directory")
		}
	})
}

func TestParseManifestRejectsInvalidCertificatesAndUnknownFields(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	certID := "cert_manifest"
	sourceDir := filepath.Join(t.TempDir(), "materialized", certID)
	addBoundCertificateListener(&input, certID)
	input.CertificateInstallRoot = filepath.Join(t.TempDir(), "install")
	input.Certificates = []publish.CertificateSource{{
		CertificateID:  certID,
		SourceCertPath: filepath.Join(sourceDir, "fullchain.pem"),
		SourceKeyPath:  filepath.Join(sourceDir, "key.pem"),
		CertSHA256:     "sha256:" + strings.Repeat("c", 64),
		CertSizeBytes:  10,
		KeySHA256:      "sha256:" + strings.Repeat("d", 64),
		KeySizeBytes:   20,
	}}
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if _, err := publish.ParseManifest(plan.ManifestBytes); err != nil {
		t.Fatalf("ParseManifest valid: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(plan.ManifestBytes, &decoded); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	certs, ok := decoded["certificates"].([]any)
	if !ok || len(certs) != 1 {
		t.Fatalf("manifest certificates = %#v", decoded["certificates"])
	}
	entry := certs[0].(map[string]any)
	entry["target_key_path"] = "/srv/other/key.pem"
	tampered, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal tampered: %v", err)
	}
	if _, err := publish.ParseManifest(tampered); err == nil {
		t.Fatal("ParseManifest accepted a target path outside <root>/certs/<id>")
	}

	decoded["extra"] = true
	extra, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal extra: %v", err)
	}
	if _, err := publish.ParseManifest(extra); err == nil {
		t.Fatal("ParseManifest accepted an unknown field")
	}
}

func addBoundCertificateListener(input *previewInput, certID string) {
	input.Listeners = append(input.Listeners, domain.Listener{
		ID:          "listener_https_bound",
		BindAddress: "127.0.0.1",
		Port:        8443,
		Protocol:    domain.ProtocolHTTPS,
	})
	input.ListenerIDs = append(input.ListenerIDs, "listener_https_bound")
	input.CertificateID = certID
}
