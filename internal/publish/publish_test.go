package publish_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/publish"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/pkg/pack"
	"github.com/0waf/0waf/pkg/policy"
	"github.com/0waf/0waf/tests/renderfixture"
)

var evaluationTime = time.Date(2026, 12, 14, 10, 30, 0, 0, time.UTC)

func TestPreviewDeterministicAndHashStable(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	first, err := preview(input)
	if err != nil {
		t.Fatalf("Preview first: %v", err)
	}
	second, err := preview(input)
	if err != nil {
		t.Fatalf("Preview second: %v", err)
	}

	if !bytes.Equal(first.PackBytes, second.PackBytes) {
		t.Fatal("repeated preview produced different pack bytes")
	}
	if !bytes.Equal(first.ConfigBytes, second.ConfigBytes) {
		t.Fatal("repeated preview produced different config bytes")
	}
	if !bytes.Equal(first.ManifestBytes, second.ManifestBytes) {
		t.Fatal("repeated preview produced different manifest bytes")
	}
	if first.PackSHA256 != second.PackSHA256 ||
		first.ConfigSHA256 != second.ConfigSHA256 ||
		first.ManifestSHA256 != second.ManifestSHA256 {
		t.Fatalf("repeated preview hashes differ:\nfirst:  %+v\nsecond: %+v", first, second)
	}
	if first.PackName != second.PackName ||
		first.ConfigName != second.ConfigName ||
		first.ManifestName != second.ManifestName {
		t.Fatalf("repeated preview names differ")
	}

	document := input.Policy
	direct, err := pack.CompileV2At(pack.Policy{
		Sites: []pack.Site{{
			ID:     input.Site.ID,
			Policy: &document,
			Rules:  input.Rules,
		}},
	}, input.EvaluationTime)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	if !bytes.Equal(first.PackBytes, direct.Bytes) {
		t.Fatal("plan pack bytes do not match the Pack v2 compiler output")
	}
	if first.PackFormatVersion != pack.FormatVersionV2 {
		t.Fatalf("pack format version = %d", first.PackFormatVersion)
	}

	assertHash(t, first.PackSHA256)
	assertHash(t, first.ConfigSHA256)
	assertHash(t, first.ManifestSHA256)
	if first.PackName != "sha256-"+strings.TrimPrefix(first.PackSHA256, "sha256:")+".pack" {
		t.Fatalf("pack name = %q", first.PackName)
	}
	if first.ConfigName != "sha256-"+strings.TrimPrefix(first.ConfigSHA256, "sha256:")+".conf" {
		t.Fatalf("config name = %q", first.ConfigName)
	}
	if !bytes.Contains(first.ConfigBytes, []byte("waf_pack "+input.PackPath+";")) {
		t.Fatalf("config does not reference the explicit global pack path:\n%s", first.ConfigBytes)
	}

	manifest := first.Manifest
	if manifest.SchemaVersion != publish.PlanSchemaVersion {
		t.Fatalf("manifest schema version = %d", manifest.SchemaVersion)
	}
	if len(manifest.SiteIDs) != 1 || manifest.SiteIDs[0] != input.Site.ID {
		t.Fatalf("manifest site ids = %v", manifest.SiteIDs)
	}
	if manifest.PackSHA256 != first.PackSHA256 ||
		manifest.ConfigSHA256 != first.ConfigSHA256 ||
		manifest.PackPath != input.PackPath {
		t.Fatalf("manifest = %+v", manifest)
	}
	if manifest.PackSizeBytes != len(first.PackBytes) ||
		manifest.ConfigSizeBytes != len(first.ConfigBytes) {
		t.Fatalf("manifest sizes do not match artifact sizes")
	}
	if bytes.Contains(first.ManifestBytes, []byte("created_at")) ||
		bytes.Contains(first.ManifestBytes, []byte("evaluation_time")) {
		t.Fatalf("manifest contains non-deterministic metadata:\n%s", first.ManifestBytes)
	}

	metadataOnly := input
	metadataOnly.CreatedAt = evaluationTime.Add(72 * time.Hour)
	third, err := preview(metadataOnly)
	if err != nil {
		t.Fatalf("Preview metadata-only change: %v", err)
	}
	if !bytes.Equal(first.PackBytes, third.PackBytes) ||
		!bytes.Equal(first.ConfigBytes, third.ConfigBytes) ||
		!bytes.Equal(first.ManifestBytes, third.ManifestBytes) {
		t.Fatal("created_at metadata changed hashed plan bytes")
	}
	if !first.CreatedAt.IsZero() || !third.CreatedAt.Equal(metadataOnly.CreatedAt) {
		t.Fatalf("created_at metadata = %v, %v", first.CreatedAt, third.CreatedAt)
	}

	otherRoot := t.TempDir()
	otherPackPath := filepath.Join(otherRoot, "packs", "other.pack")
	otherPathInput := input
	otherPathInput.ArtifactRoot = otherRoot
	otherPathInput.PackPath = otherPackPath
	otherPath, err := preview(otherPathInput)
	if err != nil {
		t.Fatalf("Preview other pack path: %v", err)
	}
	if !bytes.Equal(first.PackBytes, otherPath.PackBytes) ||
		first.PackSHA256 != otherPath.PackSHA256 {
		t.Fatal("pack bytes depend on the artifact path")
	}
	if first.ConfigSHA256 == otherPath.ConfigSHA256 {
		t.Fatal("config hash should include the explicit waf_pack path")
	}
}

func TestPreviewDisabledEmptySectionsWithoutVulnRules(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	input.Rules = nil
	input.Policy.Allowlist = policy.DefaultAllowlist()
	input.Policy.HTTP.Enabled = false
	input.Policy.Exceptions = policy.DefaultExceptions()
	input.Policy.WAF.Vuln.Enabled = false
	input.Policy.WAF.Vuln.RuleOverrides = map[string]bool{}

	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	payload := plan.PackBytes[pack.HeaderSize:]
	if len(payload) < 4 {
		t.Fatalf("pack payload is too short: %d", len(payload))
	}
	if sites := binary.LittleEndian.Uint32(payload[:4]); sites != 1 {
		t.Fatalf("site count = %d", sites)
	}
	idLength := int(binary.LittleEndian.Uint16(payload[4:6]))
	if idLength != len(input.Site.ID) {
		t.Fatalf("site id length = %d", idLength)
	}
	coreOffset := 6 + idLength
	flagsOffset := coreOffset + 3
	if got := payload[flagsOffset]; got != pack.SiteFlagCommonEnabled {
		t.Fatalf(
			"site flags = 0x%02x, want common enabled and vuln disabled (0x%02x)",
			got,
			pack.SiteFlagCommonEnabled,
		)
	}
	rulesOffset := coreOffset + 8 + 4 + 4 + 4 + 8
	if got := binary.LittleEndian.Uint32(payload[rulesOffset : rulesOffset+4]); got != 0 {
		t.Fatalf("literal rule count = %d, want 0", got)
	}
	if got := v2SectionCount(t, plan.PackBytes); got != 0 {
		t.Fatalf("extension section count = %d, want 0", got)
	}
	if bytes.Contains(plan.PackBytes, []byte("vuln")) ||
		bytes.Contains(plan.PackBytes, []byte("rule_override")) {
		t.Fatal("pack contains vuln rule material")
	}
}

func TestPreviewRejectsBrokenReferences(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		mutate    func(*previewInput)
		wantError string
	}{
		{
			name: "missing listener",
			mutate: func(input *previewInput) {
				input.ListenerIDs = []string{"listener_missing"}
			},
			wantError: "unknown listener",
		},
		{
			name: "duplicate listener id",
			mutate: func(input *previewInput) {
				input.Listeners = append(input.Listeners, input.Listeners[0])
			},
			wantError: "duplicate listener id",
		},
		{
			name: "no enabled upstream",
			mutate: func(input *previewInput) {
				for index := range input.Upstream.Servers {
					input.Upstream.Servers[index].Enabled = false
				}
			},
			wantError: "at least one enabled upstream",
		},
		{
			name: "certificate on HTTP-only site",
			mutate: func(input *previewInput) {
				input.CertificateID = "cert_01jtest"
			},
			wantError: "requires at least one HTTPS listener",
		},
		{
			name: "HTTPS site without certificate id",
			mutate: func(input *previewInput) {
				input.Listeners[0].Protocol = domain.ProtocolHTTPS
				input.CertificateID = ""
			},
			wantError: "requires certificate_id",
		},
		{
			name: "HTTPS site certificate not in sources",
			mutate: func(input *previewInput) {
				input.Listeners[0].Protocol = domain.ProtocolHTTPS
				input.CertificateID = "cert_missing"
			},
			wantError: "has no certificate source",
		},
		{
			name: "unreferenced certificate source",
			mutate: func(input *previewInput) {
				input.Certificates = []publish.CertificateSource{{
					CertificateID:  "cert_01jtest",
					SourceCertPath: "/var/lib/waf/artifacts/certs/cert_01jtest/fullchain.pem",
					SourceKeyPath:  "/var/lib/waf/artifacts/certs/cert_01jtest/key.pem",
					CertSHA256:     "sha256:" + strings.Repeat("a", 64),
					CertSizeBytes:  1,
					KeySHA256:      "sha256:" + strings.Repeat("b", 64),
					KeySizeBytes:   1,
				}}
			},
			wantError: "not referenced by any site",
		},
		{
			name: "duplicate host binding across sites",
			mutate: func(input *previewInput) {
				// Covered by PreviewMultiSite; ensure single-site config still
				// validates a repeated listener id rather than silently dropping it.
				input.ListenerIDs = []string{"listener_http", "listener_http"}
			},
			wantError: "duplicate listener id",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := validInput(t)
			test.mutate(&input)
			_, err := preview(input)
			if err == nil {
				t.Fatal("Preview unexpectedly succeeded")
			}
			if !errors.Is(err, publish.ErrInvalidInput) {
				t.Fatalf("Preview error = %v, want ErrInvalidInput", err)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Preview error = %v, want %q", err, test.wantError)
			}
		})
	}
}

func TestPreviewAllowsUnboundSiteAndWildcardListener(t *testing.T) {
	t.Parallel()

	unbound := validInput(t)
	unbound.ListenerIDs = nil
	unbound.Listeners = nil
	plan, err := preview(unbound)
	if err != nil {
		t.Fatalf("Preview unbound site: %v", err)
	}
	if len(plan.Manifest.SiteIDs) != 1 || plan.Manifest.SiteIDs[0] != unbound.Site.ID {
		t.Fatalf("manifest site ids = %v", plan.Manifest.SiteIDs)
	}
	config := string(plan.ConfigBytes)
	if strings.Contains(config, "waf_site ") || strings.Contains(config, "upstream site_demo") {
		t.Fatalf("unbound site rendered business NGINX config:\n%s", config)
	}
	if !strings.Contains(config, "waf_status;") || !strings.Contains(config, "waf_metrics;") {
		t.Fatalf("unbound site config missing diagnostics server:\n%s", config)
	}

	wildcard := validInput(t)
	wildcard.Listeners[0].BindAddress = ""
	wildcardPlan, err := preview(wildcard)
	if err != nil {
		t.Fatalf("Preview wildcard listener: %v", err)
	}
	wildcardConfig := combinedConfigText(wildcardPlan)
	if !strings.Contains(wildcardConfig, "listen 8080;") ||
		strings.Contains(wildcardConfig, "listen 127.0.0.1:8080;") {
		t.Fatalf("wildcard listener config mismatch:\n%s", wildcardConfig)
	}
}

func TestPreviewRejectsMalformedInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		mutate    func(*previewInput)
		wantError string
		wantIs    error
	}{
		{
			name: "missing site id",
			mutate: func(input *previewInput) {
				input.Site.ID = ""
			},
			wantError: "site.id",
		},
		{
			name: "missing evaluation time",
			mutate: func(input *previewInput) {
				input.EvaluationTime = time.Time{}
			},
			wantError: "evaluation_time",
		},
		{
			name: "malformed policy mode",
			mutate: func(input *previewInput) {
				input.Policy.Mode = "invalid"
			},
			wantError: "mode",
		},
		{
			name: "malformed policy body",
			mutate: func(input *previewInput) {
				input.Policy.WAF.Body.WindowBytes = 1
			},
			wantError: "window_bytes",
		},
		{
			name: "malformed listener address",
			mutate: func(input *previewInput) {
				input.Listeners[0].BindAddress = "localhost"
			},
			wantError: "bind_address",
		},
		{
			name: "duplicate listener address",
			mutate: func(input *previewInput) {
				duplicate := input.Listeners[0]
				duplicate.ID = "listener_duplicate"
				input.Listeners = append(input.Listeners, duplicate)
			},
			wantError: "duplicate listen address",
		},
		{
			name: "missing host",
			mutate: func(input *previewInput) {
				input.Host = ""
			},
			wantError: "host",
		},
		{
			name: "wildcard host",
			mutate: func(input *previewInput) {
				input.Host = "*.example.com"
			},
			wantError: "host",
		},
		{
			name: "missing upstream servers",
			mutate: func(input *previewInput) {
				input.Upstream.Servers = nil
			},
			wantError: "at least one upstream server",
		},
		{
			name: "relative pack path",
			mutate: func(input *previewInput) {
				input.PackPath = "packs/site.pack"
			},
			wantError: "absolute",
		},
		{
			name: "pack path outside artifact root",
			mutate: func(input *previewInput) {
				input.PackPath = filepath.Join(filepath.Dir(input.ArtifactRoot), "outside.pack")
			},
			wantError: "outside the artifact root",
			wantIs:    publish.ErrPathOutsideRoot,
		},
		{
			name: "duplicate upstream address",
			mutate: func(input *previewInput) {
				duplicate := input.Upstream.Servers[0]
				input.Upstream.Servers = append(
					input.Upstream.Servers,
					duplicate,
				)
			},
			wantError: "duplicate upstream address",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := validInput(t)
			test.mutate(&input)
			_, err := preview(input)
			if err == nil {
				t.Fatal("Preview unexpectedly succeeded")
			}
			if !errors.Is(err, publish.ErrInvalidInput) {
				t.Fatalf("Preview error = %v, want ErrInvalidInput", err)
			}
			if test.wantIs != nil && !errors.Is(err, test.wantIs) {
				t.Fatalf("Preview error = %v, want errors.Is(%v)", err, test.wantIs)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Preview error = %v, want %q", err, test.wantError)
			}
		})
	}
}

func TestPreviewEvaluationTimeFiltersExpiredRules(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	expiresAt := "2026-12-15T00:00:00Z"
	input.Policy.HTTP.Enabled = false
	input.Policy.Allowlist.Enabled = true
	input.Policy.Allowlist.Rules = []policy.AllowlistRule{{
		ID:         "allow_demo",
		CIDR:       "203.0.113.0/24",
		Path:       policy.PathSelector{Type: policy.PathAny},
		Methods:    []string{"GET"},
		ExpiresAt:  &expiresAt,
		BypassMask: policy.BypassCommon,
		Enabled:    true,
	}}

	before, err := preview(input)
	if err != nil {
		t.Fatalf("Preview before expiry: %v", err)
	}
	if got := v2SectionCount(t, before.PackBytes); got != 1 {
		t.Fatalf("section count before expiry = %d, want 1", got)
	}

	afterInput := input
	afterInput.EvaluationTime = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	after, err := preview(afterInput)
	if err != nil {
		t.Fatalf("Preview after expiry: %v", err)
	}
	if got := v2SectionCount(t, after.PackBytes); got != 0 {
		t.Fatalf("section count after expiry = %d, want 0", got)
	}
	if before.PackSHA256 == after.PackSHA256 {
		t.Fatal("evaluation time did not change the pack hash for an expiring rule")
	}
}

func TestPreviewRendersOnlySupportedDirectives(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	allConfig := combinedConfigBytes(plan)
	if err := renderfixture.ValidateDirectives(allConfig); err != nil {
		t.Fatalf("ValidateDirectives: %v", err)
	}
	if err := renderfixture.ValidateStatusGuard(
		plan.ConfigBytes,
		input.DiagnosticsStatusPath,
	); err != nil {
		t.Fatalf("ValidateStatusGuard: %v", err)
	}
	if err := renderfixture.ValidateMetricsGuard(
		plan.ConfigBytes,
		nginxconf.DefaultMetricsPath,
	); err != nil {
		t.Fatalf("ValidateMetricsGuard: %v", err)
	}

	text := string(allConfig)
	for _, want := range []string{
		"waf_pack " + input.PackPath + ";",
		"waf_metrics_zone waf_metrics 1m;",
		"map $http_upgrade $waf_connection_upgrade {",
		"upstream site_demo {",
		"server 10.0.0.12:8080 weight=200 max_fails=3 fail_timeout=10s;",
		"location / {",
		"waf_site site_demo;",
		"waf_mode observe;",
		"waf_body_mode stream;",
		"waf_body_window 64k;",
		"waf_body_overlap 4k;",
		"waf_body_stream_limit 16m;",
		"waf_stream_forward off;",
		"client_max_body_size 16m;",
		"proxy_request_buffering on;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $host;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $waf_connection_upgrade;",
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"proxy_send_timeout 3600s;",
		"proxy_pass http://site_demo;",
		"allow 127.0.0.1;",
		"allow ::1;",
		"deny all;",
		"waf_status;",
		"location = " + nginxconf.DefaultStatusPath + " {",
		"location = " + nginxconf.DefaultMetricsPath + " {",
		"waf_metrics;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered config missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{
		"# Generated by wafd",
		"http {",
		"waf_fail_mode",
		"default_server",
		"location = / {",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("rendered config contains unsupported material %q:\n%s", forbidden, text)
		}
	}
}

func TestPreviewConfigArtifactIsInnerHTTPBody(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if !bytes.HasPrefix(plan.ConfigBytes, []byte("    waf_pack "+input.PackPath+";\n")) {
		t.Fatalf("config artifact does not start with inner waf_pack directive:\n%s", plan.ConfigBytes)
	}
	if !bytes.HasSuffix(plan.ConfigBytes, []byte("}\n")) {
		t.Fatalf("config artifact does not end with a closing block brace:\n%s", plan.ConfigBytes)
	}
	if bytes.Contains(plan.ConfigBytes, []byte("http {")) ||
		bytes.Contains(plan.ConfigBytes, []byte("# Generated by wafd")) {
		t.Fatalf("config artifact contains an outer wrapper or header:\n%s", plan.ConfigBytes)
	}
	if !bytes.Contains(plan.ConfigBytes, []byte("waf_status;")) ||
		!bytes.Contains(plan.ConfigBytes, []byte("waf_metrics_zone waf_metrics 1m;")) ||
		!bytes.Contains(plan.ConfigBytes, []byte("map $http_upgrade $waf_connection_upgrade {")) ||
		!bytes.Contains(plan.ConfigBytes, []byte("location = /__waf/metrics {")) ||
		!bytes.Contains(plan.ConfigBytes, []byte("waf_metrics;")) {
		t.Fatalf("config artifact is missing expected inner directives:\n%s", plan.ConfigBytes)
	}
	if len(plan.SiteConfigs) != 1 {
		t.Fatalf("site configs = %d, want 1", len(plan.SiteConfigs))
	}
	siteConfig := plan.SiteConfigs[0].Bytes
	for _, wanted := range [][]byte{
		[]byte("upstream site_demo {"),
		[]byte("server {"),
		[]byte("location / {"),
		[]byte("proxy_pass http://site_demo;"),
		[]byte("waf_mode observe;"),
	} {
		if !bytes.Contains(siteConfig, wanted) {
			t.Fatalf("site config missing %q:\n%s", wanted, siteConfig)
		}
	}
	wantHash := planConfigSHA(plan)
	if plan.ConfigSHA256 != wantHash || plan.Manifest.ConfigSHA256 != wantHash {
		t.Fatalf("config sha256 = %q, manifest = %q, computed = %q",
			plan.ConfigSHA256, plan.Manifest.ConfigSHA256, wantHash)
	}
}

func TestPreviewConfigGoldenBytesAndHash(t *testing.T) {
	t.Parallel()

	const root = "/var/lib/waf/e2e-artifacts"
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	const expectedConfig = `    waf_pack /var/lib/waf/e2e-artifacts/packs/sha256-site_demo.pack;
    waf_metrics_zone waf_metrics 1m;
    map $http_upgrade $waf_connection_upgrade {
        default upgrade;
        '' '';
    }

    server {
        listen 127.0.0.1:18080;
        server_name _;

        location = /__waf/status {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_status;
        }

        location = /__waf/metrics {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_metrics;
        }
    }
`
	const expectedSiteConfig = `
    upstream site_demo {
        least_conn;
        server 10.0.0.11:8080 weight=100 max_fails=3 fail_timeout=10s;
        server 10.0.0.12:8080 weight=200 max_fails=3 fail_timeout=10s;
    }

    server {
        listen 127.0.0.1:8080;
        server_name www.example.com;

        location / {
            waf_site site_demo;
            waf_mode observe;
            waf_body_mode stream;
            waf_body_window 64k;
            waf_body_overlap 4k;
            waf_body_stream_limit 16m;
            waf_stream_forward off;
            client_max_body_size 16m;
            proxy_request_buffering on;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $waf_connection_upgrade;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_buffering off;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            proxy_pass http://site_demo;
        }
    }
`
	const expectedHash = "sha256:d7396ad45c5c6a272b38f93f97db070d1f2771f87438331afbdcfd4bd24d6153"
	const expectedPackHash = "sha256:def85ce8e9703967a48b6630e81bae7c421cb3c093a5b5a8ab57260f5164915d"
	const expectedManifestHash = "sha256:83c70ac3a6fabb4b7ac3cf2fc7b5397233b1f92374e44ae6c47fa9c9194032f9"
	const expectedPackSize = 208

	if string(plan.ConfigBytes) != expectedConfig {
		t.Fatalf(
			"config bytes do not match golden:\n--- got ---\n%s\n--- want ---\n%s",
			plan.ConfigBytes,
			expectedConfig,
		)
	}
	if plan.ConfigSHA256 != expectedHash ||
		plan.Manifest.ConfigSHA256 != expectedHash {
		t.Fatalf(
			"config sha256 = %q, manifest = %q, want %q",
			plan.ConfigSHA256,
			plan.Manifest.ConfigSHA256,
			expectedHash,
		)
	}
	if plan.Manifest.ConfigSizeBytes != len(expectedConfig) {
		t.Fatalf(
			"manifest config size = %d, want %d",
			plan.Manifest.ConfigSizeBytes,
			len(expectedConfig),
		)
	}
	if len(plan.SiteConfigs) != 1 ||
		plan.SiteConfigs[0].Name != "site_demo.conf" ||
		string(plan.SiteConfigs[0].Bytes) != expectedSiteConfig {
		t.Fatalf("site config bytes do not match golden: %+v", plan.SiteConfigs)
	}
	if plan.ConfigName != "sha256-d7396ad45c5c6a272b38f93f97db070d1f2771f87438331afbdcfd4bd24d6153.conf" {
		t.Fatalf("config name = %q", plan.ConfigName)
	}
	if plan.PackSHA256 != expectedPackHash ||
		plan.Manifest.PackSHA256 != expectedPackHash {
		t.Fatalf(
			"pack sha256 = %q, manifest = %q, want %q",
			plan.PackSHA256,
			plan.Manifest.PackSHA256,
			expectedPackHash,
		)
	}
	if len(plan.PackBytes) != expectedPackSize ||
		plan.Manifest.PackSizeBytes != expectedPackSize {
		t.Fatalf(
			"pack size = %d, manifest = %d, want %d",
			len(plan.PackBytes),
			plan.Manifest.PackSizeBytes,
			expectedPackSize,
		)
	}
	if plan.ManifestSHA256 != expectedManifestHash {
		t.Fatalf("manifest sha256 = %q, want %q", plan.ManifestSHA256, expectedManifestHash)
	}

	repeated, err := preview(input)
	if err != nil {
		t.Fatalf("Preview repeated: %v", err)
	}
	if !bytes.Equal(plan.ConfigBytes, repeated.ConfigBytes) ||
		!bytes.Equal(plan.ManifestBytes, repeated.ManifestBytes) ||
		plan.ConfigSHA256 != repeated.ConfigSHA256 ||
		plan.ManifestSHA256 != repeated.ManifestSHA256 {
		t.Fatalf("repeated publish preview is not deterministic")
	}
}

func TestPreviewRendersConfiguredUpstreamHost(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	input.UpstreamHost = "Origin.EXAMPLE:8443"
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if len(plan.SiteConfigs) != 1 {
		t.Fatalf("site configs = %d, want 1", len(plan.SiteConfigs))
	}
	text := string(plan.SiteConfigs[0].Bytes)
	if !strings.Contains(text, "            proxy_set_header Host origin.example:8443;\n") {
		t.Fatalf("site config missing configured upstream Host:\n%s", text)
	}
	if strings.Contains(text, "            proxy_set_header Host $host;\n") {
		t.Fatalf("site config kept default upstream Host despite override:\n%s", text)
	}
}

func TestPreviewRendersHTTPSUpstreamOptions(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	disabled := false
	input.Document.Upstream.Protocol = domain.ProtocolHTTPS
	input.Document.Upstream.ProxySSLServerName = &disabled
	input.Document.Upstream.ProxySSLVerify = &disabled
	input.Document.Upstream.ProxySSLName = "Origin.Example."
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	text := string(plan.SiteConfigs[0].Bytes)
	for _, want := range []string{
		"            proxy_set_header Host $host;\n",
		"            proxy_ssl_server_name off;\n",
		"            proxy_ssl_verify off;\n",
		"            proxy_ssl_name origin.example;\n",
		"            proxy_pass https://site_demo;\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("HTTPS upstream preview missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "proxy_pass http://") {
		t.Fatalf("HTTPS upstream preview contains HTTP proxy_pass:\n%s", text)
	}
}

func TestPreviewDoesNotWriteAndWritePlanIsSafe(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	assertDirEntries(t, root, 0)

	written, err := publish.WritePlan(root, plan)
	if err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	if written.Root != root {
		t.Fatalf("written root = %q, want %q", written.Root, root)
	}
	if written.PackPath != plan.PackPath {
		t.Fatalf("written pack path = %q, want %q", written.PackPath, plan.PackPath)
	}
	if written.PackPath != plan.Manifest.PackPath {
		t.Fatalf(
			"written pack path = %q, manifest pack path = %q",
			written.PackPath,
			plan.Manifest.PackPath,
		)
	}
	assertDirEntries(t, root, 4)

	assertWrittenFile(t, root, written.PackPath, plan.PackBytes)
	assertWrittenFile(t, root, written.ConfigPath, plan.ConfigBytes)
	assertWrittenFile(t, root, written.ManifestPath, plan.ManifestBytes)
	if len(written.ConfigFiles) != len(plan.SiteConfigs) || len(plan.SiteConfigs) != 1 {
		t.Fatalf("written config files = %+v, plan site configs = %d", written.ConfigFiles, len(plan.SiteConfigs))
	}
	assertWrittenFile(t, root, written.ConfigFiles[0].Path, plan.SiteConfigs[0].Bytes)
	if _, err := os.Stat(filepath.Join(root, plan.PackName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("content-addressed pack name was written at the artifact root: %v", err)
	}
	if written.PackSHA256 != plan.PackSHA256 ||
		written.ConfigSHA256 != plan.ConfigSHA256 ||
		written.ManifestSHA256 != plan.ManifestSHA256 {
		t.Fatalf("written hashes = %+v", written)
	}

	var decoded publish.Manifest
	manifestBytes, err := os.ReadFile(written.ManifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if err := json.Unmarshal(manifestBytes, &decoded); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if decoded.PackSHA256 != plan.PackSHA256 ||
		decoded.ConfigSHA256 != plan.ConfigSHA256 {
		t.Fatalf("decoded manifest = %+v", decoded)
	}
	if decoded.PackPath != written.PackPath {
		t.Fatalf(
			"decoded manifest pack path = %q, written pack path = %q",
			decoded.PackPath,
			written.PackPath,
		)
	}

	if _, err := publish.WritePlan(root, plan); !errors.Is(err, publish.ErrArtifactExists) {
		t.Fatalf("second WritePlan error = %v, want ErrArtifactExists", err)
	}
}

func TestWritePlanDoesNotOverwriteExistingFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	existing := filepath.Join(root, plan.ConfigName)
	if err := os.WriteFile(existing, []byte("sentinel\n"), 0o600); err != nil {
		t.Fatalf("seed existing artifact: %v", err)
	}

	if _, err := publish.WritePlan(root, plan); !errors.Is(err, publish.ErrArtifactExists) {
		t.Fatalf("WritePlan error = %v, want ErrArtifactExists", err)
	}
	data, err := os.ReadFile(existing)
	if err != nil {
		t.Fatalf("read existing artifact: %v", err)
	}
	if string(data) != "sentinel\n" {
		t.Fatalf("existing artifact was overwritten: %q", data)
	}
	if _, err := os.Stat(plan.PackPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pack created by failed WritePlan still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, plan.ManifestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("manifest created by failed WritePlan still exists: %v", err)
	}
	assertDirEntries(t, root, 1)
}

func TestWritePlanCreatesNestedPackPathAndMatchesManifest(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	input.PackPath = filepath.Join(root, "packs", "2026", "12", "site.pack")
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	written, err := publish.WritePlan(root, plan)
	if err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	if written.PackPath != plan.PackPath ||
		written.PackPath != plan.Manifest.PackPath {
		t.Fatalf(
			"written=%q plan=%q manifest=%q",
			written.PackPath,
			plan.PackPath,
			plan.Manifest.PackPath,
		)
	}
	assertWrittenFile(t, root, written.PackPath, plan.PackBytes)
	if !bytes.Contains(plan.ConfigBytes, []byte("waf_pack "+plan.PackPath+";")) {
		t.Fatalf("rendered config does not reference the installed pack path:\n%s", plan.ConfigBytes)
	}
	for _, directory := range []string{
		filepath.Join(root, "packs"),
		filepath.Join(root, "packs", "2026"),
		filepath.Join(root, "packs", "2026", "12"),
	} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatalf("stat pack parent %s: %v", directory, err)
		}
		if !info.IsDir() {
			t.Fatalf("pack parent %s is not a directory", directory)
		}
	}

	if _, err := publish.WritePlan(root, plan); !errors.Is(err, publish.ErrArtifactExists) {
		t.Fatalf("second WritePlan error = %v, want ErrArtifactExists", err)
	}
	data, err := os.ReadFile(plan.PackPath)
	if err != nil {
		t.Fatalf("read pack after no-overwrite attempt: %v", err)
	}
	if !bytes.Equal(data, plan.PackBytes) {
		t.Fatal("pack content changed after no-overwrite attempt")
	}
}

func TestWritePlanRejectsPackPathSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("parent symlink", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		input := validInputAt(root)
		plan, err := preview(input)
		if err != nil {
			t.Fatalf("Preview: %v", err)
		}

		outside := t.TempDir()
		packParent := filepath.Dir(plan.PackPath)
		if err := os.Symlink(outside, packParent); err != nil {
			t.Skipf("symlink is unavailable: %v", err)
		}
		if _, err := publish.WritePlan(root, plan); !errors.Is(err, publish.ErrInvalidInput) {
			t.Fatalf("WritePlan error = %v, want ErrInvalidInput", err)
		}
		if _, err := os.Stat(filepath.Join(outside, filepath.Base(plan.PackPath))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pack was written through the parent symlink: %v", err)
		}
	})

	t.Run("target symlink", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		input := validInputAt(root)
		plan, err := preview(input)
		if err != nil {
			t.Fatalf("Preview: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(plan.PackPath), 0o750); err != nil {
			t.Fatalf("create pack parent: %v", err)
		}
		target := filepath.Join(t.TempDir(), "outside.pack")
		if err := os.WriteFile(target, []byte("outside\n"), 0o600); err != nil {
			t.Fatalf("write outside target: %v", err)
		}
		if err := os.Symlink(target, plan.PackPath); err != nil {
			t.Skipf("symlink is unavailable: %v", err)
		}
		if _, err := publish.WritePlan(root, plan); !errors.Is(err, publish.ErrArtifactExists) {
			t.Fatalf("WritePlan error = %v, want ErrArtifactExists", err)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("read outside target: %v", err)
		}
		if string(data) != "outside\n" {
			t.Fatalf("outside target changed: %q", data)
		}
	})
}

func TestWritePlanRejectsTamperedPlanAndUnsafeRoot(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}

	tampered := plan
	tampered.SiteConfigs = append([]publish.SiteConfig(nil), plan.SiteConfigs...)
	tampered.SiteConfigs[0].Bytes = append([]byte(nil), plan.SiteConfigs[0].Bytes...)
	tampered.SiteConfigs[0].Bytes[0] ^= 0xff
	if _, err := publish.WritePlan(root, tampered); !errors.Is(err, publish.ErrInvalidInput) {
		t.Fatalf("tampered WritePlan error = %v, want ErrInvalidInput", err)
	}
	assertDirEntries(t, root, 0)

	if _, err := publish.WritePlan("relative-root", plan); !errors.Is(err, publish.ErrInvalidInput) {
		t.Fatalf("relative root error = %v, want ErrInvalidInput", err)
	}
	if _, err := publish.WritePlan(t.TempDir(), plan); !errors.Is(err, publish.ErrInvalidInput) {
		t.Fatalf("mismatched root error = %v, want ErrInvalidInput", err)
	}
	if _, err := publish.WritePlan(filepath.Join(root, "missing"), plan); err == nil {
		t.Fatal("WritePlan unexpectedly created a missing root")
	}

	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlink is unavailable: %v", err)
	}
	if _, err := publish.WritePlan(link, plan); !errors.Is(err, publish.ErrInvalidInput) {
		t.Fatalf("symlink root error = %v, want ErrInvalidInput", err)
	}
}

func TestPreviewRuntimeAndPolicyRevisionChangeOnlyConfig(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	baseline, err := preview(input)
	if err != nil {
		t.Fatalf("Preview baseline: %v", err)
	}

	configured := input
	configured.Runtime = nginxconf.Runtime{
		EventSocket: "/run/waf/events.sock",
		CCZoneName:  "waf_cc",
		CCZoneSize:  "16m",
		GeoIPDB:     "/etc/waf/geoip/ip-country.mmdb",
		TrustedProxies: []string{
			"2001:db8::/32",
			"10.0.0.1/8",
		},
	}
	configured.PolicyRevision = 17

	plan, err := preview(configured)
	if err != nil {
		t.Fatalf("Preview configured: %v", err)
	}

	if !bytes.Equal(plan.PackBytes, baseline.PackBytes) ||
		plan.PackSHA256 != baseline.PackSHA256 ||
		plan.PackName != baseline.PackName {
		t.Fatal("runtime settings or policy revision changed the pack artifact")
	}
	if bytes.Equal(plan.ConfigBytes, baseline.ConfigBytes) ||
		plan.ConfigSHA256 == baseline.ConfigSHA256 {
		t.Fatal("runtime settings and policy revision did not change the rendered config")
	}

	wantConfigHash := planConfigSHA(plan)
	if plan.ConfigSHA256 != wantConfigHash ||
		plan.Manifest.ConfigSHA256 != wantConfigHash {
		t.Fatalf(
			"config sha256 = %q, manifest = %q, want %q",
			plan.ConfigSHA256,
			plan.Manifest.ConfigSHA256,
			wantConfigHash,
		)
	}
	if plan.Manifest.PackSHA256 != baseline.Manifest.PackSHA256 ||
		plan.ManifestSHA256 == baseline.ManifestSHA256 {
		t.Fatalf(
			"manifest pack hash/bytes changed unexpectedly: baseline=%+v configured=%+v",
			baseline.Manifest,
			plan.Manifest,
		)
	}
	if plan.Manifest.ConfigSizeBytes != len(plan.ConfigBytes) ||
		plan.Manifest.PackSizeBytes != baseline.Manifest.PackSizeBytes {
		t.Fatalf("manifest sizes = %+v", plan.Manifest)
	}

	text := combinedConfigText(plan)
	orderedDirectives := []string{
		"    waf_event_socket /run/waf/events.sock;\n",
		"    waf_cc_zone waf_cc 16m;\n",
		"    waf_geoip /etc/waf/geoip/ip-country.mmdb;\n",
		"    waf_trusted_proxy 10.0.0.0/8;\n",
		"    waf_trusted_proxy 2001:db8::/32;\n",
	}
	last := -1
	for _, want := range orderedDirectives {
		index := strings.Index(text, want)
		if index < 0 {
			t.Fatalf("configured config missing %q:\n%s", want, text)
		}
		if index <= last {
			t.Fatalf("configured config directive %q is out of order:\n%s", want, text)
		}
		last = index
	}
	if got := strings.Count(text, "            waf_policy_revision 17;\n"); got != 1 {
		t.Fatalf("waf_policy_revision count = %d, want 1:\n%s", got, text)
	}
	if err := renderfixture.ValidateDirectives(combinedConfigBytes(plan)); err != nil {
		t.Fatalf("ValidateDirectives: %v", err)
	}

	reordered := configured
	reordered.Runtime.TrustedProxies = []string{
		"10.0.0.0/8",
		"2001:DB8::/32",
	}
	repeated, err := preview(reordered)
	if err != nil {
		t.Fatalf("Preview reordered: %v", err)
	}
	if !bytes.Equal(repeated.ConfigBytes, plan.ConfigBytes) ||
		!bytes.Equal(repeated.PackBytes, plan.PackBytes) ||
		repeated.ConfigSHA256 != plan.ConfigSHA256 ||
		repeated.ManifestSHA256 != plan.ManifestSHA256 {
		t.Fatal("reordered equivalent runtime settings changed the preview plan")
	}
}

func TestPreviewRejectsInvalidRuntimeAndPolicyRevision(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		mutate    func(*previewInput)
		wantError string
	}{
		{
			name: "negative policy revision",
			mutate: func(input *previewInput) {
				input.PolicyRevision = -1
			},
			wantError: "policy_revision",
		},
		{
			name: "relative event socket",
			mutate: func(input *previewInput) {
				input.Runtime.EventSocket = "run/waf/events.sock"
			},
			wantError: "event_socket",
		},
		{
			name: "cc zone name without size",
			mutate: func(input *previewInput) {
				input.Runtime.CCZoneName = "waf_cc"
			},
			wantError: "cc_zone_name",
		},
		{
			name: "invalid cc zone size",
			mutate: func(input *previewInput) {
				input.Runtime.CCZoneName = "waf_cc"
				input.Runtime.CCZoneSize = "1k"
			},
			wantError: "cc_zone_size",
		},
		{
			name: "relative geoip db",
			mutate: func(input *previewInput) {
				input.Runtime.GeoIPDB = "geoip/country.mmdb"
			},
			wantError: "geoip_db",
		},
		{
			name: "invalid trusted proxy",
			mutate: func(input *previewInput) {
				input.Runtime.TrustedProxies = []string{"not-a-cidr"}
			},
			wantError: "trusted_proxies",
		},
		{
			name: "duplicate trusted proxy",
			mutate: func(input *previewInput) {
				input.Runtime.TrustedProxies = []string{"10.0.0.0/8", "10.0.0.1/8"}
			},
			wantError: "trusted_proxies",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := validInput(t)
			test.mutate(&input)
			_, err := preview(input)
			if err == nil {
				t.Fatal("Preview unexpectedly succeeded")
			}
			if !errors.Is(err, publish.ErrInvalidInput) {
				t.Fatalf("Preview error = %v, want ErrInvalidInput", err)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Preview error = %v, want substring %q", err, test.wantError)
			}
		})
	}
}

func validInput(t *testing.T) previewInput {
	t.Helper()
	return validInputAt(t.TempDir())
}

func validInputAt(root string) previewInput {
	doc := policy.Default()
	doc.HTTP.Enabled = true
	doc.WAF.Vuln.Enabled = false
	return previewInput{
		Site: publish.Site{
			ID:   "site_demo",
			Name: "Demo Site",
		},
		Document: siteconfig.Document{
			SchemaVersion: siteconfig.SchemaVersion,
			ListenerIDs:   []string{"listener_http"},
			Host:          "www.example.com",
			Upstream: siteconfig.UpstreamPool{
				Algorithm: domain.AlgorithmLeastConn,
				HealthCheck: &domain.HealthCheck{
					MaxFails:    3,
					FailTimeout: "10s",
				},
				Servers: []siteconfig.Upstream{
					{Address: "10.0.0.11:8080", Weight: 100, Enabled: true},
					{Address: "10.0.0.12:8080", Weight: 200, Enabled: true},
				},
			},
			Policy: doc,
		},
		Rules: []pack.Rule{{
			RuleID:  "demo.literal.block",
			Literal: "demo-block",
			Status:  403,
			Stage:   pack.StageWAFCommon,
		}},
		Listeners: []domain.Listener{{
			ID:          "listener_http",
			BindAddress: "127.0.0.1",
			Port:        8080,
			Protocol:    domain.ProtocolHTTP,
		}},
		ArtifactRoot:          root,
		PackPath:              filepath.Join(root, "packs", "sha256-site_demo.pack"),
		DiagnosticsStatusPath: "/__waf/status",
		EvaluationTime:        evaluationTime,
	}
}

func assertHash(t *testing.T, value string) {
	t.Helper()
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		t.Fatalf("hash = %q", value)
	}
	for _, character := range value[len("sha256:"):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			t.Fatalf("hash %q is not lowercase hex", value)
		}
	}
}

func planConfigFiles(plan publish.Plan) []nginxconf.ConfigFile {
	files := make([]nginxconf.ConfigFile, 0, len(plan.SiteConfigs))
	for _, site := range plan.SiteConfigs {
		files = append(files, nginxconf.ConfigFile{
			Name:   site.Name,
			SiteID: site.SiteID,
			Body:   site.Bytes,
		})
	}
	return files
}

func planConfigSHA(plan publish.Plan) string {
	return nginxconf.ConfigSHA256(plan.ConfigBytes, planConfigFiles(plan))
}

func combinedConfigBytes(plan publish.Plan) []byte {
	data := append([]byte(nil), plan.ConfigBytes...)
	for _, site := range plan.SiteConfigs {
		data = append(data, '\n')
		data = append(data, site.Bytes...)
	}
	return data
}

func combinedConfigText(plan publish.Plan) string {
	return string(combinedConfigBytes(plan))
}

func v2SectionCount(t *testing.T, packBytes []byte) uint32 {
	t.Helper()
	payload := packBytes[pack.HeaderSize:]
	offset := 0
	read := func(size int) []byte {
		t.Helper()
		if offset+size > len(payload) {
			t.Fatalf("truncated pack payload at offset %d", offset)
		}
		value := payload[offset : offset+size]
		offset += size
		return value
	}
	readUint16 := func() uint16 {
		return binary.LittleEndian.Uint16(read(2))
	}
	readUint32 := func() uint32 {
		return binary.LittleEndian.Uint32(read(4))
	}

	siteCount := readUint32()
	for site := uint32(0); site < siteCount; site++ {
		idLength := int(readUint16())
		read(idLength)
		read(12)        // mode, fail mode, block level, flags, family mask, body fields
		read(4 + 4 + 8) // window, overlap, stream limit
		ruleCount := readUint32()
		for rule := uint32(0); rule < ruleCount; rule++ {
			literalLength := int(readUint16())
			read(literalLength)
			read(2 + 1 + 1) // status, stage, reserved
			ruleIDLength := int(readUint16())
			read(ruleIDLength)
		}
	}
	return readUint32()
}

func assertDirEntries(t *testing.T, root string, want int) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read dir %s: %v", root, err)
	}
	if len(entries) != want {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("directory %s entries = %v, want %d", root, names, want)
	}
}

func assertWrittenFile(t *testing.T, root, path string, want []byte) {
	t.Helper()
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatalf("written path %q is outside root %q", path, root)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("%s mode = %04o, want 0640", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("%s content does not match the plan", path)
	}
}
