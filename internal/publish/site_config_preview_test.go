package publish_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/publish"
)

func TestPreviewSiteConfigMatchesPublishedSiteFile(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	input.PolicyRevision = 7
	input.CustomConfig = "add_header X-Preview yes always;\nlocation = /health { return 200; }"
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if len(plan.SiteConfigs) != 1 {
		t.Fatalf("site configs = %d, want 1", len(plan.SiteConfigs))
	}

	sitePreview, err := publish.PreviewSiteConfig(
		input.Site.ID,
		7,
		input.Document,
		input.Listeners,
		input.CertificateInstallRoot,
		input.ArtifactRoot,
		blockpage.Document{},
	)
	if err != nil {
		t.Fatalf("PreviewSiteConfig: %v", err)
	}
	if sitePreview.SiteID != input.Site.ID ||
		sitePreview.Revision != 7 ||
		sitePreview.Filename != input.Site.ID+".conf" ||
		!strings.HasPrefix(sitePreview.SHA256, "sha256:") {
		t.Fatalf("preview metadata = %+v", sitePreview)
	}
	if !bytes.Equal([]byte(sitePreview.Content), plan.SiteConfigs[0].Bytes) {
		t.Fatalf(
			"preview content differs from published site file:\n--- preview ---\n%s\n--- published ---\n%s",
			sitePreview.Content,
			plan.SiteConfigs[0].Bytes,
		)
	}
	if !strings.Contains(sitePreview.Content, input.CustomConfig) ||
		!strings.Contains(sitePreview.Content, "waf_policy_revision 7;") {
		t.Fatalf("preview content missing custom config or revision:\n%s", sitePreview.Content)
	}

	invalid := input.Document
	invalid.CustomConfig = "location /broken {"
	if _, err := publish.PreviewSiteConfig(
		input.Site.ID,
		7,
		invalid,
		input.Listeners,
		input.CertificateInstallRoot,
		input.ArtifactRoot,
		blockpage.Document{},
	); err == nil || !strings.Contains(err.Error(), "custom_config") {
		t.Fatalf("invalid custom config error = %v", err)
	}

	invalidCert := input.Document
	invalidCert.CertificateID = "cert_orphan"
	if _, err := publish.PreviewSiteConfig(
		input.Site.ID,
		7,
		invalidCert,
		input.Listeners,
		input.CertificateInstallRoot,
		input.ArtifactRoot,
		blockpage.Document{},
	); err == nil || !strings.Contains(err.Error(), "requires at least one HTTPS listener") {
		t.Fatalf("orphan certificate error = %v", err)
	}

	httpsInput := validInput(t)
	installRoot := filepath.Join(t.TempDir(), "install")
	httpsInput.CertificateInstallRoot = installRoot
	httpsInput.ListenerIDs = []string{"listener_https"}
	httpsInput.CertificateID = "cert_01jhistorical"
	httpsInput.Listeners = []domain.Listener{{
		ID:          "listener_https",
		BindAddress: "127.0.0.1",
		Port:        8443,
		Protocol:    domain.ProtocolHTTPS,
	}}
	httpsPreview, err := publish.PreviewSiteConfig(
		httpsInput.Site.ID,
		7,
		httpsInput.Document,
		httpsInput.Listeners,
		httpsInput.CertificateInstallRoot,
		httpsInput.ArtifactRoot,
		blockpage.Document{},
	)
	if err != nil {
		t.Fatalf("PreviewSiteConfig with historical certificate: %v", err)
	}
	wantCertPath := filepath.Join(
		installRoot,
		"certs",
		httpsInput.CertificateID,
		"fullchain.pem",
	)
	if !strings.Contains(httpsPreview.Content, wantCertPath) {
		t.Fatalf("preview missing historical certificate path %q:\n%s",
			wantCertPath, httpsPreview.Content)
	}
	if _, err := preview(httpsInput); err == nil ||
		!strings.Contains(err.Error(), "has no certificate source") {
		t.Fatalf("live preview without certificate source error = %v", err)
	}
}
