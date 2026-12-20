package publish_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/publish"
)

func TestPreviewMultiSiteListenerOnlyBaseline(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	plan, err := publish.PreviewMultiSite(publish.MultiSiteInput{
		Listeners: []domain.Listener{{
			ID:          "listener_http",
			BindAddress: "0.0.0.0",
			Port:        8080,
			Protocol:    domain.ProtocolHTTP,
		}},
		ArtifactRoot:   root,
		PackPath:       filepath.Join(root, "packs", "baseline.pack"),
		EvaluationTime: now,
	})
	if err != nil {
		t.Fatalf("PreviewMultiSite baseline: %v", err)
	}
	if len(plan.Manifest.SiteIDs) != 0 {
		t.Fatalf("baseline manifest site_ids = %v, want empty", plan.Manifest.SiteIDs)
	}
	if plan.PackFormatVersion != 2 || len(plan.PackBytes) == 0 {
		t.Fatalf("baseline pack format=%d size=%d", plan.PackFormatVersion, len(plan.PackBytes))
	}
	text := string(plan.ConfigBytes)
	if !strings.Contains(text, "waf_pack "+filepath.Join(root, "packs", "baseline.pack")+";") {
		t.Fatalf("baseline config missing pack directive:\n%s", text)
	}
	if !strings.Contains(text, "listen 0.0.0.0:8080;") ||
		!strings.Contains(text, "return 404;") {
		t.Fatalf("baseline config missing placeholder server:\n%s", text)
	}
	canonical, err := publish.ParseManifest(plan.ManifestBytes)
	if err != nil {
		t.Fatalf("ParseManifest baseline: %v", err)
	}
	if len(canonical.SiteIDs) != 0 {
		t.Fatalf("parsed baseline site_ids = %v", canonical.SiteIDs)
	}
}
