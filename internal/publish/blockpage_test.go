package publish_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/publish"
)

func TestPreviewMultiSiteWritesBlockPageArtifacts(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validMultiSiteInput(root)
	globalHTML := "<h1>global blocked</h1>"
	globalBanHTML := "<h1>global banned</h1>"
	siteBHTML := "<h1>site b blocked</h1>"
	input.BlockPage = blockpage.Document{
		SchemaVersion: blockpage.SchemaVersion,
		Enabled:       true,
		Pages: map[string]blockpage.Page{
			blockpage.SceneDefault: {HTML: globalHTML},
			blockpage.SceneBan:     {HTML: globalBanHTML},
		},
	}
	input.Sites[1].BlockPage = &blockpage.Override{
		Mode: blockpage.ModeCustom,
		Pages: map[string]blockpage.Page{
			blockpage.SceneDefault: {HTML: siteBHTML},
		},
	}

	plan, err := publish.PreviewMultiSite(input)
	if err != nil {
		t.Fatalf("PreviewMultiSite: %v", err)
	}
	if len(plan.Pages) != 3 {
		t.Fatalf("plan pages = %d, want 3: %+v", len(plan.Pages), plan.Pages)
	}
	var manifest map[string]any
	if err := json.Unmarshal(plan.ManifestBytes, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	for key := range manifest {
		if strings.Contains(strings.ToLower(key), "page") {
			t.Fatalf("manifest unexpectedly includes page field %q: %s", key, plan.ManifestBytes)
		}
	}
	for index, page := range plan.Pages {
		if index > 0 && plan.Pages[index-1].Name >= page.Name {
			t.Fatalf("plan pages are not sorted: %+v", plan.Pages)
		}
		if page.Path != filepath.Join(root, "pages", page.Name) {
			t.Fatalf("page path = %q, want under artifacts pages", page.Path)
		}
		if !strings.HasPrefix(page.Name, "sha256-") || !strings.HasSuffix(page.Name, ".html") {
			t.Fatalf("page name = %q", page.Name)
		}
	}

	siteConfigs := make([]string, len(plan.SiteConfigs))
	for i, site := range plan.SiteConfigs {
		siteConfigs[i] = string(site.Bytes)
	}
	var siteAConfig, siteBConfig string
	for _, site := range plan.SiteConfigs {
		switch site.SiteID {
		case "site_a":
			siteAConfig = string(site.Bytes)
		case "site_b":
			siteBConfig = string(site.Bytes)
		}
	}
	if siteAConfig == "" || siteBConfig == "" {
		t.Fatalf("missing site configs: %v", siteConfigs)
	}
	if strings.Count(siteAConfig, "waf_block_page ") != 3 {
		t.Fatalf("site_a block page count = %d:\n%s",
			strings.Count(siteAConfig, "waf_block_page "), siteAConfig)
	}
	if strings.Count(siteBConfig, "waf_block_page ") != 3 {
		t.Fatalf("site_b block page count = %d:\n%s",
			strings.Count(siteBConfig, "waf_block_page "), siteBConfig)
	}

	// Site A inherits global default/ban and falls back to default for cc.
	// Site B overrides only default, so all scenes use the site default page.
	var siteBDefaultPath string
	for _, page := range plan.Pages {
		if bytes.Equal(page.Bytes, []byte(siteBHTML)) {
			siteBDefaultPath = page.Path
		}
	}
	if siteBDefaultPath == "" {
		t.Fatalf("site B page not found in plan: %+v", plan.Pages)
	}
	for _, scene := range []string{"default", "ban", "cc"} {
		want := "waf_block_page " + scene + " " + siteBDefaultPath + ";"
		if !strings.Contains(siteBConfig, want) {
			t.Fatalf("site_b config missing %q:\n%s", want, siteBConfig)
		}
	}
	if !strings.Contains(siteAConfig, "waf_block_page default "+filepath.Join(root, "pages")+"/sha256-") ||
		!strings.Contains(siteAConfig, "waf_block_page ban "+filepath.Join(root, "pages")+"/sha256-") {
		t.Fatalf("site_a config missing global page directives:\n%s", siteAConfig)
	}

	written, err := publish.WritePlan(root, plan)
	if err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	if written.ConfigSHA256 != plan.ConfigSHA256 {
		t.Fatalf("written config sha mismatch")
	}
	for _, page := range plan.Pages {
		data, err := os.ReadFile(page.Path)
		if err != nil {
			t.Fatalf("read page artifact %s: %v", page.Path, err)
		}
		if !bytes.Equal(data, page.Bytes) {
			t.Fatalf("page artifact bytes mismatch for %s", page.Path)
		}
	}

	// PreviewSiteConfig must match the published site file byte-for-byte.
	sitePreview, err := publish.PreviewSiteConfig(
		"site_a",
		1,
		input.Sites[0].Document,
		input.Listeners,
		input.CertificateInstallRoot,
		root,
		input.BlockPage,
	)
	if err != nil {
		t.Fatalf("PreviewSiteConfig: %v", err)
	}
	if sitePreview.Content != siteAConfig {
		t.Fatalf("site preview does not match published config:\n--- preview ---\n%s\n--- published ---\n%s",
			sitePreview.Content, siteAConfig)
	}

	// Page content changes must change the config hash and artifact path.
	changed := input
	changed.BlockPage = input.BlockPage
	changed.BlockPage.Pages = map[string]blockpage.Page{
		blockpage.SceneDefault: {HTML: "<h1>global blocked v2</h1>"},
		blockpage.SceneBan:     {HTML: globalBanHTML},
	}
	changedPlan, err := publish.PreviewMultiSite(changed)
	if err != nil {
		t.Fatalf("PreviewMultiSite changed: %v", err)
	}
	if changedPlan.ConfigSHA256 == plan.ConfigSHA256 {
		t.Fatal("block page change did not change ConfigSHA256")
	}

	// Disabled global pages with inheriting sites produce no page directives.
	noPages := validMultiSiteInput(root)
	noPagesPlan, err := publish.PreviewMultiSite(noPages)
	if err != nil {
		t.Fatalf("PreviewMultiSite no pages: %v", err)
	}
	if len(noPagesPlan.Pages) != 0 {
		t.Fatalf("unexpected pages without config: %+v", noPagesPlan.Pages)
	}
	for _, site := range noPagesPlan.SiteConfigs {
		if strings.Contains(string(site.Bytes), "waf_block_page") {
			t.Fatalf("unexpected waf_block_page directive:\n%s", site.Bytes)
		}
	}
}

func TestPreviewMultiSiteRejectsMoreThan256UniquePages(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validMultiSiteInput(root)
	basePolicy := input.Sites[0].Document.Policy
	input.Sites = nil
	for index := 0; index < blockpage.MaxUniquePageFiles+1; index++ {
		doc := testSiteDocument(
			fmt.Sprintf("s%d.example.test", index),
			[]string{"listener_http"},
			"10.0.0.1:8080",
			basePolicy,
		)
		doc.BlockPage = &blockpage.Override{
			Mode: blockpage.ModeCustom,
			Pages: map[string]blockpage.Page{
				blockpage.SceneDefault: {
					HTML: fmt.Sprintf("<h1>page %d</h1>", index),
				},
			},
		}
		input.Sites = append(input.Sites, publish.SiteInput{
			Site:           publish.Site{ID: fmt.Sprintf("site_%03d", index)},
			Document:       doc,
			PolicyRevision: 1,
		})
	}
	input.TargetSiteID = input.Sites[0].Site.ID
	_, err := publish.PreviewMultiSite(input)
	if err == nil || !strings.Contains(err.Error(), "exceed 256 unique files") {
		t.Fatalf("PreviewMultiSite error = %v, want unique page limit error", err)
	}
}
