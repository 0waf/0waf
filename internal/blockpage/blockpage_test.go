package blockpage_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/blockpage"
)

func TestDocumentNormalizeAndCanonical(t *testing.T) {
	t.Parallel()

	doc, err := blockpage.Parse([]byte(`{
		"schema_version": 1,
		"enabled": true,
		"pages": {
			"default": {"html": "  <h1>blocked</h1>\r\n<p>try later</p>  "},
			"ban": {"html": "<h1>banned</h1>"}
		}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := doc.Pages["default"].HTML; got != "<h1>blocked</h1>\n<p>try later</p>" {
		t.Fatalf("normalized default html = %q", got)
	}
	if doc.Pages["cc"].HTML != "" {
		t.Fatalf("unexpected cc page: %+v", doc.Pages["cc"])
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	again, err := blockpage.Parse(canonical)
	if err != nil {
		t.Fatalf("Parse canonical: %v", err)
	}
	canonicalAgain, err := again.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON again: %v", err)
	}
	if !bytes.Equal(canonical, canonicalAgain) {
		t.Fatalf("canonical round trip differs:\n%s\n%s", canonical, canonicalAgain)
	}
	sha, err := doc.SHA256()
	if err != nil || len(sha) != 64 {
		t.Fatalf("SHA256 = %q, %v", sha, err)
	}
}

func TestDefaultIncludesBuiltInPageSet(t *testing.T) {
	t.Parallel()

	doc := blockpage.Default()
	if doc.SchemaVersion != blockpage.SchemaVersion || doc.Enabled {
		t.Fatalf("Default = %+v, want schema 1 and disabled", doc)
	}
	if len(doc.Pages) != 3 {
		t.Fatalf("Default pages = %d, want 3: %+v", len(doc.Pages), doc.Pages)
	}
	wantTitles := map[string]string{
		blockpage.SceneDefault: "请求已被拦截",
		blockpage.SceneBan:     "访问已被暂时限制",
		blockpage.SceneCC:      "访问过于频繁",
	}
	totalBytes := 0
	for scene, title := range wantTitles {
		page, ok := doc.Pages[scene]
		if !ok || page.HTML == "" {
			t.Fatalf("Default missing %s page: %+v", scene, doc.Pages)
		}
		if len(page.HTML) > blockpage.MaxPageBytes {
			t.Fatalf("%s page = %d bytes, want <= %d", scene, len(page.HTML), blockpage.MaxPageBytes)
		}
		if page.HTML != strings.TrimSpace(page.HTML) {
			t.Fatalf("%s page is not normalized", scene)
		}
		if !strings.Contains(page.HTML, "<title>"+title+"</title>") {
			t.Fatalf("%s page missing title %q", scene, title)
		}
		for _, forbidden := range []string{"<script", "<link", "<form", "http://", "https://"} {
			if strings.Contains(strings.ToLower(page.HTML), forbidden) {
				t.Fatalf("%s page contains forbidden %q", scene, forbidden)
			}
		}
		totalBytes += len(page.HTML)
	}
	if totalBytes > blockpage.MaxDocumentPageBytes {
		t.Fatalf("default pages total = %d bytes, want <= %d", totalBytes, blockpage.MaxDocumentPageBytes)
	}
	normalized, err := doc.Normalize()
	if err != nil {
		t.Fatalf("Normalize default: %v", err)
	}
	if _, err := normalized.CanonicalJSON(); err != nil {
		t.Fatalf("default CanonicalJSON: %v", err)
	}
}

func TestParseWithoutPagesDoesNotInjectDefaults(t *testing.T) {
	t.Parallel()

	if _, err := blockpage.Parse([]byte(`{"schema_version":1,"enabled":true}`)); err == nil ||
		!strings.Contains(err.Error(), "requires a non-empty pages.default") {
		t.Fatalf("Parse enabled without pages error = %v", err)
	}
	doc, err := blockpage.Parse([]byte(`{"schema_version":1,"enabled":false}`))
	if err != nil {
		t.Fatalf("Parse disabled without pages: %v", err)
	}
	if len(doc.Pages) != 0 {
		t.Fatalf("Parse disabled without pages injected defaults: %+v", doc.Pages)
	}
}

func TestDocumentValidation(t *testing.T) {
	t.Parallel()

	tooLong := strings.Repeat("a", blockpage.MaxPageBytes+1)
	cases := []struct {
		name string
		data string
		want string
	}{
		{name: "unknown field", data: `{"enabled":false,"pages":{},"extra":1}`, want: "unknown field"},
		{name: "unknown scene", data: `{"pages":{"other":{"html":"x"}}}`, want: "not a supported scene"},
		{name: "empty html", data: `{"pages":{"default":{"html":"  "}}}`, want: "must not be empty"},
		{name: "control char", data: "{\"pages\":{\"default\":{\"html\":\"a\\u0000b\"}}}", want: "control byte"},
		{name: "too long", data: `{"pages":{"default":{"html":"` + tooLong + `"}}}`, want: "exceeds"},
		{name: "enabled without default", data: `{"enabled":true,"pages":{}}`, want: "requires a non-empty pages.default"},
		{name: "enabled only ban", data: `{"enabled":true,"pages":{"ban":{"html":"x"}}}`, want: "requires a non-empty pages.default"},
		{name: "trailing json", data: `{"enabled":false,"pages":{}} {}`, want: "multiple JSON values"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := blockpage.Parse([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDisabledDocumentRetainsValidPages(t *testing.T) {
	t.Parallel()

	doc, err := blockpage.Parse([]byte(`{
		"enabled": false,
		"pages": {"default": {"html": "<h1>kept</h1>"}}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.Enabled || doc.Pages["default"].HTML != "<h1>kept</h1>" {
		t.Fatalf("disabled document = %+v", doc)
	}
	effective, err := blockpage.EffectivePages(doc, nil)
	if err != nil {
		t.Fatalf("EffectivePages: %v", err)
	}
	if len(effective) != 0 {
		t.Fatalf("disabled global pages resolved: %+v", effective)
	}
}

func TestOverrideAndEffectivePages(t *testing.T) {
	t.Parallel()

	global, err := blockpage.Parse([]byte(`{
		"enabled": true,
		"pages": {
			"default": {"html": "<h1>global default</h1>"},
			"ban": {"html": "<h1>global ban</h1>"},
			"cc": {"html": "<h1>global cc</h1>"}
		}
	}`))
	if err != nil {
		t.Fatalf("Parse global: %v", err)
	}
	effective, err := blockpage.EffectivePages(global, nil)
	if err != nil {
		t.Fatalf("EffectivePages global: %v", err)
	}
	if effective[blockpage.SceneDefault] != "<h1>global default</h1>" ||
		effective[blockpage.SceneBan] != "<h1>global ban</h1>" ||
		effective[blockpage.SceneCC] != "<h1>global cc</h1>" {
		t.Fatalf("global effective = %+v", effective)
	}

	globalNoBan, err := blockpage.Parse([]byte(`{
		"enabled": true,
		"pages": {"default": {"html": "<h1>d</h1>"}}
	}`))
	if err != nil {
		t.Fatalf("Parse global no ban: %v", err)
	}
	effective, err = blockpage.EffectivePages(globalNoBan, nil)
	if err != nil {
		t.Fatalf("EffectivePages fallback: %v", err)
	}
	if effective[blockpage.SceneBan] != "<h1>d</h1>" || effective[blockpage.SceneCC] != "<h1>d</h1>" {
		t.Fatalf("global fallback = %+v", effective)
	}

	override, err := blockpage.NormalizeOverride(&blockpage.Override{
		Mode:  blockpage.ModeCustom,
		Pages: map[string]blockpage.Page{blockpage.SceneDefault: {HTML: "<h1>site</h1>"}},
	})
	if err != nil {
		t.Fatalf("NormalizeOverride: %v", err)
	}
	effective, err = blockpage.EffectivePages(blockpage.Default(), override)
	if err != nil {
		t.Fatalf("EffectivePages override: %v", err)
	}
	if effective[blockpage.SceneDefault] != "<h1>site</h1>" ||
		effective[blockpage.SceneBan] != "<h1>site</h1>" ||
		effective[blockpage.SceneCC] != "<h1>site</h1>" {
		t.Fatalf("override effective = %+v", effective)
	}

	if got, err := blockpage.NormalizeOverride(&blockpage.Override{Mode: blockpage.ModeInherit}); err != nil || got != nil {
		t.Fatalf("inherit override = %+v, %v", got, err)
	}
	if _, err := blockpage.NormalizeOverride(&blockpage.Override{
		Mode:  blockpage.ModeInherit,
		Pages: map[string]blockpage.Page{blockpage.SceneDefault: {HTML: "x"}},
	}); err == nil || !strings.Contains(err.Error(), "pages must be empty") {
		t.Fatalf("inherit with pages error = %v", err)
	}
	if _, err := blockpage.NormalizeOverride(&blockpage.Override{Mode: blockpage.ModeCustom}); err == nil ||
		!strings.Contains(err.Error(), "requires a non-empty pages.default") {
		t.Fatalf("custom without default error = %v", err)
	}
}
