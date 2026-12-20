package nginxconf

import (
	"strings"
	"testing"
)

func TestRenderBlockPageDirectives(t *testing.T) {
	t.Parallel()

	spec := httpSpec()
	spec.Sites = spec.Sites[:1]
	spec.Sites[0].BlockPage = &BlockPagePaths{
		Default: "/var/lib/waf/artifacts/pages/sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.html",
		Ban:     "/var/lib/waf/artifacts/pages/sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.html",
		CC:      "/var/lib/waf/artifacts/pages/sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.html",
	}
	rendered, err := RenderFiles(spec)
	if err != nil {
		t.Fatalf("RenderFiles: %v", err)
	}
	text := string(rendered.Sites[0].Body)
	defaultLine := "            waf_block_page default " + spec.Sites[0].BlockPage.Default + ";\n"
	banLine := "            waf_block_page ban " + spec.Sites[0].BlockPage.Ban + ";\n"
	ccLine := "            waf_block_page cc " + spec.Sites[0].BlockPage.CC + ";\n"
	if !strings.Contains(text, defaultLine) ||
		!strings.Contains(text, banLine) ||
		!strings.Contains(text, ccLine) {
		t.Fatalf("rendered site missing block page directives:\n%s", text)
	}
	if strings.Index(text, defaultLine) > strings.Index(text, banLine) ||
		strings.Index(text, banLine) > strings.Index(text, ccLine) {
		t.Fatalf("block page directives are not in deterministic order:\n%s", text)
	}
	if strings.Index(text, "            waf_mode enforce;\n") > strings.Index(text, defaultLine) {
		t.Fatalf("block page directive rendered before waf_mode:\n%s", text)
	}

	noPages := httpSpec()
	noPages.Sites = noPages.Sites[:1]
	plain, err := RenderFiles(noPages)
	if err != nil {
		t.Fatalf("RenderFiles without pages: %v", err)
	}
	if strings.Contains(string(plain.Sites[0].Body), "waf_block_page") {
		t.Fatalf("unexpected waf_block_page directive:\n%s", plain.Sites[0].Body)
	}
}

func TestRenderBlockPageRejectsUnsafePath(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"relative/path.html",
		"/var/lib/waf/artifacts/pages/../x.html",
		"/var/lib/waf/artifacts/pages/a;b.html",
		"/var/lib/waf/artifacts/pages/a b.html",
	} {
		spec := httpSpec()
		spec.Sites = spec.Sites[:1]
		spec.Sites[0].BlockPage = &BlockPagePaths{Default: path}
		if _, err := RenderFiles(spec); err == nil {
			t.Fatalf("RenderFiles accepted unsafe block page path %q", path)
		}
	}
}
