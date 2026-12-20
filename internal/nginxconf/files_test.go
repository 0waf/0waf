package nginxconf

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestRenderFilesSplitsActiveAndSiteConfigs(t *testing.T) {
	t.Parallel()

	rendered, err := RenderFiles(httpSpec())
	if err != nil {
		t.Fatalf("RenderFiles: %v", err)
	}
	active := string(rendered.Active)
	for _, want := range []string{
		"waf_pack /etc/waf/packs/sha256-demo.pack;",
		"waf_metrics_zone waf_metrics 1m;",
		"map $http_upgrade $waf_connection_upgrade {",
		"location = /__waf/status {",
		"location = /__waf/metrics {",
	} {
		if !strings.Contains(active, want) {
			t.Fatalf("active config missing %q:\n%s", want, active)
		}
	}
	for _, forbidden := range []string{"upstream ", "waf_site ", "server_name api.example.com"} {
		if strings.Contains(active, forbidden) {
			t.Fatalf("active config contains per-site material %q:\n%s", forbidden, active)
		}
	}
	if len(rendered.Sites) != 2 ||
		rendered.Sites[0].Name != "site_demo.conf" ||
		rendered.Sites[1].Name != "site_web.conf" {
		t.Fatalf("site files = %+v", rendered.Sites)
	}
	for _, site := range rendered.Sites {
		if err := ValidateConfigFile(site); err != nil {
			t.Fatalf("ValidateConfigFile(%s): %v", site.Name, err)
		}
	}
	demo := string(rendered.Sites[0].Body)
	for _, want := range []string{
		"upstream site_demo {",
		"server 10.0.0.11:8080 weight=100",
		"server_name api.example.com;",
		"waf_site site_demo;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $host;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $waf_connection_upgrade;",
		"proxy_buffering off;",
		"proxy_pass http://site_demo;",
	} {
		if !strings.Contains(demo, want) {
			t.Fatalf("site_demo config missing %q:\n%s", want, demo)
		}
	}
	if strings.Contains(demo, "waf_metrics_zone") || strings.Contains(demo, "waf_status;") ||
		strings.Contains(demo, "map ") {
		t.Fatalf("site config contains global or diagnostics directives:\n%s", demo)
	}

	reordered := httpSpec()
	slices.Reverse(reordered.Sites)
	reordered.Sites[0].ListenerIDs = slices.Clone(reordered.Sites[0].ListenerIDs)
	second, err := RenderFiles(reordered)
	if err != nil {
		t.Fatalf("RenderFiles reordered: %v", err)
	}
	if !bytes.Equal(rendered.Active, second.Active) {
		t.Fatal("reordered sites changed active.conf")
	}
	if len(second.Sites) != len(rendered.Sites) {
		t.Fatalf("reordered site count = %d", len(second.Sites))
	}
	for i := range rendered.Sites {
		if !bytes.Equal(rendered.Sites[i].Body, second.Sites[i].Body) {
			t.Fatalf("reordered site %d differs", i)
		}
	}
}

func TestRenderFilesUnboundSiteKeepsCommentOnly(t *testing.T) {
	t.Parallel()

	spec := httpSpec()
	spec.Sites = spec.Sites[:1]
	spec.Sites[0].ListenerIDs = nil
	rendered, err := RenderFiles(spec)
	if err != nil {
		t.Fatalf("RenderFiles: %v", err)
	}
	if len(rendered.Sites) != 1 {
		t.Fatalf("site files = %+v", rendered.Sites)
	}
	body := string(rendered.Sites[0].Body)
	if !strings.Contains(body, "# site site_demo has no listeners bound") {
		t.Fatalf("unbound site file = %q", body)
	}
	for _, forbidden := range []string{"upstream ", "server ", "waf_site "} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("unbound site file contains %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(string(rendered.Active), "return 404;") {
		t.Fatalf("active config missing unbound listener placeholder:\n%s", rendered.Active)
	}
}

func TestConfigSHA256BundleFormat(t *testing.T) {
	t.Parallel()

	main := []byte("main\n")
	singleSum := sha256.Sum256(main)
	if got := ConfigSHA256(main, nil); got != "sha256:"+hex.EncodeToString(singleSum[:]) {
		t.Fatalf("single config sha = %q", got)
	}

	sites := []ConfigFile{
		{Name: "site_b.conf", SiteID: "site_b", Body: []byte("b\n")},
		{Name: "site_a.conf", SiteID: "site_a", Body: []byte("a\n")},
	}
	hasher := sha256.New()
	hasher.Write([]byte(BundleMagic))
	writeTestEntry := func(name string, data []byte) {
		var nameLen [4]byte
		binary.BigEndian.PutUint32(nameLen[:], uint32(len(name)))
		hasher.Write(nameLen[:])
		hasher.Write([]byte(name))
		var dataLen [8]byte
		binary.BigEndian.PutUint64(dataLen[:], uint64(len(data)))
		hasher.Write(dataLen[:])
		hasher.Write(data)
	}
	writeTestEntry("active.conf", main)
	writeTestEntry("sites/site_a.conf", []byte("a\n"))
	writeTestEntry("sites/site_b.conf", []byte("b\n"))
	want := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if got := ConfigSHA256(main, sites); got != want {
		t.Fatalf("bundle sha = %q, want %q", got, want)
	}

	reordered := []ConfigFile{sites[1], sites[0]}
	if got := ConfigSHA256(main, reordered); got != want {
		t.Fatalf("reordered bundle sha = %q, want %q", got, want)
	}
	changed := []ConfigFile{{
		Name:   "site_a.conf",
		SiteID: "site_a",
		Body:   []byte("changed\n"),
	}}
	if got := ConfigSHA256(main, changed); got == ConfigSHA256(main, []ConfigFile{sites[1]}) {
		t.Fatalf("site content change did not change bundle sha")
	}
}

func TestRenderFilesSizeCap(t *testing.T) {
	t.Parallel()

	if _, err := renderFilesWithOptions(httpSpec(), RenderOptions{MaxConfigBytes: 64}); err == nil ||
		!strings.Contains(err.Error(), "exceeds 64-byte cap") {
		t.Fatalf("RenderFilesWithOptions error = %v", err)
	}
	rendered, err := RenderFiles(httpSpec())
	if err != nil {
		t.Fatalf("RenderFiles: %v", err)
	}
	total := len(rendered.Active)
	for _, site := range rendered.Sites {
		total += len(site.Body)
		if err := ValidateConfigFile(site); err != nil {
			t.Fatalf("ValidateConfigFile: %v", err)
		}
	}
	if total > MaxConfigBytes {
		t.Fatalf("rendered total = %d, cap %d", total, MaxConfigBytes)
	}
}
