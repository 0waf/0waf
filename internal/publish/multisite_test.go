package publish_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/publish"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/pkg/pack"
	"github.com/0waf/0waf/pkg/policy"
)

func TestPreviewMultiSiteIncludesAllSitesDeterministically(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	base := validInputAt(root)
	docA, err := base.Policy.Normalize()
	if err != nil {
		t.Fatalf("normalize site_a policy: %v", err)
	}
	docB, err := policy.Parse([]byte(`{
		"schema_version": 1,
		"mode": "enforce",
		"fail_mode": "open",
		"waf": {
			"common": {"enabled": true, "block_level": "medium"}
		}
	}`))
	if err != nil {
		t.Fatalf("parse site_b policy: %v", err)
	}

	input := publish.MultiSiteInput{
		TargetSiteID: "site_b",
		Sites: []publish.SiteInput{
			{
				Site: publish.Site{ID: "site_b", Name: "Site B"},
				Document: testSiteDocument(
					"b.example.com",
					[]string{"listener_b"},
					"10.0.0.21:8080",
					docB,
				),
				PolicyRevision: 3,
			},
			{
				Site: publish.Site{ID: "site_a", Name: "Site A"},
				Document: testSiteDocument(
					"a.example.com",
					[]string{"listener_a"},
					"10.0.0.11:8080",
					docA,
				),
				PolicyRevision: 1,
			},
		},
		Listeners: []domain.Listener{
			{
				ID:          "listener_b",
				BindAddress: "127.0.0.1",
				Port:        8081,
				Protocol:    domain.ProtocolHTTP,
			},
			{
				ID:          "listener_a",
				BindAddress: "127.0.0.1",
				Port:        8080,
				Protocol:    domain.ProtocolHTTP,
			},
		},
		ArtifactRoot:          root,
		PackPath:              filepath.Join(root, "packs", "global.pack"),
		DiagnosticsStatusPath: "/__waf/status",
		EvaluationTime:        evaluationTime,
	}
	catalog := loadPublishFixtureCatalog(t)
	input.RuleCatalog = &catalog

	first, err := publish.PreviewMultiSite(input)
	if err != nil {
		t.Fatalf("PreviewMultiSite: %v", err)
	}
	second, err := publish.PreviewMultiSite(input)
	if err != nil {
		t.Fatalf("PreviewMultiSite repeated: %v", err)
	}
	if !bytes.Equal(first.PackBytes, second.PackBytes) ||
		!bytes.Equal(first.ConfigBytes, second.ConfigBytes) ||
		!bytes.Equal(first.ManifestBytes, second.ManifestBytes) {
		t.Fatal("repeated multi-site preview was not deterministic")
	}
	if first.Site.ID != "site_b" {
		t.Fatalf("plan site = %q, want target site_b", first.Site.ID)
	}
	wantSiteIDs := []string{"site_a", "site_b"}
	if len(first.Manifest.SiteIDs) != 2 ||
		first.Manifest.SiteIDs[0] != wantSiteIDs[0] ||
		first.Manifest.SiteIDs[1] != wantSiteIDs[1] {
		t.Fatalf("manifest site_ids = %v, want %v", first.Manifest.SiteIDs, wantSiteIDs)
	}
	if first.Manifest.PackPath != input.PackPath ||
		first.Manifest.PackSHA256 != first.PackSHA256 ||
		first.Manifest.ConfigSHA256 != first.ConfigSHA256 {
		t.Fatalf("manifest metadata mismatch: %+v", first.Manifest)
	}
	packSiteIDs := manifestSiteIDs(t, first.PackBytes)
	if len(packSiteIDs) != 2 ||
		packSiteIDs[0] != "site_a" ||
		packSiteIDs[1] != "site_b" {
		t.Fatalf("pack site table = %v, want %v", packSiteIDs, wantSiteIDs)
	}

	direct, _, err := pack.CompileV2VulnAt(pack.Policy{Sites: []pack.Site{
		{ID: "site_b", Policy: &docB},
		{ID: "site_a", Policy: &docA},
	}}, catalog, input.EvaluationTime)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	if !bytes.Equal(first.PackBytes, direct.Bytes) {
		t.Fatal("multi-site pack bytes do not match the multi-site Pack v2 compiler output")
	}

	config := combinedConfigText(first)
	for _, want := range []string{
		"waf_pack " + input.PackPath + ";",
		"upstream site_a {",
		"upstream site_b {",
		"proxy_pass http://site_a;",
		"proxy_pass http://site_b;",
		"server_name a.example.com;",
		"server_name b.example.com;",
		"waf_site site_a;",
		"waf_site site_b;",
	} {
		if !strings.Contains(config, want) {
			t.Fatalf("config missing %q:\n%s", want, config)
		}
	}
	assertMultiSiteRevisions(t, config, map[string]int{
		"site_a": 1,
		"site_b": 3,
	})
}

func TestPreviewMultiSiteSharesListenerAcrossDistinctHosts(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validMultiSiteInput(root)
	first, err := publish.PreviewMultiSite(input)
	if err != nil {
		t.Fatalf("PreviewMultiSite: %v", err)
	}
	second, err := publish.PreviewMultiSite(input)
	if err != nil {
		t.Fatalf("PreviewMultiSite repeated: %v", err)
	}
	if !bytes.Equal(first.ConfigBytes, second.ConfigBytes) {
		t.Fatal("multi-site config composition is not deterministic")
	}

	config := combinedConfigText(first)
	for _, want := range []string{
		"upstream site_a {",
		"upstream site_b {",
		"proxy_pass http://site_a;",
		"proxy_pass http://site_b;",
		"server_name a.example.com;",
		"server_name b.example.com;",
	} {
		if !strings.Contains(config, want) {
			t.Fatalf("config missing %q:\n%s", want, config)
		}
	}
	if got := strings.Count(config, "        listen 127.0.0.1:8080;\n"); got != 2 {
		t.Fatalf("shared listener server count = %d, want 2:\n%s", got, config)
	}
	if got := strings.Count(config, "        listen 127.0.0.1:18080;\n"); got != 1 {
		t.Fatalf("diagnostics server count = %d, want 1:\n%s", got, config)
	}
	if got := strings.Count(config, "        location / {\n"); got != 2 {
		t.Fatalf("site location / count = %d, want 2:\n%s", got, config)
	}
}

func TestPreviewMultiSiteRejectsIncompleteComposition(t *testing.T) {
	t.Parallel()

	root := t.TempDir()

	t.Run("target not included", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.TargetSiteID = "site_missing"
		assertInvalidMultiSite(t, input, "target_site_id")
	})
	t.Run("duplicate site id", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Sites = append(input.Sites, input.Sites[0])
		assertInvalidMultiSite(t, input, "duplicate site id")
	})
	t.Run("unknown site listener", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Sites[1].ListenerIDs = []string{"listener_missing"}
		assertInvalidMultiSite(t, input, "unknown listener")
	})
	t.Run("duplicate listener id", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Listeners = append(input.Listeners, input.Listeners[0])
		assertInvalidMultiSite(t, input, "duplicate listener id")
	})
	t.Run("duplicate listener address", func(t *testing.T) {
		input := validMultiSiteInput(root)
		duplicate := input.Listeners[0]
		duplicate.ID = "listener_duplicate"
		input.Listeners = append(input.Listeners, duplicate)
		assertInvalidMultiSite(t, input, "duplicate listen address")
	})
	t.Run("HTTP and HTTPS share address", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Listeners = append(input.Listeners, domain.Listener{
			ID:          "listener_https_same",
			BindAddress: input.Listeners[0].BindAddress,
			Port:        input.Listeners[0].Port,
			Protocol:    domain.ProtocolHTTPS,
		})
		assertInvalidMultiSite(t, input, "HTTP and HTTPS cannot share")
	})
	t.Run("duplicate host binding", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Sites[1].Host = "A.Example.COM."
		assertInvalidMultiSite(t, input, "already bound")
	})
	t.Run("no enabled upstream", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Sites[1].Upstream.Servers[0].Enabled = false
		assertInvalidMultiSite(t, input, "at least one enabled upstream")
	})
	t.Run("HTTPS site without certificate", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Listeners[0].Protocol = domain.ProtocolHTTPS
		input.Sites[0].CertificateID = ""
		assertInvalidMultiSite(t, input, "requires certificate_id")
	})
	t.Run("HTTPS site certificate missing source", func(t *testing.T) {
		input := validMultiSiteInput(root)
		input.Listeners[0].Protocol = domain.ProtocolHTTPS
		input.Sites[0].CertificateID = "cert_missing"
		assertInvalidMultiSite(t, input, "has no certificate source")
	})
	t.Run("unreferenced certificate source", func(t *testing.T) {
		input := validMultiSiteInput(root)
		certDir := filepath.Join(t.TempDir(), "cert_extra")
		input.Certificates = []publish.CertificateSource{{
			CertificateID:  "cert_extra",
			SourceCertPath: filepath.Join(certDir, "fullchain.pem"),
			SourceKeyPath:  filepath.Join(certDir, "key.pem"),
			CertSHA256:     "sha256:" + strings.Repeat("a", 64),
			CertSizeBytes:  1,
			KeySHA256:      "sha256:" + strings.Repeat("b", 64),
			KeySizeBytes:   1,
		}}
		assertInvalidMultiSite(t, input, "not referenced by any site")
	})
}

func TestWritePlanReusingIdenticalReusesMatchingArtifacts(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	first, created, err := publish.WritePlanReusingIdentical(root, plan)
	if err != nil {
		t.Fatalf("WritePlanReusingIdentical first: %v", err)
	}
	if len(created) != 4 {
		t.Fatalf("first write created %d paths, want 4: %v", len(created), created)
	}
	if first.PackPath != plan.PackPath ||
		first.ConfigPath != filepath.Join(root, plan.ConfigName) ||
		first.ManifestPath != filepath.Join(root, plan.ManifestName) {
		t.Fatalf("first written = %+v", first)
	}

	repeated, createdAgain, err := publish.WritePlanReusingIdentical(root, plan)
	if err != nil {
		t.Fatalf("WritePlanReusingIdentical repeated: %v", err)
	}
	if len(createdAgain) != 0 {
		t.Fatalf("repeated write created %v, want none", createdAgain)
	}
	if !reflect.DeepEqual(repeated, first) {
		t.Fatalf("repeated written = %+v, want %+v", repeated, first)
	}

	changedInput := input
	changedInput.Policy.Mode = "enforce"
	changedPlan, err := preview(changedInput)
	if err != nil {
		t.Fatalf("Preview changed policy: %v", err)
	}
	if changedPlan.PackPath != plan.PackPath {
		t.Fatalf("changed plan pack path = %q, want %q", changedPlan.PackPath, plan.PackPath)
	}
	_, _, err = publish.WritePlanReusingIdentical(root, changedPlan)
	if !errors.Is(err, publish.ErrArtifactExists) {
		t.Fatalf("conflicting pack path error = %v, want ErrArtifactExists", err)
	}
	data, err := os.ReadFile(first.PackPath)
	if err != nil {
		t.Fatalf("read original pack: %v", err)
	}
	if !bytes.Equal(data, plan.PackBytes) {
		t.Fatal("WritePlanReusingIdentical overwrote an existing pack")
	}
}

func TestParseManifestValidatesSiteIDs(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	input := validInputAt(root)
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	invalid := map[string][]string{
		"empty id":  {""},
		"unsorted":  {"site_z", "site_a"},
		"duplicate": {"site_a", "site_a"},
	}
	for name, siteIDs := range invalid {
		manifest := plan.Manifest
		manifest.SiteIDs = siteIDs
		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatalf("marshal %s manifest: %v", name, err)
		}
		if _, err := publish.ParseManifest(data); err == nil {
			t.Fatalf("ParseManifest accepted %s site_ids %v", name, siteIDs)
		}
	}
	baseline := plan.Manifest
	baseline.SiteIDs = []string{}
	data, err := json.Marshal(baseline)
	if err != nil {
		t.Fatalf("marshal baseline manifest: %v", err)
	}
	if _, err := publish.ParseManifest(data); err != nil {
		t.Fatalf("ParseManifest rejected listener-only manifest: %v", err)
	}

	manifest := plan.Manifest
	manifest.SiteIDs = []string{"site_a", "site_b"}
	data, err = json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal multi-site manifest: %v", err)
	}
	parsed, err := publish.ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest valid multi-site manifest: %v", err)
	}
	if len(parsed.SiteIDs) != 2 ||
		parsed.SiteIDs[0] != "site_a" ||
		parsed.SiteIDs[1] != "site_b" {
		t.Fatalf("parsed multi-site site_ids = %v", parsed.SiteIDs)
	}
}

func validMultiSiteInput(root string) publish.MultiSiteInput {
	base := validInputAt(root)
	otherPolicy, err := policy.Parse([]byte(`{
		"schema_version": 1,
		"mode": "enforce",
		"fail_mode": "open",
		"waf": {"common": {"enabled": true, "block_level": "medium"}}
	}`))
	if err != nil {
		panic(err)
	}
	return publish.MultiSiteInput{
		TargetSiteID: "site_a",
		Sites: []publish.SiteInput{
			{
				Site: publish.Site{ID: "site_a"},
				Document: testSiteDocument(
					"a.example.com",
					[]string{"listener_http"},
					"10.0.0.21:8080",
					base.Policy,
				),
				PolicyRevision: 1,
			},
			{
				Site: publish.Site{ID: "site_b"},
				Document: testSiteDocument(
					"b.example.com",
					[]string{"listener_http"},
					"10.0.0.22:8080",
					otherPolicy,
				),
				PolicyRevision: 2,
			},
		},
		Listeners: []domain.Listener{{
			ID:          "listener_http",
			BindAddress: "127.0.0.1",
			Port:        8080,
			Protocol:    domain.ProtocolHTTP,
		}},
		ArtifactRoot:          root,
		PackPath:              filepath.Join(root, "packs", "global.pack"),
		DiagnosticsStatusPath: "/__waf/status",
		EvaluationTime:        evaluationTime,
	}
}

func testSiteDocument(
	host string,
	listenerIDs []string,
	upstreamAddress string,
	policyDoc policy.Document,
) siteconfig.Document {
	return siteconfig.Document{
		SchemaVersion: siteconfig.SchemaVersion,
		ListenerIDs:   append([]string(nil), listenerIDs...),
		Host:          host,
		Upstream: siteconfig.UpstreamPool{
			Algorithm: domain.AlgorithmRoundRobin,
			Servers: []siteconfig.Upstream{{
				Address: upstreamAddress,
				Weight:  100,
				Enabled: true,
			}},
		},
		Policy: policyDoc,
	}
}

func assertInvalidMultiSite(
	t *testing.T,
	input publish.MultiSiteInput,
	wantError string,
) {
	t.Helper()
	_, err := publish.PreviewMultiSite(input)
	if err == nil {
		t.Fatal("PreviewMultiSite unexpectedly succeeded")
	}
	if !errors.Is(err, publish.ErrInvalidInput) {
		t.Fatalf("PreviewMultiSite error = %v, want ErrInvalidInput", err)
	}
	if !strings.Contains(err.Error(), wantError) {
		t.Fatalf("PreviewMultiSite error = %v, want %q", err, wantError)
	}
}

func manifestSiteIDs(t *testing.T, packBytes []byte) []string {
	t.Helper()
	if len(packBytes) < pack.HeaderSize {
		t.Fatal("pack is shorter than header")
	}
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
	readUint16 := func() int {
		return int(binary.LittleEndian.Uint16(read(2)))
	}
	readUint32 := func() uint32 {
		return binary.LittleEndian.Uint32(read(4))
	}

	siteCount := readUint32()
	ids := make([]string, 0, siteCount)
	for range siteCount {
		idLength := readUint16()
		ids = append(ids, string(read(idLength)))
		read(12)
		read(4 + 4 + 8)
		ruleCount := readUint32()
		for range ruleCount {
			literalLength := readUint16()
			read(literalLength)
			read(2 + 1 + 1)
			ruleIDLength := readUint16()
			read(ruleIDLength)
		}
	}
	return ids
}

func assertMultiSiteRevisions(t *testing.T, config string, want map[string]int) {
	t.Helper()
	lines := strings.Split(config, "\n")
	revisionsBySite := make(map[string][]int)
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if !strings.HasPrefix(line, "waf_site ") {
			continue
		}
		siteID := strings.TrimSuffix(strings.TrimPrefix(line, "waf_site "), ";")
		revision := -1
		for offset := index + 1; offset < len(lines); offset++ {
			candidate := strings.TrimSpace(lines[offset])
			if strings.HasPrefix(candidate, "waf_policy_revision ") {
				value := strings.TrimSuffix(
					strings.TrimPrefix(candidate, "waf_policy_revision "),
					";",
				)
				parsed, err := strconv.Atoi(value)
				if err != nil {
					t.Fatalf("invalid waf_policy_revision line %q: %v", candidate, err)
				}
				revision = parsed
			}
			if candidate == "}" {
				break
			}
		}
		if revision < 0 {
			t.Fatalf("location for site %q has no waf_policy_revision", siteID)
		}
		revisionsBySite[siteID] = append(revisionsBySite[siteID], revision)
	}
	if len(revisionsBySite) != len(want) {
		t.Fatalf("config site revisions = %v, want %v", revisionsBySite, want)
	}
	for siteID, wantRevision := range want {
		got := revisionsBySite[siteID]
		if len(got) == 0 {
			t.Fatalf("config missing site %q: %v", siteID, revisionsBySite)
		}
		for _, revision := range got {
			if revision != wantRevision {
				t.Fatalf(
					"site %q revisions = %v, want all %d",
					siteID,
					got,
					wantRevision,
				)
			}
		}
	}
}
