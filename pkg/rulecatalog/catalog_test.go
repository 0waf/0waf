package rulecatalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestLoadCatalogFixture(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "rules", "testdata", "catalog.json")
	catalog, err := LoadCatalogFile(path)
	if err != nil {
		t.Fatalf("LoadCatalogFile: %v", err)
	}
	if catalog.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d, want %d", catalog.SchemaVersion, SchemaVersion)
	}
	const wantCount = 8
	if catalog.RuleCount != wantCount {
		t.Fatalf("rule_count = %d, want %d", catalog.RuleCount, wantCount)
	}
	if len(catalog.Rules) != wantCount {
		t.Fatalf("rules = %d, want %d", len(catalog.Rules), wantCount)
	}
	if catalog.Rules[0].ID != "test.rule.sqli.union" {
		t.Fatalf("first catalog rule = %q, want fixture catalog order", catalog.Rules[0].ID)
	}
	if slices.IsSortedFunc(catalog.Rules, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	}) {
		t.Fatal("catalog order is unexpectedly sorted")
	}

	seen := make(map[string]struct{}, len(catalog.Rules))
	matchers := make(map[Matcher]int)
	named := 0
	withRequires := 0
	withKeys := 0
	for i, rule := range catalog.Rules {
		if _, ok := seen[rule.ID]; ok {
			t.Fatalf("duplicate rule ID %q", rule.ID)
		}
		seen[rule.ID] = struct{}{}
		if rule.Name != "" {
			named++
		}
		if rule.Requires != nil {
			withRequires++
		}
		if len(rule.Keys) > 0 {
			withKeys++
		}
		matchers[rule.Matcher]++
		if err := rule.Validate(); err != nil {
			t.Fatalf("rule %d (%s): %v", i, rule.ID, err)
		}
	}
	if len(seen) != wantCount {
		t.Fatalf("unique rule IDs = %d, want %d", len(seen), wantCount)
	}
	if matchers[MatcherLiteral] == 0 ||
		matchers[MatcherLiteralInsensitive] == 0 ||
		matchers[MatcherRegex] == 0 {
		t.Fatalf("matcher counts = %v, want literal, insensitive, and regex rules", matchers)
	}
	if named == 0 {
		t.Fatal("catalog has no display names")
	}
	if withRequires == 0 || withKeys == 0 {
		t.Fatalf("fixture requires=%d keys=%d, want both present", withRequires, withKeys)
	}

	original := append([]Rule(nil), catalog.Rules...)
	sorted := catalog.SortedRules()
	if len(sorted) != len(catalog.Rules) {
		t.Fatalf("sorted rules = %d, want %d", len(sorted), len(catalog.Rules))
	}
	if !slices.IsSortedFunc(sorted, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	}) {
		t.Fatal("SortedRules output is not sorted by ID")
	}
	for i := range catalog.Rules {
		if catalog.Rules[i].ID != original[i].ID {
			t.Fatalf("SortedRules mutated catalog order at %d", i)
		}
	}
	for i := 1; i < len(sorted); i++ {
		if sorted[i-1].ID == sorted[i].ID {
			t.Fatalf("SortedRules has duplicate ID %q", sorted[i].ID)
		}
	}
	if sorted[0].ID != "test.rule.cmd.exec" {
		t.Fatalf("first sorted rule = %q, want test.rule.cmd.exec", sorted[0].ID)
	}
}

func TestEmptyCatalog(t *testing.T) {
	t.Parallel()

	empty := EmptyCatalog()
	if err := empty.Validate(); err != nil {
		t.Fatalf("EmptyCatalog.Validate: %v", err)
	}
	if empty.SchemaVersion != SchemaVersion || empty.RuleCount != 0 {
		t.Fatalf("empty catalog metadata = %+v", empty)
	}
	if empty.Rules == nil || len(empty.Rules) != 0 {
		t.Fatalf("empty catalog rules = %#v, want non-nil empty slice", empty.Rules)
	}
	if empty.RulesetVersion != ComputeRulesetVersion(nil) {
		t.Fatalf(
			"empty ruleset_version = %q, want %q",
			empty.RulesetVersion,
			ComputeRulesetVersion(nil),
		)
	}
	if sorted := empty.SortedRules(); len(sorted) != 0 {
		t.Fatalf("SortedRules = %+v, want empty", sorted)
	}

	pkg, err := BuildRulePackage(empty)
	if err != nil {
		t.Fatalf("BuildRulePackage(empty): %v", err)
	}
	if pkg.SchemaVersion != RulePackageSchemaVersion || len(pkg.Rules) != 0 {
		t.Fatalf("empty rule package = %+v", pkg)
	}

	encoded, err := MarshalRulePackage(empty)
	if err != nil {
		t.Fatalf("MarshalRulePackage(empty): %v", err)
	}
	decoded, err := ParseRulePackageJSON(encoded)
	if err != nil {
		t.Fatalf("ParseRulePackageJSON(empty): %v", err)
	}
	if decoded.RuleCount != 0 || len(decoded.Rules) != 0 ||
		decoded.RulesetVersion != empty.RulesetVersion {
		t.Fatalf("round-tripped empty package = %+v", decoded)
	}

	fixture, err := os.ReadFile(filepath.Join("..", "..", "rules", "testdata", "empty-catalog.json"))
	if err != nil {
		t.Fatalf("read empty catalog fixture: %v", err)
	}
	fromFile, err := LoadCatalog(bytes.NewReader(fixture))
	if err != nil {
		t.Fatalf("LoadCatalog(empty fixture): %v", err)
	}
	if fromFile.RuleCount != 0 || len(fromFile.Rules) != 0 ||
		fromFile.RulesetVersion != empty.RulesetVersion {
		t.Fatalf("empty fixture catalog = %+v", fromFile)
	}
}

func TestCatalogValidateCountBounds(t *testing.T) {
	t.Parallel()

	empty := Catalog{
		SchemaVersion: SchemaVersion,
		RuleCount:     0,
		Rules:         []Rule{},
	}
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty catalog Validate: %v", err)
	}

	over := Catalog{
		SchemaVersion: SchemaVersion,
		RuleCount:     MaxRules + 1,
		Rules:         make([]Rule, MaxRules+1),
	}
	err := over.Validate()
	if err == nil || !strings.Contains(err.Error(), "4096-rule limit") {
		t.Fatalf("over-limit Validate error = %v", err)
	}
}

func TestLoadCatalogFileMissing(t *testing.T) {
	t.Parallel()

	_, err := LoadCatalogFile(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil || !strings.Contains(err.Error(), "open catalog") {
		t.Fatalf("LoadCatalogFile error = %v, want open catalog", err)
	}
}

func TestCatalogValidateRejectsMalformedRules(t *testing.T) {
	t.Parallel()

	base := func() Catalog {
		return Catalog{
			SchemaVersion: SchemaVersion,
			RuleCount:     2,
			Rules: []Rule{
				testRule("vendor.a"),
				testRule("vendor.b"),
			},
		}
	}

	tests := []struct {
		name   string
		mutate func(*Catalog)
		want   string
	}{
		{
			name:   "schema version",
			mutate: func(c *Catalog) { c.SchemaVersion = 2 },
			want:   "schema_version",
		},
		{
			name:   "rule count mismatch",
			mutate: func(c *Catalog) { c.RuleCount = 3 },
			want:   "does not match",
		},
		{
			name: "duplicate ID",
			mutate: func(c *Catalog) {
				c.Rules[1].ID = c.Rules[0].ID
			},
			want: "duplicates rule ID",
		},
		{
			name: "empty ID",
			mutate: func(c *Catalog) {
				c.Rules[0].ID = ""
			},
			want: "id must not be empty",
		},
		{
			name: "long ID",
			mutate: func(c *Catalog) {
				c.Rules[0].ID = strings.Repeat("x", MaxRuleIDBytes+1)
			},
			want: "exceeds",
		},
		{
			name: "family",
			mutate: func(c *Catalog) {
				c.Rules[0].Family = "not_a_family"
			},
			want: "family",
		},
		{
			name: "confidence",
			mutate: func(c *Catalog) {
				c.Rules[0].Confidence = "certain"
			},
			want: "confidence",
		},
		{
			name: "matcher",
			mutate: func(c *Catalog) {
				c.Rules[0].Matcher = "glob"
			},
			want: "matcher",
		},
		{
			name: "long name",
			mutate: func(c *Catalog) {
				c.Rules[0].Name = strings.Repeat("x", MaxRuleNameBytes+1)
			},
			want: "name exceeds",
		},
		{
			name: "no patterns",
			mutate: func(c *Catalog) {
				c.Rules[0].Patterns = nil
			},
			want: "at least one pattern",
		},
		{
			name: "empty pattern",
			mutate: func(c *Catalog) {
				c.Rules[0].Patterns[0] = ""
			},
			want: "patterns[0]",
		},
		{
			name: "invalid regex pattern",
			mutate: func(c *Catalog) {
				c.Rules[0].Patterns[0] = "["
			},
			want: "not a valid regex",
		},
		{
			name: "invalid requires regex",
			mutate: func(c *Catalog) {
				invalid := "["
				c.Rules[0].Requires = &invalid
			},
			want: "not a valid regex",
		},
		{
			name: "invalid key regex",
			mutate: func(c *Catalog) {
				c.Rules[0].Keys = []string{"["}
			},
			want: "not a valid regex",
		},
		{
			name: "empty requires",
			mutate: func(c *Catalog) {
				empty := ""
				c.Rules[0].Requires = &empty
			},
			want: "requires",
		},
		{
			name: "empty key",
			mutate: func(c *Catalog) {
				c.Rules[0].Keys = []string{""}
			},
			want: "keys[0]",
		},
		{
			name: "unknown field",
			mutate: func(c *Catalog) {
				c.Rules[0].Fields = []Field{"unknown"}
			},
			want: "unrecognized",
		},
		{
			name: "duplicate field",
			mutate: func(c *Catalog) {
				c.Rules[0].Fields = []Field{FieldPath, FieldPath}
			},
			want: "duplicate field",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			catalog := base()
			tt.mutate(&catalog)
			err := catalog.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestParseCatalogAcceptsEmptyAndVariableCounts(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		`{"schema_version":1,"rule_count":0,"rules":[]}`,
		`{"schema_version":1,"rule_count":0,"ruleset_version":"sha256:empty","rules":[]}`,
	} {
		catalog, err := LoadCatalog(strings.NewReader(body))
		if err != nil {
			t.Fatalf("LoadCatalog(%s): %v", body, err)
		}
		if catalog.RuleCount != 0 || len(catalog.Rules) != 0 || catalog.Rules == nil {
			t.Fatalf("empty catalog = %+v", catalog)
		}
	}

	for _, count := range []int{1, 3, 5} {
		catalog := Catalog{
			SchemaVersion: SchemaVersion,
			RuleCount:     count,
			Rules:         make([]Rule, count),
		}
		for i := range catalog.Rules {
			catalog.Rules[i] = testRule("vendor.count-" + strconv.Itoa(i))
		}
		decoded, err := LoadCatalog(bytes.NewReader(marshalCatalog(t, catalog)))
		if err != nil {
			t.Fatalf("LoadCatalog count=%d: %v", count, err)
		}
		if decoded.RuleCount != count || len(decoded.Rules) != count {
			t.Fatalf("decoded count=%d catalog = %+v", count, decoded)
		}
	}
}

func TestParseCatalogRejectsMalformedJSON(t *testing.T) {
	t.Parallel()

	valid := marshalCatalog(t, Catalog{
		SchemaVersion: SchemaVersion,
		RuleCount:     2,
		Rules: []Rule{
			testRule("vendor.a"),
			testRule("vendor.b"),
		},
	})

	tests := []struct {
		name string
		data []byte
		want string
	}{
		{name: "empty", data: nil, want: "must not be empty"},
		{name: "invalid JSON", data: []byte("{"), want: "decode catalog JSON"},
		{name: "trailing JSON", data: append(append([]byte(nil), valid...), []byte(`{}`)...), want: "multiple JSON values"},
		{name: "non UTF-8", data: []byte{0xff, 0xfe}, want: "UTF-8"},
		{
			name: "unknown top-level field",
			data: append(append([]byte(nil), valid[:len(valid)-1]...), []byte(`,"extra":true}`)...),
			want: "unknown field",
		},
		{
			name: "unknown rule field",
			data: []byte(`{"schema_version":1,"rule_count":1,"rules":[{` +
				`"id":"vendor.a","family":"sqli","confidence":"low","matcher":"literal",` +
				`"patterns":["x"],"requires":null,"keys":[],"fields":["path"],` +
				`"default_enabled":true,"extra":true}]}`),
			want: "unknown field",
		},
		{
			name: "missing rules",
			data: []byte(`{"schema_version":1,"rule_count":0}`),
			want: "rules is required",
		},
		{
			name: "rule count mismatch",
			data: func() []byte {
				catalog := Catalog{
					SchemaVersion: SchemaVersion,
					RuleCount:     3,
					Rules: []Rule{
						testRule("vendor.a"),
						testRule("vendor.b"),
					},
				}
				return marshalCatalog(t, catalog)
			}(),
			want: "does not match",
		},
		{
			name: "missing default_enabled",
			data: []byte(`{"schema_version":1,"rule_count":1,"rules":[{` +
				`"id":"vendor.a","family":"sqli","confidence":"low","matcher":"literal",` +
				`"patterns":["x"],"requires":null,"keys":[],"fields":["path"],` +
				`"name":"rule"}]}`),
			want: "default_enabled is required",
		},
		{
			name: "missing keys",
			data: []byte(`{"schema_version":1,"rule_count":1,"rules":[{` +
				`"id":"vendor.a","family":"sqli","confidence":"low","matcher":"literal",` +
				`"patterns":["x"],"requires":null,"fields":["path"],` +
				`"default_enabled":true,"name":"rule"}]}`),
			want: "keys is required",
		},
		{
			name: "invalid matcher",
			data: func() []byte {
				catalog := Catalog{
					SchemaVersion: SchemaVersion,
					RuleCount:     2,
					Rules: []Rule{
						testRule("vendor.a"),
						testRule("vendor.b"),
					},
				}
				catalog.Rules[0].Matcher = "glob"
				return marshalCatalog(t, catalog)
			}(),
			want: "matcher",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadCatalog(bytes.NewReader(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadCatalog error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestParseCatalogRoundTrip(t *testing.T) {
	t.Parallel()

	const ruleCount = 5
	catalog := Catalog{
		SchemaVersion:  SchemaVersion,
		RuleCount:      ruleCount,
		RulesetVersion: "sha256:test",
	}
	catalog.Rules = make([]Rule, ruleCount)
	for i := range catalog.Rules {
		catalog.Rules[i] = testRule("vendor.rule-" + strconv.Itoa(i))
	}
	data := marshalCatalog(t, catalog)

	decoded, err := LoadCatalog(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	if decoded.RulesetVersion != catalog.RulesetVersion {
		t.Fatalf("ruleset version = %q, want %q", decoded.RulesetVersion, catalog.RulesetVersion)
	}
	if len(decoded.Rules) != ruleCount {
		t.Fatalf("rules = %d", len(decoded.Rules))
	}
	if decoded.Rules[0].ID != catalog.Rules[0].ID {
		t.Fatalf("catalog order changed: first = %q", decoded.Rules[0].ID)
	}
}

func TestRuleValidateAcceptsContractShape(t *testing.T) {
	t.Parallel()

	rule := testRule("vendor.a")
	if err := rule.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, field := range []Field{
		FieldMethod,
		FieldTarget,
		FieldPath,
		FieldQuery,
		FieldQueryPair,
		FieldHeaderName,
		FieldHeaderValue,
		FieldCookieName,
		FieldCookieValue,
		FieldUserAgent,
		FieldReferer,
		FieldContentType,
		FieldBody,
		FieldFormPair,
	} {
		rule := testRule("vendor." + string(field))
		rule.Fields = []Field{field}
		if err := rule.Validate(); err != nil {
			t.Fatalf("field %q: %v", field, err)
		}
	}
}

func testRule(id string) Rule {
	requires := "(?i)^value$"
	return Rule{
		ID:             id,
		Family:         FamilySQLi,
		Confidence:     ConfidenceHigh,
		Matcher:        MatcherRegex,
		Patterns:       []string{"union select"},
		Requires:       &requires,
		Keys:           []string{"q"},
		Fields:         []Field{FieldQuery, FieldBody},
		DefaultEnabled: true,
	}
}

func marshalCatalog(t *testing.T, catalog Catalog) []byte {
	t.Helper()
	data, err := json.Marshal(catalog)
	if err != nil {
		t.Fatalf("marshal catalog: %v", err)
	}
	return data
}
