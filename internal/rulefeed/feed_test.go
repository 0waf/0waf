package rulefeed

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

func TestVerifyEnvelopeSuccessAndRawPayloadSignature(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	rules := []testFeedPayloadRule{
		testRule("test.rule.a", 1, true, testNowRFC3339),
		testRule("test.rule.b", 3, false, "2027-01-19T10:00:00Z"),
	}
	envelope := signer.envelope(t, 7, rules)
	verified, err := VerifyEnvelope(envelope, signer.keys())
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if verified.SchemaVersion != FeedSchemaVersion ||
		verified.Sequence != 7 ||
		verified.PublishedAt != testNowRFC3339 ||
		len(verified.Rules) != 2 ||
		len(verified.Catalog.Rules) != 2 ||
		verified.RulesetVersion != verified.Catalog.RulesetVersion {
		t.Fatalf("verified feed = %+v", verified)
	}
	if verified.Rules[1].Version != 3 || verified.Rules[1].BaselineFree ||
		verified.Rules[1].FreeAt != "2027-01-19T10:00:00Z" {
		t.Fatalf("verified rule metadata = %+v", verified.Rules[1])
	}

	// The signature covers the exact raw payload bytes. A payload with
	// insignificant JSON whitespace verifies only when signed verbatim.
	rawRule := `{"id":"test.raw.rule",` +
		`"family":"sqli",` +
		`"confidence":"high",` +
		`"matcher":"literal",` +
		`"patterns":["union"],` +
		`"requires":null,` +
		`"keys":[],` +
		`"fields":["query"],` +
		`"default_enabled":true,` +
		`"version":1,` +
		`"published_at":"2026-12-20T10:00:00Z",` +
		`"free_at":"2026-12-20T10:00:00Z",` +
		`"baseline_free":true,` +
		`"deprecated":false}`
	var parsedRule testFeedPayloadRule
	if err := json.Unmarshal([]byte(rawRule), &parsedRule); err != nil {
		t.Fatalf("decode raw rule: %v", err)
	}
	rulesetVersion := testRulesetVersion(t, []testFeedPayloadRule{parsedRule})
	rawPayload := []byte(`{ "schema_version": 1, "sequence": 9,` +
		` "published_at": "2026-12-20T10:00:00Z",` +
		` "ruleset_version": "` + rulesetVersion + `",` +
		` "rules": [` + rawRule + `] }`)
	rawEnvelope := signer.envelopeFromRawPayload(
		t,
		rawPayload,
		signer.keyID,
		FeedAlgorithmEd25519,
	)
	verifiedRaw, err := VerifyEnvelope(rawEnvelope, signer.keys())
	if err != nil {
		t.Fatalf("VerifyEnvelope(raw whitespace payload): %v", err)
	}
	if verifiedRaw.Sequence != 9 || len(verifiedRaw.Rules) != 1 {
		t.Fatalf("verified raw payload = %+v", verifiedRaw)
	}
}

func TestVerifyEnvelopeRejectsInvalidFeeds(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	other := newTestFeedSigner(t)
	validRules := []testFeedPayloadRule{testRule("test.rule.a", 1, true, testNowRFC3339)}
	valid := signer.envelope(t, 2, validRules)
	validPayload := payloadFromEnvelope(t, valid)

	tamperedPayload := append([]byte(nil), valid...)
	index := strings.Index(string(tamperedPayload), `"test.rule.a"`)
	if index < 0 {
		t.Fatal("fixture payload missing rule id")
	}
	tamperedPayload[index+1] = 'X'

	badSignature := append([]byte(nil), valid...)
	sigStart := strings.Index(string(badSignature), `"signature":"`)
	if sigStart < 0 {
		t.Fatal("fixture envelope missing signature")
	}
	sigValueStart := sigStart + len(`"signature":"`)
	badSignature[sigValueStart] = 'A'
	if valid[sigValueStart] == 'A' {
		badSignature[sigValueStart] = 'B'
	}

	wrongAlgorithm := signer.envelopeFromRawPayload(
		t,
		validPayload,
		signer.keyID,
		"rsa",
	)
	missingAlgorithm := []byte(strings.Replace(
		string(valid),
		`"algorithm":"ed25519",`,
		"",
		1,
	))
	unknownKey := signer.unknownKeyEnvelope(t, "unknown-key", 2, validRules)
	signedByOther := other.envelope(t, 2, validRules)

	badRegexRule := testRule("test.rule.regex", 1, true, testNowRFC3339)
	badRegexRule.Matcher = "regex"
	badRegexRule.Patterns = []string{"["}
	badRegex := signer.envelope(t, 2, []testFeedPayloadRule{badRegexRule})

	badFamilyRule := testRule("test.rule.family", 1, true, testNowRFC3339)
	badFamilyRule.Family = "unknown_family"
	badFamily := signer.envelope(t, 2, []testFeedPayloadRule{badFamilyRule})

	versionZeroRule := testRule("test.rule.version", 0, true, testNowRFC3339)
	versionZero := signer.envelope(t, 2, []testFeedPayloadRule{versionZeroRule})

	schemaWrong := signer.envelopeFromRawPayload(
		t,
		[]byte(strings.Replace(string(validPayload), `"schema_version":1`, `"schema_version":2`, 1)),
		signer.keyID,
		FeedAlgorithmEd25519,
	)
	extraField := signer.envelopeFromRawPayload(
		t,
		[]byte(strings.Replace(
			string(validPayload),
			`"sequence":2`,
			`"sequence":2,"unexpected":true`,
			1,
		)),
		signer.keyID,
		FeedAlgorithmEd25519,
	)
	mismatchRuleset := signer.envelopeFromRawPayload(
		t,
		[]byte(strings.Replace(
			string(validPayload),
			`"ruleset_version":"`+testRulesetVersion(t, validRules)+`"`,
			`"ruleset_version":"sha256:`+strings.Repeat("0", 64)+`"`,
			1,
		)),
		signer.keyID,
		FeedAlgorithmEd25519,
	)
	extraRuleField := signer.envelopeFromRawPayload(
		t,
		[]byte(strings.Replace(
			string(validPayload),
			`"deprecated":false`,
			`"deprecated":false,"unexpected":true`,
			1,
		)),
		signer.keyID,
		FeedAlgorithmEd25519,
	)

	tests := []struct {
		name string
		body []byte
		keys map[string]ed25519.PublicKey
		want error
		text string
	}{
		{name: "tampered payload", body: tamperedPayload, keys: signer.keys(), want: ErrInvalidFeed, text: "signature"},
		{name: "tampered signature", body: badSignature, keys: signer.keys(), want: ErrInvalidFeed, text: "signature"},
		{name: "unknown key id", body: unknownKey, keys: signer.keys(), want: ErrInvalidFeed, text: "not trusted"},
		{name: "signed by other key", body: signedByOther, keys: signer.keys(), want: ErrInvalidFeed, text: "signature"},
		{name: "wrong algorithm", body: wrongAlgorithm, keys: signer.keys(), want: ErrInvalidFeed, text: "algorithm"},
		{name: "missing algorithm", body: missingAlgorithm, keys: signer.keys(), want: ErrInvalidFeed, text: "algorithm"},
		{name: "no trusted keys", body: valid, keys: nil, want: ErrPublicKeyUnavailable, text: "公钥"},
		{name: "wrong schema", body: schemaWrong, keys: signer.keys(), want: ErrInvalidFeed, text: "schema_version"},
		{name: "extra payload field", body: extraField, keys: signer.keys(), want: ErrInvalidFeed, text: "unknown field"},
		{name: "extra rule field", body: extraRuleField, keys: signer.keys(), want: ErrInvalidFeed, text: "unknown field"},
		{name: "ruleset mismatch", body: mismatchRuleset, keys: signer.keys(), want: ErrInvalidFeed, text: "ruleset_version"},
		{name: "invalid regex", body: badRegex, keys: signer.keys(), want: ErrInvalidFeed, text: "regex"},
		{name: "unknown family", body: badFamily, keys: signer.keys(), want: ErrInvalidFeed, text: "family"},
		{name: "zero rule version", body: versionZero, keys: signer.keys(), want: ErrInvalidFeed, text: "version"},
		{name: "empty body", body: nil, keys: signer.keys(), want: ErrInvalidFeed, text: "empty"},
		{name: "malformed envelope", body: []byte("{"), keys: signer.keys(), want: ErrInvalidFeed, text: "decode"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := VerifyEnvelope(test.body, test.keys)
			if err == nil || !errors.Is(err, test.want) ||
				!strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.text)) {
				t.Fatalf("VerifyEnvelope error = %v, want %v containing %q", err, test.want, test.text)
			}
		})
	}
}

func TestParsePublicKeyEncodings(t *testing.T) {
	t.Parallel()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	cases := []string{
		hex.EncodeToString(pub),
		base64.StdEncoding.EncodeToString(pub),
		base64.RawStdEncoding.EncodeToString(pub),
		base64.URLEncoding.EncodeToString(pub),
		pemText,
		"\n" + hex.EncodeToString(pub) + "\n",
	}
	for _, spec := range cases {
		parsed, err := ParsePublicKey(spec)
		if err != nil {
			t.Fatalf("ParsePublicKey(%q): %v", spec[:min(12, len(spec))], err)
		}
		if !parsed.Equal(pub) {
			t.Fatalf("ParsePublicKey decoded a different key")
		}
	}

	for _, invalid := range []string{"", "not-a-key", strings.Repeat("zz", 32), strings.Repeat("ab", 31)} {
		if _, err := ParsePublicKey(invalid); err == nil {
			t.Fatalf("ParsePublicKey accepted invalid value %q", invalid)
		}
	}
	_, err = ParsePublicKey("not-a-key")
	if err == nil || strings.Contains(err.Error(), "not-a-key") {
		t.Fatalf("ParsePublicKey error leaked input: %v", err)
	}
}

func TestBuildDefaultPublicKeyPlaceholderIsEmpty(t *testing.T) {
	t.Parallel()
	keyID, spec := BuildDefaultPublicKey()
	if keyID != "" || spec != "" || BuildDefaultPublicKeyIsConfigured() {
		t.Fatalf("public build injected a default feed key: id=%q configured=%v",
			keyID, spec != "")
	}
}
