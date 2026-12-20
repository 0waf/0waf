// Package rulefeed implements the 0waf signed rule feed client.
//
// # Wire protocol and verification
//
// The feed endpoint returns an envelope with key_id, algorithm, signature, and
// payload. algorithm must be exactly "ed25519", key_id must identify a trusted
// public key, and signature must be a standard base64 Ed25519 signature over
// the exact UTF-8 bytes of the raw payload member. Verification happens before
// the payload is parsed or re-encoded. The payload schema is:
//
//	schema_version = 1
//	sequence, published_at, ruleset_version
//	rules[] with id/family/confidence/matcher/patterns/requires/keys/fields/
//	default_enabled/version/published_at/free_at/baseline_free/deprecated
//
// The rules are converted to pkg/rulecatalog.Catalog and validated (enums,
// patterns, guards, regexes, duplicate IDs). The computed ruleset_version must
// equal the signed payload ruleset_version.
//
// # Anti-rollback and channel semantics
//
// A payload sequence lower than the highest accepted sequence is rejected.
// Same-sequence content changes are accepted (free rules become available over
// time); identical content is idempotent and does not invoke the deployer.
//
// A subscription token is sent only as Authorization: Bearer and is never
// logged or stored in plaintext. When a usable token is sent and the response
// does not omit/downgrade an unexpired paid local rule, the response is a full
// subscription snapshot and replaces the runtime catalog (rejecting rule
// version downgrades). When no usable token is sent, or the response looks
// like a free snapshot because an unexpired paid local rule is absent or older
// in the response, rules merge by ID/version: new/upgraded free rules are
// applied, local higher versions are kept, unexpired paid subscription rules
// are retained, offline-imported rules are retained, and expired/removed free
// rules not present in the snapshot are dropped.
//
// # Configuration and storage
//
// Environment overrides (applied at wafd control startup):
//
//	WAF_RULE_FEED_URL              default feed URL (DB URL override wins)
//	WAF_RULE_FEED_TOKEN            one-time bootstrap token, encrypted into SQLite
//	WAF_RULE_FEED_PUBLIC_KEY       Ed25519 public key (hex/base64/PKIX PEM)
//	WAF_RULE_FEED_PUBLIC_KEYS      extra trusted keys as key_id=key,... entries
//	WAF_RULE_FEED_KEY_ID           key_id for WAF_RULE_FEED_PUBLIC_KEY (default v1)
//	WAF_RULE_FEED_INTERVAL         periodic interval (default 24h) or off
//	WAF_RULE_FEED_ALLOW_INSECURE   allow plain HTTP loopback test URLs only
//
// Matching control.rule_feed YAML/JSON fields are url, public_key, key_id,
// interval, and allow_insecure. Builds may inject default key_id/public_key
// with -ldflags "-X github.com/0waf/0waf/internal/rulefeed.buildDefaultKeyID=...
// -X github.com/0waf/0waf/internal/rulefeed.buildDefaultPublicKey=...". Public
// builds leave both empty and verification fails closed when no key is
// configured.
//
// Tokens are encrypted with AES-256-GCM using an HKDF-SHA256 derived key
// (label "0waf:rule-feed-token:v1") from control.certificates.master_key_file.
// SQLite stores ciphertext, nonce, mask (last four characters), and derived
// key fingerprint/version. If the master key is absent or does not match, feed
// status reports the token as unavailable and checks safely degrade to the
// free feed instead of exposing or skipping verification.
//
// The runtime catalog, per-rule feed metadata, current sequence/channel state,
// and the five most recent applied snapshots (feed signed envelopes or offline
// packages plus metadata) are committed atomically with the existing
// apply_records row only after the existing publish/compile/deployer apply
// chain succeeds. Manual rollback re-validates the stored package/metadata and
// signed envelope (for feed snapshots), compiles/deploys through the same
// chain, and never lowers the accepted feed sequence watermark.
//
// Offline /api/v1/rule-catalog imports use the same apply/history pipeline but
// preserve accepted feed sequence/anti-rollback state. They set the active
// source/channel to offline and retain feed metadata for identical rules so a
// later anonymous free snapshot can merge without downgrading them.
package rulefeed
