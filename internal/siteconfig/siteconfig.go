// Package siteconfig defines the complete versioned configuration of one
// protected site: one exact host, its listener bindings, optional TLS
// certificate reference, one upstream pool, and its WAF policy.
//
// A site config document is immutable once saved as a site revision. The
// package is pure: it performs no I/O, database access, or NGINX reloads.
package siteconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/pkg/jsonstrict"
	"github.com/0waf/0waf/pkg/policy"
	"github.com/0waf/0waf/pkg/ptr"
)

const (
	// SchemaVersion is the only supported site config document schema.
	SchemaVersion = 1

	// MaxDocumentBytes bounds one site config document.
	MaxDocumentBytes = 4 << 20

	MaxListeners            = 64
	MaxUpstreamServers      = 4096
	MaxHealthCheckMaxFails  = domain.MaxHealthCheckMaxFails
	DefaultUpstreamWeight   = domain.DefaultUpstreamWeight
	MaxUpstreamWeight       = domain.MaxUpstreamWeight
	DefaultAlgorithm        = domain.AlgorithmRoundRobin
	DefaultUpstreamProtocol = domain.ProtocolHTTP
)

// Upstream is one weighted origin server. Disabled servers are kept in the
// configuration but omitted from the generated NGINX upstream block.
type Upstream struct {
	Address string `json:"address"`
	Weight  int    `json:"weight"`
	Enabled bool   `json:"enabled"`
}

// UpstreamPool is the single origin pool owned by a site. Multiple servers in
// the pool provide load balancing and failover; route-level group selection no
// longer exists.
type UpstreamPool struct {
	Algorithm          string              `json:"algorithm"`
	HashKey            string              `json:"hash_key,omitempty"`
	HealthCheck        *domain.HealthCheck `json:"health_check,omitempty"`
	Servers            []Upstream          `json:"servers"`
	Protocol           string              `json:"protocol,omitempty"`
	ProxySSLServerName *bool               `json:"proxy_ssl_server_name,omitempty"`
	ProxySSLVerify     *bool               `json:"proxy_ssl_verify,omitempty"`
	ProxySSLName       string              `json:"proxy_ssl_name,omitempty"`
}

// canonical returns the form used for deterministic JSON: default HTTP
// protocol and default-true SSL options are omitted.
func (p UpstreamPool) canonical() UpstreamPool {
	out := p
	if out.Protocol != domain.ProtocolHTTPS {
		out.Protocol = ""
		out.ProxySSLServerName = nil
		out.ProxySSLVerify = nil
		out.ProxySSLName = ""
		return out
	}
	if out.ProxySSLServerName != nil && *out.ProxySSLServerName {
		out.ProxySSLServerName = nil
	}
	if out.ProxySSLVerify != nil && *out.ProxySSLVerify {
		out.ProxySSLVerify = nil
	}
	return out
}

// Document is the complete site configuration saved as one immutable site
// config revision.
type Document struct {
	SchemaVersion     int                     `json:"schema_version"`
	ListenerIDs       []string                `json:"listener_ids"`
	Host              string                  `json:"host"`
	UpstreamHost      string                  `json:"upstream_host,omitempty"`
	CertificateID     string                  `json:"certificate_id,omitempty"`
	CustomConfig      string                  `json:"custom_config,omitempty"`
	BlockPage         *blockpage.Override     `json:"block_page,omitempty"`
	RequestHeaders    *[]domain.RequestHeader `json:"request_headers,omitempty"`
	ClientMaxBodySize *int                    `json:"client_max_body_size,omitempty"`
	Upstream          UpstreamPool            `json:"upstream"`
	Policy            policy.Document         `json:"policy"`
}

// Default returns a valid starter document with default WAF policy, no
// listeners or host, an empty round-robin upstream pool, and no certificate.
// Callers must add a host and one enabled upstream server before saving; a
// site may remain unbound to listeners until one is selected.
func Default() Document {
	return Document{
		SchemaVersion: SchemaVersion,
		ListenerIDs:   []string{},
		Host:          "",
		CertificateID: "",
		Upstream: UpstreamPool{
			Algorithm:          DefaultAlgorithm,
			Protocol:           DefaultUpstreamProtocol,
			ProxySSLServerName: ptr.BoolPtr(true),
			ProxySSLVerify:     ptr.BoolPtr(true),
			Servers:            []Upstream{},
		},
		Policy: policy.Default(),
	}
}

type upstreamServerInput struct {
	Address string `json:"address"`
	Weight  *int   `json:"weight"`
	Enabled *bool  `json:"enabled"`
}

type upstreamPoolInput struct {
	Algorithm          string                `json:"algorithm"`
	HashKey            string                `json:"hash_key"`
	HealthCheck        *domain.HealthCheck   `json:"health_check"`
	Servers            []upstreamServerInput `json:"servers"`
	Protocol           *string               `json:"protocol"`
	ProxySSLServerName *bool                 `json:"proxy_ssl_server_name"`
	ProxySSLVerify     *bool                 `json:"proxy_ssl_verify"`
	ProxySSLName       *string               `json:"proxy_ssl_name"`
}

type documentInput struct {
	SchemaVersion     *int                    `json:"schema_version"`
	ListenerIDs       []string                `json:"listener_ids"`
	Host              *string                 `json:"host"`
	UpstreamHost      *string                 `json:"upstream_host"`
	CertificateID     *string                 `json:"certificate_id"`
	CustomConfig      *string                 `json:"custom_config"`
	BlockPage         *blockpage.Override     `json:"block_page"`
	RequestHeaders    *[]domain.RequestHeader `json:"request_headers"`
	ClientMaxBodySize *int                    `json:"client_max_body_size"`
	Upstream          *upstreamPoolInput      `json:"upstream"`
	Policy            *policy.Document        `json:"policy"`
}

// Parse strictly decodes, normalizes, and validates one site config document.
// Omitted policy fields use the default policy; omitted server weight defaults
// to 100 and omitted server enabled defaults to true.
func Parse(data []byte) (Document, error) {
	if len(data) == 0 {
		return Document{}, errors.New("site config must not be empty")
	}
	if len(data) > MaxDocumentBytes {
		return Document{}, fmt.Errorf("site config exceeds %d bytes", MaxDocumentBytes)
	}
	if !utf8.Valid(data) {
		return Document{}, errors.New("site config is not valid UTF-8")
	}

	var input *documentInput
	if err := jsonstrict.DecodeLabeled(data, &input, "site config"); err != nil {
		return Document{}, err
	}
	if input == nil {
		return Document{}, errors.New("site config must be a JSON object")
	}

	doc := Default()
	if input.SchemaVersion != nil {
		doc.SchemaVersion = *input.SchemaVersion
	}
	if input.ListenerIDs != nil {
		doc.ListenerIDs = append([]string(nil), input.ListenerIDs...)
	}
	if input.Host != nil {
		doc.Host = *input.Host
	}
	if input.UpstreamHost != nil {
		doc.UpstreamHost = *input.UpstreamHost
	}
	if input.CertificateID != nil {
		doc.CertificateID = *input.CertificateID
	}
	if input.CustomConfig != nil {
		doc.CustomConfig = *input.CustomConfig
	}
	if input.BlockPage != nil {
		doc.BlockPage = input.BlockPage
	}
	if input.RequestHeaders != nil {
		headers := append([]domain.RequestHeader{}, (*input.RequestHeaders)...)
		doc.RequestHeaders = &headers
	}
	if input.ClientMaxBodySize != nil {
		value := *input.ClientMaxBodySize
		doc.ClientMaxBodySize = &value
	}
	if input.Policy != nil {
		doc.Policy = *input.Policy
	}
	if input.Upstream != nil {
		protocol := DefaultUpstreamProtocol
		if input.Upstream.Protocol != nil {
			protocol = *input.Upstream.Protocol
		}
		proxySSLServerName := true
		if input.Upstream.ProxySSLServerName != nil {
			proxySSLServerName = *input.Upstream.ProxySSLServerName
		}
		proxySSLVerify := true
		if input.Upstream.ProxySSLVerify != nil {
			proxySSLVerify = *input.Upstream.ProxySSLVerify
		}
		proxySSLName := ""
		if input.Upstream.ProxySSLName != nil {
			proxySSLName = *input.Upstream.ProxySSLName
		}
		pool := UpstreamPool{
			Algorithm:          input.Upstream.Algorithm,
			HashKey:            input.Upstream.HashKey,
			HealthCheck:        input.Upstream.HealthCheck,
			Servers:            make([]Upstream, 0, len(input.Upstream.Servers)),
			Protocol:           protocol,
			ProxySSLServerName: ptr.BoolPtr(proxySSLServerName),
			ProxySSLVerify:     ptr.BoolPtr(proxySSLVerify),
			ProxySSLName:       proxySSLName,
		}
		for _, server := range input.Upstream.Servers {
			weight := DefaultUpstreamWeight
			if server.Weight != nil {
				weight = *server.Weight
			}
			enabled := true
			if server.Enabled != nil {
				enabled = *server.Enabled
			}
			pool.Servers = append(pool.Servers, Upstream{
				Address: server.Address,
				Weight:  weight,
				Enabled: enabled,
			})
		}
		doc.Upstream = pool
	}
	return doc.Normalize()
}

// Normalize applies defaults, canonicalizes ordering, and validates all
// fields. Listener existence, HTTPS/certificate compatibility, and listener
// collisions are cross-resource checks performed by the publish pipeline.
func (d Document) Normalize() (Document, error) {
	doc := d
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = SchemaVersion
	}
	if doc.SchemaVersion != SchemaVersion {
		return Document{}, fmt.Errorf(
			"schema_version must be %d, got %d",
			SchemaVersion,
			doc.SchemaVersion,
		)
	}

	policyDoc, err := doc.Policy.NormalizeAndValidate()
	if err != nil {
		return Document{}, fmt.Errorf("policy: %w", err)
	}
	doc.Policy = policyDoc

	if len(doc.ListenerIDs) > MaxListeners {
		return Document{}, fmt.Errorf(
			"listener_ids: at most %d listeners are supported",
			MaxListeners,
		)
	}
	listenerIDs := make([]string, len(doc.ListenerIDs))
	copy(listenerIDs, doc.ListenerIDs)
	slices.Sort(listenerIDs)
	for index, listenerID := range listenerIDs {
		if err := validateIdentifier(fmt.Sprintf("listener_ids[%d]", index), listenerID); err != nil {
			return Document{}, err
		}
		if index > 0 && listenerIDs[index-1] == listenerID {
			return Document{}, fmt.Errorf(
				"listener_ids[%d]: duplicate listener id %q",
				index,
				listenerID,
			)
		}
	}
	doc.ListenerIDs = listenerIDs

	host, err := domain.NormalizeHost(doc.Host)
	if err != nil {
		return Document{}, fmt.Errorf("host: %w", err)
	}
	doc.Host = host

	upstreamHost, err := domain.NormalizeUpstreamHost(doc.UpstreamHost)
	if err != nil {
		return Document{}, fmt.Errorf("upstream_host: %w", err)
	}
	doc.UpstreamHost = upstreamHost

	if doc.CertificateID != "" {
		if err := validateIdentifier("certificate_id", doc.CertificateID); err != nil {
			return Document{}, err
		}
	}
	customConfig, err := domain.NormalizeCustomConfig(doc.CustomConfig)
	if err != nil {
		return Document{}, fmt.Errorf("custom_config: %w", err)
	}
	doc.CustomConfig = customConfig

	blockPage, err := blockpage.NormalizeOverride(doc.BlockPage)
	if err != nil {
		return Document{}, fmt.Errorf("block_page: %w", err)
	}
	doc.BlockPage = blockPage

	if doc.RequestHeaders != nil {
		headers, err := domain.NormalizeRequestHeaders("request_headers", *doc.RequestHeaders)
		if err != nil {
			return Document{}, err
		}
		doc.RequestHeaders = &headers
	}
	if doc.ClientMaxBodySize != nil {
		if err := domain.ValidateClientMaxBodySize(*doc.ClientMaxBodySize); err != nil {
			return Document{}, fmt.Errorf("client_max_body_size: %w", err)
		}
		value := *doc.ClientMaxBodySize
		doc.ClientMaxBodySize = &value
	}

	upstream, err := normalizeUpstream(doc.Upstream)
	if err != nil {
		return Document{}, fmt.Errorf("upstream: %w", err)
	}
	doc.Upstream = upstream
	return doc, nil
}

func normalizeUpstream(input UpstreamPool) (UpstreamPool, error) {
	settings, err := domain.NormalizeUpstreamSettings("", domain.UpstreamSettings{
		Algorithm:          input.Algorithm,
		HashKey:            input.HashKey,
		HealthCheck:        input.HealthCheck,
		Protocol:           input.Protocol,
		ProxySSLServerName: input.ProxySSLServerName,
		ProxySSLVerify:     input.ProxySSLVerify,
		ProxySSLName:       input.ProxySSLName,
	})
	if err != nil {
		return UpstreamPool{}, err
	}
	serverInputs := make([]domain.UpstreamServerSetting, len(input.Servers))
	for index, server := range input.Servers {
		serverInputs[index] = domain.UpstreamServerSetting{
			Address: server.Address,
			Weight:  server.Weight,
			Enabled: server.Enabled,
		}
	}
	servers, err := domain.NormalizeUpstreamServers(
		"",
		serverInputs,
		MaxUpstreamServers,
		true,
	)
	if err != nil {
		return UpstreamPool{}, err
	}
	out := input
	out.Algorithm = settings.Algorithm
	out.HashKey = settings.HashKey
	out.HealthCheck = settings.HealthCheck
	out.Protocol = settings.Protocol
	out.ProxySSLServerName = settings.ProxySSLServerName
	out.ProxySSLVerify = settings.ProxySSLVerify
	out.ProxySSLName = settings.ProxySSLName
	out.Servers = make([]Upstream, len(servers))
	for index, server := range servers {
		out.Servers[index] = Upstream{
			Address: server.Address,
			Weight:  server.Weight,
			Enabled: server.Enabled,
		}
	}
	return out, nil
}

func validateIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s: must not be empty", field)
	}
	if len(value) > domain.MaxIDBytes {
		return fmt.Errorf(
			"%s: length %d exceeds %d bytes",
			field,
			len(value),
			domain.MaxIDBytes,
		)
	}
	if !domain.IsValidIdentifier(value) {
		return fmt.Errorf(
			"%s: must match [A-Za-z0-9][A-Za-z0-9_.-]*",
			field,
		)
	}
	return nil
}

// CanonicalJSON returns the deterministic JSON encoding used for hashing and
// storage. Expired markers on policy rules are cleared before encoding.
func (d Document) CanonicalJSON() ([]byte, error) {
	normalized, err := d.Normalize()
	if err != nil {
		return nil, err
	}
	policyJSON, err := normalized.Policy.CanonicalJSON()
	if err != nil {
		return nil, fmt.Errorf("canonicalize policy: %w", err)
	}
	upstream := normalized.Upstream.canonical()
	type canonicalDocument struct {
		SchemaVersion     int                     `json:"schema_version"`
		ListenerIDs       []string                `json:"listener_ids"`
		Host              string                  `json:"host"`
		UpstreamHost      string                  `json:"upstream_host,omitempty"`
		CertificateID     string                  `json:"certificate_id,omitempty"`
		CustomConfig      string                  `json:"custom_config,omitempty"`
		BlockPage         *blockpage.Override     `json:"block_page,omitempty"`
		Upstream          UpstreamPool            `json:"upstream"`
		Policy            json.RawMessage         `json:"policy"`
		RequestHeaders    *[]domain.RequestHeader `json:"request_headers,omitempty"`
		ClientMaxBodySize *int                    `json:"client_max_body_size,omitempty"`
	}
	canonical := canonicalDocument{
		SchemaVersion:     normalized.SchemaVersion,
		ListenerIDs:       normalized.ListenerIDs,
		Host:              normalized.Host,
		UpstreamHost:      normalized.UpstreamHost,
		CertificateID:     normalized.CertificateID,
		CustomConfig:      normalized.CustomConfig,
		BlockPage:         normalized.BlockPage,
		Upstream:          upstream,
		Policy:            json.RawMessage(policyJSON),
		RequestHeaders:    normalized.RequestHeaders,
		ClientMaxBodySize: normalized.ClientMaxBodySize,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(canonical); err != nil {
		return nil, fmt.Errorf("encode canonical site config: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalJSONAndSHA256 returns the canonical JSON encoding and its SHA-256
// together so both are guaranteed to come from the same bytes.
func (d Document) CanonicalJSONAndSHA256() ([]byte, string, error) {
	canonical, err := d.CanonicalJSON()
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

// SHA256 returns the lowercase hex SHA-256 of CanonicalJSON.
func (d Document) SHA256() (string, error) {
	_, hash, err := d.CanonicalJSONAndSHA256()
	return hash, err
}

// RefreshExpiry returns a copy with the policy rule expired markers updated
// for the supplied evaluation time. CanonicalJSON clears these markers.
func (d Document) RefreshExpiry(now time.Time) Document {
	out := d
	out.Policy = d.Policy.RefreshExpiry(now)
	return out
}
