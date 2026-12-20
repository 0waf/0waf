package nginxconf

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzRenderHTTPBody(f *testing.F) {
	addSpec := func(spec Spec) {
		data, err := json.Marshal(spec)
		if err != nil {
			f.Fatalf("marshal fuzz seed spec: %v", err)
		}
		f.Add(data)
	}

	addSpec(fuzzBaseHTTPv4Spec())
	addSpec(fuzzHTTPSv4Spec())
	addSpec(fuzzIPv6Spec())
	addSpec(fuzzHashDiagnosticsSpec())
	addSpec(fuzzMinimalSpec())
	runtimeSpec := fuzzBaseHTTPv4Spec()
	runtimeSpec.EventSocket = "/run/waf/events.sock"
	runtimeSpec.CCZoneName = "waf_cc"
	runtimeSpec.CCZoneSize = "16m"
	runtimeSpec.GeoIPDB = "/etc/waf/geoip/ip-country.mmdb"
	runtimeSpec.TrustedProxies = []string{"2001:db8::/32", "10.0.0.0/8"}
	runtimeSpec.Sites[0].PolicyRevision = 17
	addSpec(runtimeSpec)

	addMutated := func(mutate func(*Spec)) {
		spec := fuzzBaseHTTPv4Spec()
		mutate(&spec)
		addSpec(spec)
	}
	httpsSpec := func(mutate func(*Spec)) {
		spec := fuzzHTTPSv4Spec()
		mutate(&spec)
		addSpec(spec)
	}

	// Diagnostics paths and listener conflicts.
	addMutated(func(spec *Spec) { spec.Diagnostics.StatusPath = DefaultMetricsPath })
	addMutated(func(spec *Spec) { spec.Diagnostics.StatusPath = "/__waf/../status" })
	addMutated(func(spec *Spec) { spec.Diagnostics.MetricsPath = "/__waf/metrics;x" })
	addMutated(func(spec *Spec) { spec.Diagnostics.StatusListen = "0.0.0.0:18080" })
	addMutated(func(spec *Spec) { spec.Diagnostics.StatusListen = "127.0.0.1:18080" })
	addMutated(func(spec *Spec) { spec.PackPath = "packs/demo.pack" })
	addMutated(func(spec *Spec) { spec.PackPath = "/etc/waf/../packs/demo.pack" })
	addMutated(func(spec *Spec) { spec.PackPath = "/" + strings.Repeat("p", maxPathBytes+1) })

	// Listener validation and conflicts.
	addMutated(func(spec *Spec) { spec.Listeners[0].Port = 0 })
	addMutated(func(spec *Spec) { spec.Listeners[0].Port = -1 })
	addMutated(func(spec *Spec) { spec.Listeners[0].Port = 65536 })
	addMutated(func(spec *Spec) { spec.Listeners[0].BindAddress = "127.0.0.1:80" })
	addMutated(func(spec *Spec) { spec.Listeners[0].BindAddress = "fe80::1%eth0" })
	addMutated(func(spec *Spec) { spec.Listeners[0].BindAddress = "localhost" })
	addMutated(func(spec *Spec) { spec.Listeners[0].BindAddress = "10.0.0.0/24" })
	addMutated(func(spec *Spec) { spec.Listeners[0].BindAddress = "" })
	addMutated(func(spec *Spec) { spec.Listeners[0].Protocol = "tcp" })
	addMutated(func(spec *Spec) { spec.Listeners[0].ID = strings.Repeat("l", maxIdentifierBytes+1) })
	addMutated(func(spec *Spec) { spec.Listeners[0].ID = "listener http" })
	addMutated(func(spec *Spec) { spec.Listeners = append(spec.Listeners, spec.Listeners[0]) })
	addMutated(func(spec *Spec) {
		duplicate := spec.Listeners[0]
		duplicate.ID = "listener_http_dup"
		spec.Listeners = append(spec.Listeners, duplicate)
	})
	addMutated(func(spec *Spec) {
		spec.Listeners = append(spec.Listeners, Listener{
			ID:          "listener_https_same",
			BindAddress: "192.0.2.10",
			Port:        80,
			Protocol:    ProtocolHTTPS,
		})
	})

	// Site hosts, listeners, and certificates.
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "www.example.com:80" })
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "*.example.com" })
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "2001:db8::/32" })
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "10.0.0.0/24" })
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "bad_host" })
	addMutated(func(spec *Spec) { spec.Sites[0].Host = "[2001:db8::1]:80" })
	addMutated(func(spec *Spec) {
		spec.Sites[0].Host = strings.Repeat("a", maxDNSLabelBytes+1) + ".example.com"
	})
	addMutated(func(spec *Spec) { spec.Sites[0].Host = strings.Repeat("a", maxDNSHostBytes+1) })
	addMutated(func(spec *Spec) { spec.Sites[0].ListenerIDs = []string{"missing"} })
	addMutated(func(spec *Spec) {
		spec.Sites[0].ListenerIDs = []string{"listener_http", "listener_http"}
	})
	addMutated(func(spec *Spec) { spec.Sites[0].ListenerIDs = nil })
	addMutated(func(spec *Spec) {
		spec.Sites = append(spec.Sites, Site{
			ID:          "site_other",
			Host:        "www.example.com",
			ListenerIDs: []string{"listener_http"},
		})
	})
	addMutated(func(spec *Spec) { spec.Sites[0].ID = "bad site" })
	addMutated(func(spec *Spec) { spec.Sites = append(spec.Sites, spec.Sites[0]) })
	addMutated(func(spec *Spec) {
		spec.Sites[0].CertificatePath = "/etc/waf/certs/x.pem"
	})
	httpsSpec(func(spec *Spec) {
		spec.Sites[0].CertificatePath = "/etc/waf/certs/x.pem"
	})
	httpsSpec(func(spec *Spec) { spec.Sites[0].CertificatePath = "" })
	httpsSpec(func(spec *Spec) { spec.Sites[0].CertificatePath = "certs/fullchain.pem" })
	httpsSpec(func(spec *Spec) { spec.Sites[0].CertificatePath = "/" })
	httpsSpec(func(spec *Spec) {
		spec.Sites[0].CertificatePath = "/etc/waf/certs/../fullchain.pem"
	})
	httpsSpec(func(spec *Spec) {
		spec.Sites[0].CertificatePath = "/etc/waf/certs/full;chain.pem"
	})
	httpsSpec(func(spec *Spec) { spec.Sites[0].CertificateKeyPath = "" })
	httpsSpec(func(spec *Spec) {
		spec.Sites[0].ListenerIDs = []string{"listener_http"}
		spec.Sites[0].CertificatePath = ""
	})

	// Body policy validation.
	addMutated(func(spec *Spec) { spec.Sites[0].Body.Mode = "full" })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.WindowBytes = 4096 })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.WindowBytes = 2 << 20 })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.OverlapBytes = 0 })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.OverlapBytes = 64 << 10 })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.StreamLimitBytes = 0 })
	addMutated(func(spec *Spec) { spec.Sites[0].Body.StreamLimitBytes = MaxBodyStreamLimitBytes + 1 })
	addMutated(func(spec *Spec) {
		spec.Sites[0].Body.Mode = BodyModeHeaderOnly
		spec.Sites[0].Body.StreamForward = true
	})
	addMutated(func(spec *Spec) {
		spec.Sites[0].Body.Mode = BodyModeBuffer
		spec.Sites[0].Body.StreamForward = true
	})

	// Upstream addresses, algorithms, and health checks.
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.0/24:80" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.1" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.1:0" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.1:65536" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.1:http" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "[fe80::1%eth0]:80" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "[2001:db8::1]" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "2001:db8::1:80" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "bad_host:80" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers[0].Address = "10.0.0.11:8080" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Algorithm = "random" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Algorithm = AlgorithmHash })
	addMutated(func(spec *Spec) {
		spec.Sites[0].Upstream.Algorithm = AlgorithmRoundRobin
		spec.Sites[0].Upstream.HashKey = "$request_uri"
	})
	addMutated(func(spec *Spec) {
		spec.Sites[0].Upstream.Algorithm = AlgorithmHash
		spec.Sites[0].Upstream.HashKey = "request_uri"
	})
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.HealthCheck.MaxFails = -1 })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.HealthCheck.MaxFails = 1_000_001 })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.HealthCheck.FailTimeout = "0s" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.HealthCheck.FailTimeout = "10seconds" })
	addMutated(func(spec *Spec) { spec.Sites[0].Upstream.Servers = nil })
	addMutated(func(spec *Spec) {
		spec.Sites[0].Upstream.Servers = append(
			spec.Sites[0].Upstream.Servers,
			spec.Sites[0].Upstream.Servers[0],
		)
	})
	addMutated(func(spec *Spec) { spec.SchemaVersion = 2 })
	addMutated(func(spec *Spec) { spec.Listeners = nil })

	// Runtime NGINX directives and policy revision.
	addMutated(func(spec *Spec) { spec.EventSocket = "run/waf/events.sock" })
	addMutated(func(spec *Spec) { spec.EventSocket = "/" + strings.Repeat("e", 107) })
	addMutated(func(spec *Spec) { spec.EventSocket = "/run/waf/events.sock;" })
	addMutated(func(spec *Spec) { spec.EventSocket = "/run/waf/events sock" })
	addMutated(func(spec *Spec) { spec.CCZoneName = "waf_cc" })
	addMutated(func(spec *Spec) { spec.CCZoneSize = "16m" })
	addMutated(func(spec *Spec) {
		spec.CCZoneName = "waf_cc"
		spec.CCZoneSize = "63k"
	})
	addMutated(func(spec *Spec) {
		spec.CCZoneName = "waf/cc"
		spec.CCZoneSize = "16m"
	})
	addMutated(func(spec *Spec) { spec.GeoIPDB = "geoip/country.mmdb" })
	addMutated(func(spec *Spec) { spec.GeoIPDB = "/etc/waf/geoip/{country}.mmdb" })
	addMutated(func(spec *Spec) { spec.TrustedProxies = []string{"10.0.0.1"} })
	addMutated(func(spec *Spec) {
		spec.TrustedProxies = []string{"10.0.0.0/8", "10.0.0.1/8"}
	})
	addMutated(func(spec *Spec) {
		spec.TrustedProxies = []string{"10.0.0.0/8", "2001:DB8::/32"}
	})
	addMutated(func(spec *Spec) { spec.Sites[0].PolicyRevision = -1 })
	addMutated(func(spec *Spec) { spec.Sites[0].PolicyRevision = 17 })

	rawSeeds := [][]byte{
		[]byte(""),
		[]byte("{"),
		[]byte("[]"),
		[]byte("null"),
		[]byte("{}"),
		[]byte(`{"unknown":true}`),
		[]byte(`{} {}`),
		[]byte(`{"listeners":"not-a-list"}`),
		[]byte(`{"schema_version":1e999}`),
		{0xff, 0xfe, '{', '}'},
		[]byte("{\"schema_version\":1}\x00"),
	}
	for _, seed := range rawSeeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		spec, ok := decodeFuzzSpec(data)
		if !ok {
			return
		}

		validateErr := Validate(spec)
		first, renderErr := renderHTTPBody(spec)
		if renderErr != nil {
			return
		}
		if validateErr != nil {
			t.Fatalf("RenderHTTPBody succeeded but Validate failed: %v", validateErr)
		}
		second, err := renderHTTPBody(spec)
		if err != nil {
			t.Fatalf("second RenderHTTPBody failed after first succeeded: %v", err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf(
				"RenderHTTPBody is not deterministic: first %d bytes, second %d bytes",
				len(first),
				len(second),
			)
		}
		if len(first) > MaxConfigBytes {
			t.Fatalf(
				"RenderHTTPBody returned %d bytes, above MaxConfigBytes=%d",
				len(first),
				MaxConfigBytes,
			)
		}
	})
}

func decodeFuzzSpec(data []byte) (Spec, bool) {
	if !utf8.Valid(data) {
		return Spec{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var spec Spec
	if err := dec.Decode(&spec); err != nil {
		return Spec{}, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Spec{}, false
	}
	return spec, true
}

func fuzzBaseHTTPv4Spec() Spec {
	return Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_http",
			BindAddress: "192.0.2.10",
			Port:        80,
			Protocol:    ProtocolHTTP,
		}},
		Sites: []Site{{
			ID:          "site_demo",
			Host:        "www.example.com",
			ListenerIDs: []string{"listener_http"},
			Upstream: UpstreamPool{
				Algorithm: AlgorithmRoundRobin,
				Servers: []UpstreamServer{
					{Address: "10.0.0.12:8080", Weight: 200},
					{Address: "10.0.0.11:8080", Weight: 100},
				},
				HealthCheck: &HealthCheck{
					MaxFails:    3,
					FailTimeout: "10s",
				},
			},
			Mode: ModeEnforce,
			Body: BodyPolicy{
				Mode:             BodyModeStream,
				WindowBytes:      64 << 10,
				OverlapBytes:     4 << 10,
				StreamLimitBytes: 16 << 20,
				StreamForward:    false,
			},
		}},
		PackPath: "/etc/waf/packs/sha256-demo.pack",
		Diagnostics: Diagnostics{
			StatusPath:  DefaultStatusPath,
			MetricsPath: DefaultMetricsPath,
		},
	}
}

func fuzzHTTPSv4Spec() Spec {
	return Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_https",
			BindAddress: "192.0.2.10",
			Port:        443,
			Protocol:    ProtocolHTTPS,
			HTTP2:       true,
		}},
		Sites: []Site{{
			ID:                 "site_web",
			Host:               "www.example.com",
			ListenerIDs:        []string{"listener_https"},
			CertificatePath:    "/etc/waf/certs/example/fullchain.pem",
			CertificateKeyPath: "/etc/waf/certs/example/key.pem",
			Upstream: UpstreamPool{
				Algorithm: AlgorithmLeastConn,
				Servers: []UpstreamServer{
					{Address: "10.0.1.10:8443", Weight: 100},
					{Address: "10.0.1.11:8443", Weight: 50},
				},
			},
			Mode: ModeObserve,
			Body: BodyPolicy{
				Mode:             BodyModeBuffer,
				WindowBytes:      32 << 10,
				OverlapBytes:     8 << 10,
				StreamLimitBytes: 1 << 20,
			},
		}},
		PackPath: "/etc/waf/packs/sha256-web.pack",
	}
}

func fuzzIPv6Spec() Spec {
	return Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_v6",
			BindAddress: "2001:DB8::10",
			Port:        8443,
			Protocol:    ProtocolHTTPS,
			HTTP2:       true,
		}},
		Sites: []Site{{
			ID:              "site_v6",
			Host:            "2001:DB8::20",
			ListenerIDs:     []string{"listener_v6"},
			CertificatePath: "/etc/waf/certs/v6/fullchain.pem",
			Upstream: UpstreamPool{
				Algorithm: AlgorithmIPHash,
				Servers: []UpstreamServer{{
					Address: "[2001:DB8::30]:8080",
					Weight:  100,
				}},
			},
			Mode: ModeEnforce,
		}},
		PackPath: "/etc/waf/packs/sha256-v6.pack",
	}
}

func fuzzHashDiagnosticsSpec() Spec {
	spec := fuzzBaseHTTPv4Spec()
	spec.Sites[0].Upstream.Algorithm = AlgorithmHash
	spec.Sites[0].Upstream.HashKey = "$request_uri"
	spec.Sites[0].Body.Mode = BodyModeStream
	spec.Sites[0].Body.StreamForward = true
	spec.Diagnostics = Diagnostics{
		StatusPath:  "/__internal/status",
		MetricsPath: "/__internal/metrics",
	}
	return spec
}

func fuzzMinimalSpec() Spec {
	return Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_min",
			BindAddress: "127.0.0.1",
			Port:        8080,
			Protocol:    ProtocolHTTP,
		}},
		Sites: []Site{{
			ID:          "site_min",
			Host:        "example.com",
			ListenerIDs: []string{"listener_min"},
			Upstream: UpstreamPool{
				Servers: []UpstreamServer{{Address: "127.0.0.1:8081", Weight: 100}},
			},
		}},
		PackPath: "/etc/waf/packs/sha256-min.pack",
	}
}
