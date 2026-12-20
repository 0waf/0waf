package config

import (
	"strings"
	"testing"
)

func TestDecodeNginxRuntimeAndDeployerNginxSettings(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  nginx_module: /opt/waf/ngx_http_waf_module.so
  nginx_status_url: http://127.0.0.1:8080/__waf/status
logd:
  socket: /tmp/events.sock
nginx:
  event_socket: /run/waf/events.sock
  cc_zone_name: waf_cc
  cc_zone_size: 16m
  geoip_db: /etc/waf/geoip/ip-country.mmdb
  trusted_proxies:
    - 10.0.0.0/8
    - "2001:db8::/32"
  status_listen: 127.0.0.1:18080
`))
	if err != nil {
		t.Fatalf("decode YAML: %v", err)
	}
	if cfg.Nginx.EventSocket != "/run/waf/events.sock" ||
		cfg.Nginx.CCZoneName != "waf_cc" ||
		cfg.Nginx.CCZoneSize != "16m" ||
		cfg.Nginx.GeoIPDB != "/etc/waf/geoip/ip-country.mmdb" ||
		cfg.Nginx.StatusListen != "127.0.0.1:18080" {
		t.Fatalf("unexpected yaml nginx config: %+v", cfg.Nginx)
	}
	if len(cfg.Nginx.TrustedProxies) != 2 ||
		cfg.Nginx.TrustedProxies[0] != "10.0.0.0/8" ||
		cfg.Nginx.TrustedProxies[1] != "2001:db8::/32" {
		t.Fatalf("yaml trusted_proxies = %v", cfg.Nginx.TrustedProxies)
	}
	if cfg.Deployer.NginxModule != "/opt/waf/ngx_http_waf_module.so" ||
		cfg.Deployer.NginxStatusURL != "http://127.0.0.1:8080/__waf/status" {
		t.Fatalf("deployer nginx settings = %+v", cfg.Deployer)
	}

	jsonCfg, err := decode(strings.NewReader(`{
		"control": {"listen": "127.0.0.1:18443", "database": "/tmp/control.db"},
		"deployer": {
			"socket": "/tmp/deployer.sock",
			"nginx_module": "/opt/waf/ngx_http_waf_module.so",
			"nginx_status_url": "https://localhost:8443/__waf/status"
		},
		"logd": {"socket": "/tmp/events.sock"},
		"nginx": {
			"event_socket": "/run/waf/events.sock",
			"cc_zone_name": "waf_cc",
			"cc_zone_size": "64k",
			"geoip_db": "/var/lib/waf/geoip/country.mmdb",
			"trusted_proxies": ["10.0.0.0/8", "2001:db8::/32"],
			"status_listen": "[::1]:18080"
		}
	}`))
	if err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if jsonCfg.Nginx.EventSocket != "/run/waf/events.sock" ||
		jsonCfg.Nginx.CCZoneName != "waf_cc" ||
		jsonCfg.Nginx.CCZoneSize != "64k" ||
		jsonCfg.Nginx.GeoIPDB != "/var/lib/waf/geoip/country.mmdb" ||
		jsonCfg.Nginx.StatusListen != "[::1]:18080" ||
		jsonCfg.Deployer.NginxModule != "/opt/waf/ngx_http_waf_module.so" ||
		jsonCfg.Deployer.NginxStatusURL != "https://localhost:8443/__waf/status" {
		t.Fatalf("unexpected JSON nginx settings: nginx=%+v deployer=%+v", jsonCfg.Nginx, jsonCfg.Deployer)
	}
}

func TestDecodeRejectsUnknownNginxField(t *testing.T) {
	t.Parallel()

	_, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
nginx:
  event_socket: /run/waf/events.sock
  bogus: true
`))
	if err == nil || !strings.Contains(err.Error(), "field bogus not found") {
		t.Fatalf("decode error = %v, want unknown nginx field error", err)
	}
}

func TestDecodePartialNginxSectionKeepsDefaultDiagnostics(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
nginx:
  event_socket: /run/waf/events.sock
`))
	if err != nil {
		t.Fatalf("decode YAML: %v", err)
	}
	if cfg.Nginx.EventSocket != "/run/waf/events.sock" {
		t.Fatalf("nginx.event_socket = %q", cfg.Nginx.EventSocket)
	}
	if cfg.Nginx.StatusListen != "127.0.0.1:18080" {
		t.Fatalf("nginx.status_listen = %q, want default 127.0.0.1:18080", cfg.Nginx.StatusListen)
	}
	if cfg.Nginx.GeoIPDB != "/etc/waf/geoip/ip-country.mmdb" {
		t.Fatalf("nginx.geoip_db = %q, want default /etc/waf/geoip/ip-country.mmdb", cfg.Nginx.GeoIPDB)
	}
}

func TestDecodeExplicitEmptyGeoIPDBOverridesDefault(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
nginx:
  geoip_db: ""
`))
	if err != nil {
		t.Fatalf("decode YAML: %v", err)
	}
	if cfg.Nginx.GeoIPDB != "" {
		t.Fatalf("nginx.geoip_db = %q, want empty", cfg.Nginx.GeoIPDB)
	}
}

func TestValidateAcceptsValidNginxRuntimeSettings(t *testing.T) {
	t.Parallel()

	longSocket := "/" + strings.Repeat("s", 106)
	longZoneName := strings.Repeat("A", 255)
	valid := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "default nginx section",
			mutate: func(*Config) {},
		},
		{
			name: "all runtime settings",
			mutate: func(cfg *Config) {
				cfg.Nginx = NginxConfig{
					EventSocket:  "/run/waf/events.sock",
					CCZoneName:   "waf_cc",
					CCZoneSize:   "16m",
					GeoIPDB:      "/etc/waf/geoip/ip-country.mmdb",
					StatusListen: "127.0.0.1:18080",
					TrustedProxies: []string{
						"2001:DB8::/32",
						"10.0.0.1/8",
					},
				}
			},
		},
		{
			name: "event socket at module limit",
			mutate: func(cfg *Config) {
				cfg.Nginx.EventSocket = longSocket
			},
		},
		{
			name: "cc zone name at module limit and minimum size",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = longZoneName
				cfg.Nginx.CCZoneSize = "64k"
			},
		},
		{
			name: "cc zone maximum size",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "64m"
			},
		},
		{
			name: "cc zone bare byte size",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "65536"
			},
		},
		{
			name: "cc zone k size",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf.cc-1"
				cfg.Nginx.CCZoneSize = "512k"
			},
		},
		{
			name: "geoip shape only without existing file",
			mutate: func(cfg *Config) {
				cfg.Nginx.GeoIPDB = "/nonexistent/private/geoip/ip-country.mmdb"
			},
		},
		{
			name: "deployer nginx module shape only without existing file",
			mutate: func(cfg *Config) {
				cfg.Deployer.NginxModule = "/opt/waf/private/ngx_http_waf_module.so"
			},
		},
		{
			name: "deployer nginx status url loopback",
			mutate: func(cfg *Config) {
				cfg.Deployer.NginxStatusURL = "http://[::1]:8080/__waf/status"
			},
		},
		{
			name: "nginx diagnostics status listen loopback",
			mutate: func(cfg *Config) {
				cfg.Nginx.StatusListen = "127.0.0.1:18080"
			},
		},
	}
	for _, test := range valid {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			test.mutate(&cfg)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate rejected valid config: %v", err)
			}
		})
	}
}

type invalidNginxCase struct {
	name   string
	mutate func(*Config)
	want   string
}

func runInvalidNginxCases(t *testing.T, tests []invalidNginxCase) {
	t.Helper()
	t.Parallel()
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			test.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate accepted invalid nginx settings")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestValidateRejectsInvalidNginxEventSocket(t *testing.T) {
	runInvalidNginxCases(t, []invalidNginxCase{
		{
			name:   "relative",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "run/waf/events.sock" },
			want:   "nginx.event_socket",
		},
		{
			name:   "unclean",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/../waf/events.sock" },
			want:   "nginx.event_socket",
		},
		{
			name:   "root",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/" },
			want:   "nginx.event_socket",
		},
		{
			name: "over module limit",
			mutate: func(cfg *Config) {
				cfg.Nginx.EventSocket = "/" + strings.Repeat("s", 107)
			},
			want: "nginx.event_socket",
		},
		{
			name:   "whitespace",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/events sock" },
			want:   "nginx.event_socket",
		},
		{
			name:   "control byte",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/events\x00.sock" },
			want:   "nginx.event_socket",
		},
		{
			name:   "semicolon",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/events.sock;" },
			want:   "nginx.event_socket",
		},
		{
			name:   "quote",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = `/run/waf/"events.sock` },
			want:   "nginx.event_socket",
		},
		{
			name:   "brace",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/events{sock}" },
			want:   "nginx.event_socket",
		},
		{
			name:   "non-ascii",
			mutate: func(cfg *Config) { cfg.Nginx.EventSocket = "/run/waf/événements.sock" },
			want:   "nginx.event_socket",
		},
	})
}

func TestValidateRejectsInvalidNginxCCZone(t *testing.T) {
	runInvalidNginxCases(t, []invalidNginxCase{
		{
			name: "name without size",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
			},
			want: "nginx.cc_zone_name/cc_zone_size",
		},
		{
			name: "size without name",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneSize = "16m"
			},
			want: "nginx.cc_zone_name/cc_zone_size",
		},
		{
			name: "invalid name characters",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf cc"
				cfg.Nginx.CCZoneSize = "16m"
			},
			want: "nginx.cc_zone_name",
		},
		{
			name: "name too long",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = strings.Repeat("a", 256)
				cfg.Nginx.CCZoneSize = "16m"
			},
			want: "nginx.cc_zone_name",
		},
		{
			name: "size below minimum",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "63k"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size above maximum",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "65m"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size invalid suffix",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "64g"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size uppercase suffix",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "64K"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size leading zero",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "064k"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size with whitespace",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "16 m"
			},
			want: "nginx.cc_zone_size",
		},
		{
			name: "size overflow",
			mutate: func(cfg *Config) {
				cfg.Nginx.CCZoneName = "waf_cc"
				cfg.Nginx.CCZoneSize = "999999999999999999999999m"
			},
			want: "nginx.cc_zone_size",
		},
	})
}

func TestValidateRejectsInvalidNginxGeoIPDB(t *testing.T) {
	runInvalidNginxCases(t, []invalidNginxCase{
		{
			name:   "relative",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "geoip/country.mmdb" },
			want:   "nginx.geoip_db",
		},
		{
			name:   "unclean",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "/etc/waf/geoip/../country.mmdb" },
			want:   "nginx.geoip_db",
		},
		{
			name:   "root",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "/" },
			want:   "nginx.geoip_db",
		},
		{
			name:   "semicolon",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "/etc/waf/geoip/country.mmdb;" },
			want:   "nginx.geoip_db",
		},
		{
			name:   "quote",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = `/etc/waf/geoip/country'.mmdb` },
			want:   "nginx.geoip_db",
		},
		{
			name:   "brace",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "/etc/waf/geoip/{country}.mmdb" },
			want:   "nginx.geoip_db",
		},
		{
			name:   "whitespace",
			mutate: func(cfg *Config) { cfg.Nginx.GeoIPDB = "/etc/waf/geoip/country db.mmdb" },
			want:   "nginx.geoip_db",
		},
		{
			name: "too long",
			mutate: func(cfg *Config) {
				cfg.Nginx.GeoIPDB = "/" + strings.Repeat("g", 4096)
			},
			want: "nginx.geoip_db",
		},
	})
}

func TestValidateRejectsInvalidNginxNetworkSettings(t *testing.T) {
	runInvalidNginxCases(t, []invalidNginxCase{
		{
			name: "trusted proxy bare address",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{"10.0.0.1"}
			},
			want: "nginx.trusted_proxies[0]",
		},
		{
			name: "trusted proxy invalid prefix",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{"10.0.0.0/33"}
			},
			want: "nginx.trusted_proxies[0]",
		},
		{
			name: "trusted proxy empty string",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{""}
			},
			want: "nginx.trusted_proxies[0]",
		},
		{
			name: "trusted proxy whitespace",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{" 10.0.0.0/8"}
			},
			want: "nginx.trusted_proxies[0]",
		},
		{
			name: "trusted proxy duplicate after canonicalization",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{"10.0.0.0/8", "10.0.0.1/8"}
			},
			want: "nginx.trusted_proxies[1]",
		},
		{
			name: "trusted proxy duplicate IPv6 case",
			mutate: func(cfg *Config) {
				cfg.Nginx.TrustedProxies = []string{"2001:db8::/32", "2001:DB8::/32"}
			},
			want: "nginx.trusted_proxies[1]",
		},
		{
			name:   "status listen non-loopback",
			mutate: func(cfg *Config) { cfg.Nginx.StatusListen = "0.0.0.0:18080" },
			want:   "nginx.status_listen",
		},
		{
			name:   "status listen non-canonical",
			mutate: func(cfg *Config) { cfg.Nginx.StatusListen = "[::1]:018080" },
			want:   "nginx.status_listen",
		},
		{
			name:   "status listen empty",
			mutate: func(cfg *Config) { cfg.Nginx.StatusListen = "" },
			want:   "nginx.status_listen",
		},
	})
}

func TestValidateRejectsInvalidDeployerNginxSettings(t *testing.T) {
	runInvalidNginxCases(t, []invalidNginxCase{
		{
			name:   "module relative",
			mutate: func(cfg *Config) { cfg.Deployer.NginxModule = "opt/waf/ngx_http_waf_module.so" },
			want:   "deployer.nginx_module",
		},
		{
			name:   "module unclean",
			mutate: func(cfg *Config) { cfg.Deployer.NginxModule = "/opt/waf/../waf/module.so" },
			want:   "deployer.nginx_module",
		},
		{
			name:   "module root",
			mutate: func(cfg *Config) { cfg.Deployer.NginxModule = "/" },
			want:   "deployer.nginx_module",
		},
		{
			name:   "module whitespace",
			mutate: func(cfg *Config) { cfg.Deployer.NginxModule = "/opt/waf/ngx module.so" },
			want:   "deployer.nginx_module",
		},
		{
			name:   "module semicolon",
			mutate: func(cfg *Config) { cfg.Deployer.NginxModule = "/opt/waf/module.so;" },
			want:   "deployer.nginx_module",
		},
		{
			name: "module too long",
			mutate: func(cfg *Config) {
				cfg.Deployer.NginxModule = "/" + strings.Repeat("m", 4096)
			},
			want: "deployer.nginx_module",
		},
		{
			name:   "status url relative",
			mutate: func(cfg *Config) { cfg.Deployer.NginxStatusURL = "/__waf/status" },
			want:   "deployer.nginx_status_url",
		},
		{
			name:   "status url non-loopback",
			mutate: func(cfg *Config) { cfg.Deployer.NginxStatusURL = "http://192.0.2.1/__waf/status" },
			want:   "deployer.nginx_status_url",
		},
		{
			name:   "status url wrong scheme",
			mutate: func(cfg *Config) { cfg.Deployer.NginxStatusURL = "ftp://127.0.0.1/__waf/status" },
			want:   "deployer.nginx_status_url",
		},
		{
			name:   "status url zero port",
			mutate: func(cfg *Config) { cfg.Deployer.NginxStatusURL = "http://127.0.0.1:0/__waf/status" },
			want:   "deployer.nginx_status_url",
		},
	})
}
