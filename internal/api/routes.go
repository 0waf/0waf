package api

import (
	"net/http"
	"strings"
)

type routeAuthPolicy uint8

const (
	routeAuthSession routeAuthPolicy = iota
	routeAuthPublic
	routeAuthCertificateOptionalAPIKey
	routeAuthCertificateRequiredAPIKey
)

type routeHandler func(*API, http.ResponseWriter, *http.Request)

type routeSpec struct {
	pattern       string
	methods       []string
	handler       routeHandler
	auth          routeAuthPolicy
	authOverrides map[string]routeAuthPolicy
	audit         bool
}

// apiRoutes is the single source for route registration, allowed methods,
// authentication policy, and generic audit eligibility.
var apiRoutes = []routeSpec{
	{
		pattern: "/healthz",
		methods: []string{http.MethodGet},
		handler: (*API).handleHealth,
		auth:    routeAuthPublic,
	},
	{
		pattern: "/api/v1/auth/login",
		methods: []string{http.MethodPost},
		handler: (*API).handleAuthLogin,
		auth:    routeAuthPublic,
	},
	{
		pattern: "/api/v1/auth/logout",
		methods: []string{http.MethodPost},
		handler: (*API).handleAuthLogout,
		auth:    routeAuthPublic,
	},
	{
		pattern: "/api/v1/auth/session",
		methods: []string{http.MethodGet},
		handler: (*API).handleAuthSession,
		auth:    routeAuthPublic,
	},
	{
		pattern: "/api/v1/auth/csrf",
		methods: []string{http.MethodGet},
		handler: (*API).handleAuthCSRF,
		auth:    routeAuthPublic,
	},
	{
		pattern: "/api/v1/audit-logs",
		methods: []string{http.MethodGet},
		handler: (*API).handleAuditLogs,
	},
	{
		pattern: "/api/v1/audit-logs/export",
		methods: []string{http.MethodGet},
		handler: (*API).handleAuditExport,
	},
	{
		pattern: "/api/v1/rules",
		methods: []string{http.MethodGet},
		handler: (*API).handleRules,
	},
	{
		pattern: "/api/v1/rule-catalog",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodPost},
		handler: (*API).handleRuleCatalog,
		audit:   true,
	},
	{
		pattern: "/api/v1/rule-feed",
		methods: []string{http.MethodGet, http.MethodPut},
		handler: (*API).handleRuleFeed,
		audit:   true,
	},
	{
		pattern: "/api/v1/rule-feed/token",
		methods: []string{http.MethodDelete},
		handler: (*API).handleRuleFeedToken,
		audit:   true,
	},
	{
		pattern: "/api/v1/rule-feed/check",
		methods: []string{http.MethodPost},
		handler: (*API).handleRuleFeedCheck,
		audit:   true,
	},
	{
		pattern: "/api/v1/rule-feed/rollback",
		methods: []string{http.MethodPost},
		handler: (*API).handleRuleFeedRollback,
		audit:   true,
	},
	{
		pattern: "/api/v1/syslog",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodDelete},
		handler: (*API).handleSyslog,
		audit:   true,
	},
	{
		pattern: "/api/v1/syslog/test",
		methods: []string{http.MethodPost},
		handler: (*API).handleSyslogTest,
	},
	{
		pattern: "/api/v1/rule-policy",
		methods: []string{http.MethodGet},
		handler: (*API).handleRulePolicy,
	},
	{
		pattern: "/api/v1/rule-policy/default",
		methods: []string{http.MethodGet, http.MethodPut},
		handler: (*API).handleRulePolicyDefault,
		audit:   true,
	},
	{
		pattern: "/api/v1/block-page",
		methods: []string{http.MethodGet, http.MethodPut},
		handler: (*API).handleBlockPage,
		audit:   true,
	},
	{
		pattern: "/api/v1/custom-rules",
		methods: []string{http.MethodGet, http.MethodPost},
		handler: (*API).handleCustomRules,
		audit:   true,
	},
	{
		pattern: "/api/v1/custom-rule-test",
		methods: []string{http.MethodPost},
		handler: (*API).handleCustomRuleTest,
	},
	{
		pattern: "/api/v1/custom-rules/{id}",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodDelete},
		handler: (*API).handleCustomRule,
		audit:   true,
	},
	{
		pattern: "/api/v1/system/status",
		methods: []string{http.MethodGet},
		handler: (*API).handleSystemStatus,
	},
	{
		pattern: "/api/v1/system/deployer",
		methods: []string{http.MethodGet},
		handler: (*API).handleSystemDeployer,
	},
	{
		pattern: "/api/v1/events",
		methods: []string{http.MethodGet},
		handler: (*API).handleEvents,
	},
	{
		pattern: "/api/v1/events/export",
		methods: []string{http.MethodGet},
		handler: (*API).handleEventsExport,
	},
	{
		pattern: "/api/v1/events/stats",
		methods: []string{http.MethodGet},
		handler: (*API).handleEventsStats,
	},
	{
		pattern: "/api/v1/traffic/stats",
		methods: []string{http.MethodGet},
		handler: (*API).handleTrafficStats,
	},
	{
		pattern: "/api/v1/events/archives",
		methods: []string{http.MethodGet},
		handler: (*API).handleEventArchives,
	},
	{
		pattern: "/api/v1/events/archives/{site_id}/{filename}",
		methods: []string{http.MethodGet},
		handler: (*API).handleEventArchiveDownload,
	},
	{
		pattern: "/api/v1/events/retention",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodDelete},
		handler: (*API).handleEventRetention,
		audit:   true,
	},
	{
		pattern: "/api/v1/events/{id}",
		methods: []string{http.MethodGet},
		handler: (*API).handleEvent,
	},
	{
		pattern: "/api/v1/events/{event_id}/ban",
		methods: []string{http.MethodPost},
		handler: (*API).handleEventBan,
		audit:   true,
	},
	{
		pattern: "/api/v1/bans",
		methods: []string{http.MethodGet, http.MethodPost},
		handler: (*API).handleBans,
		audit:   true,
	},
	{
		pattern: "/api/v1/bans/active",
		methods: []string{http.MethodGet},
		handler: (*API).handleActiveBans,
	},
	{
		pattern: "/api/v1/bans/active/unban",
		methods: []string{http.MethodPost},
		handler: (*API).handleActiveBanUnban,
		audit:   true,
	},
	{
		pattern: "/api/v1/bans/{id}",
		methods: []string{http.MethodGet, http.MethodPatch, http.MethodDelete},
		handler: (*API).handleBan,
		audit:   true,
	},
	{
		pattern: "/api/v1/ban-policy",
		methods: []string{http.MethodGet, http.MethodPut},
		handler: (*API).handleBanPolicy,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites",
		methods: []string{http.MethodGet, http.MethodPost},
		handler: (*API).handleSites,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodDelete},
		handler: (*API).handleSite,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}/revisions",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteRevisions,
	},
	{
		pattern: "/api/v1/sites/{site_id}/revisions/{revision}",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteRevision,
	},
	{
		pattern: "/api/v1/sites/{site_id}/nginx-config",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteNginxConfig,
	},
	{
		pattern: "/api/v1/sites/{site_id}/revisions/{revision}/nginx-config",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteRevisionNginxConfig,
	},
	{
		pattern: "/api/v1/sites/{site_id}/revisions/{revision}/activate",
		methods: []string{http.MethodPost},
		handler: (*API).handleSiteRevisionActivate,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteEvents,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/export",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteEventsExport,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/stats",
		methods: []string{http.MethodGet},
		handler: (*API).handleSiteEventsStats,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/{event_id}/exception",
		methods: []string{http.MethodPost},
		handler: (*API).handleEventException,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/{event_id}/allowlist",
		methods: []string{http.MethodPost},
		handler: (*API).handleEventAllowlist,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/{event_id}/feedback/preview",
		methods: []string{http.MethodPost},
		handler: (*API).handleEventFeedbackPreview,
		audit:   true,
	},
	{
		pattern: "/api/v1/sites/{site_id}/events/{event_id}/feedback",
		methods: []string{http.MethodPost},
		handler: (*API).handleEventFeedbackSubmit,
		audit:   true,
	},
	{
		pattern: "/api/v1/listeners",
		methods: []string{http.MethodGet, http.MethodPost},
		handler: (*API).handleListeners,
		audit:   true,
	},
	{
		pattern: "/api/v1/listeners/{id}",
		methods: []string{http.MethodGet, http.MethodPatch, http.MethodDelete},
		handler: (*API).handleListener,
		audit:   true,
	},
	{
		pattern: "/api/v1/certificates",
		methods: []string{http.MethodGet, http.MethodPost},
		handler: (*API).handleCertificates,
		authOverrides: map[string]routeAuthPolicy{
			http.MethodPost: routeAuthCertificateOptionalAPIKey,
		},
		audit: true,
	},
	{
		pattern: "/api/v1/certificates/api-key",
		methods: []string{http.MethodGet, http.MethodPut, http.MethodDelete},
		handler: (*API).handleCertificateAPIKey,
		audit:   true,
	},
	{
		pattern: "/api/v1/certificates/{id}",
		methods: []string{http.MethodGet, http.MethodPatch, http.MethodDelete},
		handler: (*API).handleCertificate,
		authOverrides: map[string]routeAuthPolicy{
			http.MethodPatch: routeAuthCertificateRequiredAPIKey,
		},
		audit: true,
	},
	{
		pattern: "/api/v1/certificates/{id}/rotate",
		methods: []string{http.MethodPost},
		handler: (*API).handleCertificateRotate,
		audit:   true,
	},
	{
		pattern: "/api/v1/certificates/{id}/rematerialize",
		methods: []string{http.MethodPost},
		handler: (*API).handleCertificateRematerialize,
		audit:   true,
	},
}

func (r routeSpec) allowsMethod(method string) bool {
	for _, allowed := range r.methods {
		if method == allowed {
			return true
		}
	}
	return false
}

func (r routeSpec) allowHeader() string {
	return strings.Join(r.methods, ", ")
}

func (r routeSpec) authFor(method string) routeAuthPolicy {
	if policy, ok := r.authOverrides[method]; ok {
		return policy
	}
	return r.auth
}

func (r routeSpec) matchesPath(path string) bool {
	patternSegments := splitRoutePath(r.pattern)
	pathSegments := splitRoutePath(path)
	if len(patternSegments) != len(pathSegments) {
		return false
	}
	for i, segment := range patternSegments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if pathSegments[i] == "" {
				return false
			}
			continue
		}
		if segment != pathSegments[i] {
			return false
		}
	}
	return true
}

func (r routeSpec) literalSegmentCount() int {
	count := 0
	for _, segment := range splitRoutePath(r.pattern) {
		if !strings.HasPrefix(segment, "{") {
			count++
		}
	}
	return count
}

func splitRoutePath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func findRoute(path string) (routeSpec, bool) {
	best := routeSpec{}
	bestScore := -1
	for _, route := range apiRoutes {
		if !route.matchesPath(path) {
			continue
		}
		score := route.literalSegmentCount()
		if score > bestScore {
			best = route
			bestScore = score
		}
	}
	return best, bestScore >= 0
}

func (a *API) wrapRoute(route routeSpec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !route.allowsMethod(r.Method) {
			a.writeMethodNotAllowed(w, r, route.allowHeader())
			return
		}
		route.handler(a, w, r)
	}
}
