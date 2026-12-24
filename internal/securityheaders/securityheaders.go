// Package securityheaders applies the control-plane and web-console response
// security headers. The policy is compatible with Vite production bundles:
// scripts and styles are loaded from same-origin /assets files, while inline
// style attributes used by React remain allowed.
package securityheaders

import "net/http"

const (
	// ContentSecurityPolicy blocks third-party script/style injection and
	// framing while allowing the Vite-built module scripts and same-origin API
	// calls. React inline style attributes require style-src 'unsafe-inline'.
	ContentSecurityPolicy = "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data:; " +
		"font-src 'self' data:; " +
		"connect-src 'self'; " +
		"object-src 'none'; " +
		"base-uri 'self'; " +
		"form-action 'self'; " +
		"frame-ancestors 'none'"

	// StrictTransportSecurity is sent only for HTTPS requests (direct TLS or a
	// trusted HTTPS-terminating proxy).
	StrictTransportSecurity = "max-age=31536000"
)

// Apply sets baseline security headers on header. It never overwrites an
// existing CSP/HSTS value if a handler already supplied a stricter policy.
func Apply(header http.Header, secure bool) {
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if header.Get("Content-Security-Policy") == "" {
		header.Set("Content-Security-Policy", ContentSecurityPolicy)
	}
	if secure && header.Get("Strict-Transport-Security") == "" {
		header.Set("Strict-Transport-Security", StrictTransportSecurity)
	}
}
