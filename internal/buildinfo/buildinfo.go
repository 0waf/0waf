// Package buildinfo contains build-visible constants for the wafd binary.
package buildinfo

const (
	// Version is the Phase 0 implementation version. It is intentionally a
	// source constant so pack and API output do not depend on build time.
	Version = "0.2.0-phase0"

	// ServiceName is the common name reported by the wafd roles.
	ServiceName = "wafd"
)

// DefaultFeedbackURL is the fixed official false-positive feedback endpoint.
// Release builds keep this value; tests may override it only with a build-time
// -X linker setting so runtime configuration cannot redirect feedback data.
var DefaultFeedbackURL = "https://0waf.seclover.com/api/v1/feedback"
