// Package buildinfo contains build-visible constants for the wafd binary.
package buildinfo

const (
	// Version is the Phase 0 implementation version. It is intentionally a
	// source constant so pack and API output do not depend on build time.
	Version = "0.1.10-phase0"

	// ServiceName is the common name reported by the wafd roles.
	ServiceName = "wafd"
)
