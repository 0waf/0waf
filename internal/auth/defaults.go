package auth

import "time"

// Shared single-admin authentication defaults. The config parser and the API
// runtime fallbacks must use the same values.
const (
	DefaultAdminUsername     = "admin"
	DefaultSessionTTLSeconds = 43200
	DefaultSessionTTL        = 12 * time.Hour
	DefaultMaxFailedAttempts = 5
	DefaultLockoutSeconds    = 300
	DefaultLockout           = 5 * time.Minute
)
