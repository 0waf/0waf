// Package ban defines the shared ban domain types, validation, and pure
// time/tier helpers used by the control plane and the runtime sync layer.
package ban

// Scope identifies whether a ban rule, policy, or runtime entry applies to
// every site or to one site only.
type Scope string

const (
	ScopeGlobal Scope = "global"
	ScopeSite   Scope = "site"
)

// Rule is one manual ban rule. SiteID is empty for global rules.
type Rule struct {
	ID        string  `json:"id"`
	Scope     Scope   `json:"scope"`
	SiteID    string  `json:"site_id,omitempty"`
	CIDR      string  `json:"cidr"`
	Note      string  `json:"note"`
	Enabled   bool    `json:"enabled"`
	ExpiresAt *string `json:"expires_at"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
	// Expired is a computed response marker and is never persisted or part
	// of the canonical resource hash.
	Expired bool `json:"expired,omitempty"`
}

// Policy is the singleton global automatic-ban policy.
type Policy struct {
	Enabled       bool   `json:"enabled"`
	Threshold     int    `json:"threshold"`
	WindowSeconds int    `json:"window_seconds"`
	TiersSeconds  []int  `json:"tiers_seconds"`
	BanScope      Scope  `json:"ban_scope"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

// RuntimeState is the persisted snapshot of one automatic-ban entry.
type RuntimeState struct {
	Scope                 Scope  `json:"scope"`
	SiteID                string `json:"site_id,omitempty"`
	IP                    string `json:"ip"`
	Family                int    `json:"family"`
	DayKey                string `json:"day_key"`
	DailyBanCount         int    `json:"daily_ban_count"`
	TierIndex             int    `json:"tier_index"`
	BanUntilSec           int64  `json:"ban_until_sec"`
	OffenseWindowStartSec int64  `json:"offense_window_start_sec"`
	OffenseCount          int    `json:"offense_count"`
	LastTriggerSec        int64  `json:"last_trigger_sec"`
	UpdatedAt             string `json:"updated_at,omitempty"`
}
