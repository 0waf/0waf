package api

// Status values shared by the system-status sub-reports. Keeping them in one
// place avoids drift across the individually assembled status responses.
const (
	statusOK            = "ok"
	statusAvailable     = "available"
	statusUnavailable   = "unavailable"
	statusUnconfigured  = "unconfigured"
	statusDisabled      = "disabled"
	statusEnabled       = "enabled"
	statusCompilerReady = "compiler_ready"
)
