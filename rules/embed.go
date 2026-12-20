// Package rules embeds the shared common detector display metadata.
package rules

import _ "embed"

// CommonDisplayJSON is the exact byte content of rules/common-display.json,
// the Chinese display names and descriptions for common detector rule IDs.
//
//go:embed common-display.json
var CommonDisplayJSON []byte
