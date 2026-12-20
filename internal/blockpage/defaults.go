package blockpage

import (
	_ "embed"
	"strings"
)

//go:embed templates/default.html
var defaultPageTemplate string

//go:embed templates/ban.html
var banPageTemplate string

//go:embed templates/cc.html
var ccPageTemplate string

func normalizeDefaultTemplate(value string) string {
	normalized := strings.ReplaceAll(value, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	return strings.TrimSpace(normalized)
}

// DefaultPages returns fresh copies of the built-in starter pages for the
// default, ban, and cc scenes. The pages are static HTML styled for the
// default strict CSP (inline styles and inline SVG only, no scripts or
// external resources).
func DefaultPages() map[string]Page {
	return map[string]Page{
		SceneDefault: {HTML: normalizeDefaultTemplate(defaultPageTemplate)},
		SceneBan:     {HTML: normalizeDefaultTemplate(banPageTemplate)},
		SceneCC:      {HTML: normalizeDefaultTemplate(ccPageTemplate)},
	}
}
