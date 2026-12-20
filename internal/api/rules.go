package api

import (
	"net/http"

	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

// handleRules serves the read-only rule display metadata catalog for the
// currently imported runtime vulnerability rule catalog.
func (a *API) handleRules(w http.ResponseWriter, r *http.Request) {
	state, err := a.loadRuntimeRuleCatalogState(r.Context())
	if err != nil {
		a.logger.Error("load vulnerability rule catalog", "error", err)
		a.writeProblem(
			w,
			r,
			http.StatusInternalServerError,
			"无法加载规则展示目录",
		)
		return
	}
	a.writeJSON(w, http.StatusOK, ruledata.BuildRuleCatalog(state.catalog))
}
