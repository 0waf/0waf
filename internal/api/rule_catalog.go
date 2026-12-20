package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const maxRuleCatalogRequestBytes = ruledata.MaxCatalogBytes + 8<<10

type ruleCatalogResponse struct {
	SchemaVersion  int                  `json:"schema_version"`
	RuleCount      int                  `json:"rule_count"`
	RulesetVersion string               `json:"ruleset_version"`
	SHA256         string               `json:"sha256"`
	Imported       bool                 `json:"imported"`
	Package        ruledata.RulePackage `json:"package"`
}

type runtimeRuleCatalogState struct {
	catalog  ruledata.Catalog
	sha256   string
	imported bool
}

func (a *API) loadRuntimeRuleCatalogState(
	ctx context.Context,
) (runtimeRuleCatalogState, error) {
	record, err := a.store.GetRuntimeRuleCatalog(ctx)
	if errors.Is(err, store.ErrNotFound) {
		catalog := ruledata.EmptyCatalog()
		pkg, err := ruledata.MarshalRulePackage(catalog)
		if err != nil {
			return runtimeRuleCatalogState{}, err
		}
		return runtimeRuleCatalogState{
			catalog:  catalog,
			sha256:   sha256Hex(pkg),
			imported: false,
		}, nil
	}
	if err != nil {
		return runtimeRuleCatalogState{}, err
	}
	catalog, err := ruledata.ParseRulePackageJSON([]byte(record.PackageJSON))
	if err != nil {
		return runtimeRuleCatalogState{}, fmt.Errorf(
			"stored runtime rule catalog is invalid: %w",
			err,
		)
	}
	if !strings.EqualFold(sha256Hex([]byte(record.PackageJSON)), record.SHA256) {
		return runtimeRuleCatalogState{}, errors.New(
			"stored runtime rule catalog does not match its sha256",
		)
	}
	return runtimeRuleCatalogState{
		catalog:  catalog,
		sha256:   record.SHA256,
		imported: true,
	}, nil
}

func newRuleCatalogResponse(
	state runtimeRuleCatalogState,
) (ruleCatalogResponse, error) {
	pkg, err := ruledata.BuildRulePackage(state.catalog)
	if err != nil {
		return ruleCatalogResponse{}, err
	}
	return ruleCatalogResponse{
		SchemaVersion:  state.catalog.SchemaVersion,
		RuleCount:      state.catalog.RuleCount,
		RulesetVersion: state.catalog.RulesetVersion,
		SHA256:         state.sha256,
		Imported:       state.imported,
		Package:        pkg,
	}, nil
}

func (a *API) handleRuleCatalog(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		state, err := a.loadRuntimeRuleCatalogState(r.Context())
		if err != nil {
			a.logger.Error("load runtime rule catalog", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载规则目录")
			return
		}
		response, err := newRuleCatalogResponse(state)
		if err != nil {
			a.logger.Error("build rule package metadata", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载规则目录")
			return
		}
		w.Header().Set("ETag", siteConfigETag(state.sha256))
		a.writeJSON(w, http.StatusOK, response)
	case http.MethodPut, http.MethodPost:
		setAuditAction(r, "rule_catalog.import", "rule_catalog", "package")
		data, ok := a.readJSONBodyBytes(w, r, maxRuleCatalogRequestBytes)
		if !ok {
			return
		}
		if looksLikeSignedFeedEnvelope(data) {
			if a.ruleFeed == nil {
				a.ruleFeedUnavailable(w, r)
				return
			}
			if _, err := a.ruleFeed.ImportOfflineEnvelope(r.Context(), string(data)); err != nil {
				a.writeRuleFeedError(w, r, err)
				return
			}
			state, err := a.loadRuntimeRuleCatalogState(r.Context())
			if err != nil {
				a.logger.Error("load runtime rule catalog after signed import", "error", err)
				a.writeProblem(w, r, http.StatusInternalServerError, "无法加载规则目录")
				return
			}
			response, err := newRuleCatalogResponse(state)
			if err != nil {
				a.logger.Error("build signed rule catalog metadata", "error", err)
				a.writeProblem(w, r, http.StatusInternalServerError, "无法生成导入规则目录描述")
				return
			}
			w.Header().Set("ETag", siteConfigETag(state.sha256))
			a.writeJSON(w, http.StatusOK, response)
			return
		}
		catalog, err := ruledata.ParseRulePackageJSON(data)
		if err != nil {
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(w, r, http.StatusBadRequest, "规则包无效："+err.Error())
			return
		}
		packageJSON, err := ruledata.MarshalRulePackage(catalog)
		if err != nil {
			a.logger.Error("canonicalize rule package", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法规范化规则包")
			return
		}
		sha := sha256Hex(packageJSON)
		if a.ruleFeed == nil {
			a.ruleFeedUnavailable(w, r)
			return
		}
		// Offline imports share the same compile/deploy/commit pipeline and
		// record a history snapshot so they can be rolled back. They update the
		// active catalog/source while preserving the accepted online feed
		// sequence and anti-rollback watermark.
		if _, err := a.ruleFeed.ImportOffline(
			r.Context(),
			string(packageJSON),
			sha,
		); err != nil {
			if errors.Is(err, rulefeed.ErrInvalidInput) {
				setAuditErrorCode(r, auditErrValidationFailed)
				a.writeProblem(w, r, http.StatusBadRequest, err.Error())
				return
			}
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		response, err := newRuleCatalogResponse(runtimeRuleCatalogState{
			catalog:  catalog,
			sha256:   sha,
			imported: true,
		})
		if err != nil {
			a.logger.Error("build imported rule package metadata", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法生成导入规则目录描述")
			return
		}
		w.Header().Set("ETag", siteConfigETag(sha))
		a.writeJSON(w, http.StatusOK, response)
	}
}

// looksLikeSignedFeedEnvelope reports whether data has the top-level shape of
// a signed feed envelope. Invalid package documents keep the existing minimal
// rule-package error handling.
func looksLikeSignedFeedEnvelope(data []byte) bool {
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(data, &shape); err != nil {
		return false
	}
	for _, key := range []string{"key_id", "algorithm", "signature", "payload"} {
		if _, ok := shape[key]; !ok {
			return false
		}
	}
	return true
}
