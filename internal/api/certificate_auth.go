package api

import (
	"errors"
	"net/http"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

const (
	certificateAPIKeyHeader = "X-API-Key"
	maxCertificateAPIKeyLen = 256
	certificateAPIKeyActor  = "api-key"
)

func (a *API) verifyCertificateAPIKey(r *http.Request) (present, valid bool, err error) {
	values := r.Header.Values(certificateAPIKeyHeader)
	if len(values) == 0 {
		return false, false, nil
	}
	if len(values) != 1 {
		return true, false, nil
	}
	provided := values[0]
	if provided == "" || len(provided) > maxCertificateAPIKeyLen {
		return true, false, nil
	}
	stored, err := a.store.GetCertificateAPIKey(r.Context())
	if errors.Is(err, store.ErrNotFound) {
		return true, false, nil
	}
	if err != nil {
		return true, false, err
	}
	hash := auth.HashAPIToken(provided)
	return true, auth.ConstantTimeEqual(hash, stored.KeyHash), nil
}

func apiKeyAuthenticated(r *http.Request) bool {
	ctx, ok := authContextFrom(r)
	return ok && ctx.APIKey
}
