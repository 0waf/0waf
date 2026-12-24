package api

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

const (
	certificateAPIKeyHeader      = "X-API-Key"
	minCertificateAPIKeyLen      = 32
	maxCertificateAPIKeyLen      = 256
	minCertificateAPIKeyDistinct = 8
	certificateAPIKeyActor       = "api-key"
)

// validateCertificateAPIKey enforces a 256-bit-class minimum length and a
// visible-ASCII, non-whitespace alphabet. Requiring at least eight distinct
// characters rejects trivially repeated placeholder values. SHA-256 storage is
// retained because a high-entropy key already resists offline preimage search
// and avoids coupling the API key to a rotating certificate master key.
func validateCertificateAPIKey(value string) error {
	if len(value) < minCertificateAPIKeyLen || len(value) > maxCertificateAPIKeyLen {
		return fmt.Errorf(
			"API Key 长度必须为 %d-%d 字节",
			minCertificateAPIKeyLen,
			maxCertificateAPIKeyLen,
		)
	}
	distinct := make(map[byte]struct{}, 16)
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character < 0x21 || character > 0x7e {
			return errors.New("API Key 只能包含可见 ASCII 字符，不能含空白或控制字符")
		}
		distinct[character] = struct{}{}
	}
	if len(distinct) < minCertificateAPIKeyDistinct {
		return fmt.Errorf(
			"API Key 至少需要包含 %d 种不同字符",
			minCertificateAPIKeyDistinct,
		)
	}
	return nil
}

func (a *API) verifyCertificateAPIKey(r *http.Request) (present, valid bool, err error) {
	values := r.Header.Values(certificateAPIKeyHeader)
	if len(values) == 0 {
		return false, false, nil
	}
	if len(values) != 1 {
		return true, false, nil
	}
	provided := values[0]
	if validateCertificateAPIKey(provided) != nil {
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
