package nginxconf

import (
	"fmt"

	"github.com/0waf/0waf/internal/domain"
)

func validateIdentifier(field, value string) error {
	if len(value) == 0 {
		return fmt.Errorf("%s: must not be empty", field)
	}
	if len(value) > maxIdentifierBytes {
		return fmt.Errorf(
			"%s: length %d exceeds %d bytes",
			field,
			len(value),
			maxIdentifierBytes,
		)
	}
	if !domain.IsValidIdentifier(value) {
		return fmt.Errorf(
			"%s: must match [A-Za-z0-9][A-Za-z0-9_.-]*",
			field,
		)
	}
	return nil
}
