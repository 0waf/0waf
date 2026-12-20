package nginxconf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/domain"
)

// validatePathText checks the shared text constraints for path-like fields.
func validatePathText(field, value string, maxBytes int, forbidden string) error {
	if value == "" {
		return fmt.Errorf("%s: must not be empty", field)
	}
	if len(value) > maxBytes {
		return fmt.Errorf("%s: length %d exceeds %d bytes", field, len(value), maxBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s: must be valid UTF-8", field)
	}
	if domain.HasUnsafeASCII(value) {
		return fmt.Errorf("%s: contains whitespace, control, or non-ASCII bytes", field)
	}
	if strings.ContainsAny(value, forbidden) {
		return fmt.Errorf("%s: contains unsupported characters", field)
	}
	return nil
}

func validateLocationPath(field, value string) error {
	if err := validatePathText(field, value, maxPathBytes, "\"'\\;{}#$?"); err != nil {
		return err
	}
	if value[0] != '/' {
		return fmt.Errorf("%s: must start with /", field)
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("%s: must not contain . or .. path segments", field)
		}
	}
	return nil
}

func validateArtifactPath(field, value string) (string, error) {
	return validateSafeAbsolutePath(field, value, maxPathBytes)
}

func validateSafeAbsolutePath(field, value string, maxBytes int) (string, error) {
	if err := validatePathText(field, value, maxBytes, "\"'\\;{}#$"); err != nil {
		return "", err
	}
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s: must be an absolute path", field)
	}
	clean := filepath.Clean(value)
	if clean != value {
		return "", fmt.Errorf(
			"%s: must be a clean path without . or .. components or a trailing separator",
			field,
		)
	}
	if clean == string(os.PathSeparator) {
		return "", fmt.Errorf("%s: must not be the filesystem root", field)
	}
	return clean, nil
}
