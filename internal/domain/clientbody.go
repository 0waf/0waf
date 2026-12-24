package domain

import "fmt"

// MaxClientMaxBodySizeBytes bounds a finite client_max_body_size value.
const MaxClientMaxBodySizeBytes = 1 << 30

// ValidateClientMaxBodySize accepts 0 (NGINX unlimited) or a positive value up
// to MaxClientMaxBodySizeBytes.
func ValidateClientMaxBodySize(value int) error {
	if value == 0 {
		return nil
	}
	if value < 1 || value > MaxClientMaxBodySizeBytes {
		return fmt.Errorf("must be 0 or between 1 and %d", MaxClientMaxBodySizeBytes)
	}
	return nil
}
