// Package ptr provides small copy helpers for optional values and maps.
package ptr

// String returns a copy of value, preserving nil.
func String(value *string) *string {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Bool returns a copy of value, preserving nil.
func Bool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// BoolPtr returns a pointer to a copy of value.
func BoolPtr(value bool) *bool {
	return &value
}

// Map returns a shallow copy of a string-keyed map.
func Map[V any](src map[string]V) map[string]V {
	dst := make(map[string]V, len(src))
	for key, value := range src {
		dst[key] = value
	}
	return dst
}
