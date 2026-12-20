package policy

import "fmt"

// BodySettings is the normalized Body inspection configuration shared by the
// policy document and the NGINX renderer.
type BodySettings struct {
	Mode          string
	WindowBytes   int
	OverlapBytes  int
	StreamLimit   int
	StreamForward bool
}

// NormalizeBodySettings applies optional defaults and validates Body fields.
// The stream-limit field name differs between policy JSON and renderer specs.
func NormalizeBodySettings(
	field string,
	streamLimitField string,
	input BodySettings,
	applyDefaults bool,
) (BodySettings, error) {
	settings := input
	if applyDefaults {
		if settings.Mode == "" {
			settings.Mode = BodyModeStream
		}
		if settings.WindowBytes == 0 {
			settings.WindowBytes = DefaultWindowBytes
		}
		if settings.OverlapBytes == 0 {
			settings.OverlapBytes = DefaultOverlapBytes
		}
		if settings.StreamLimit == 0 {
			settings.StreamLimit = DefaultStreamLimitBytes
		}
	}
	switch settings.Mode {
	case BodyModeHeaderOnly, BodyModeStream, BodyModeBuffer:
	default:
		return BodySettings{}, fmt.Errorf(
			"%s.mode must be %s, %s, or %s",
			field,
			BodyModeHeaderOnly,
			BodyModeStream,
			BodyModeBuffer,
		)
	}
	if settings.WindowBytes < MinWindowBytes || settings.WindowBytes > MaxWindowBytes {
		return BodySettings{}, fmt.Errorf(
			"%s.window_bytes must be between %d and %d",
			field,
			MinWindowBytes,
			MaxWindowBytes,
		)
	}
	if settings.OverlapBytes < MinOverlapBytes {
		return BodySettings{}, fmt.Errorf(
			"%s.overlap_bytes must be at least %d",
			field,
			MinOverlapBytes,
		)
	}
	if settings.OverlapBytes >= settings.WindowBytes {
		return BodySettings{}, fmt.Errorf(
			"%s.overlap_bytes must be less than %s.window_bytes",
			field,
			field,
		)
	}
	if settings.StreamLimit < 1 || settings.StreamLimit > MaxStreamLimitBytes {
		return BodySettings{}, fmt.Errorf(
			"%s.%s must be between 1 and %d",
			field,
			streamLimitField,
			MaxStreamLimitBytes,
		)
	}
	if settings.StreamForward && settings.Mode != BodyModeStream {
		return BodySettings{}, fmt.Errorf(
			"%s.stream_forward is only supported when %s.mode is %q",
			field,
			field,
			BodyModeStream,
		)
	}
	return settings, nil
}
