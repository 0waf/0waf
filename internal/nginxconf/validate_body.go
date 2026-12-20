package nginxconf

import "github.com/0waf/0waf/pkg/policy"

type bodyPolicy struct {
	mode             string
	windowBytes      int
	overlapBytes     int
	streamLimitBytes int
	streamForward    bool
}

func prepareBody(field string, input BodyPolicy) (bodyPolicy, error) {
	settings, err := policy.NormalizeBodySettings(
		field,
		"stream_limit_bytes",
		policy.BodySettings{
			Mode:          input.Mode,
			WindowBytes:   input.WindowBytes,
			OverlapBytes:  input.OverlapBytes,
			StreamLimit:   input.StreamLimitBytes,
			StreamForward: input.StreamForward,
		},
		true,
	)
	if err != nil {
		return bodyPolicy{}, err
	}
	return bodyPolicy{
		mode:             settings.Mode,
		windowBytes:      settings.WindowBytes,
		overlapBytes:     settings.OverlapBytes,
		streamLimitBytes: settings.StreamLimit,
		streamForward:    settings.StreamForward,
	}, nil
}
