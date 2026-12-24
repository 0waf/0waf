package nginxconf

import (
	"fmt"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/pkg/policy"
)

type bodyPolicy struct {
	mode                   string
	windowBytes            int
	overlapBytes           int
	streamLimitBytes       int
	streamForward          bool
	clientMaxBodySizeBytes *int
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
	var clientMaxBodySizeBytes *int
	if input.ClientMaxBodySizeBytes != nil {
		value := *input.ClientMaxBodySizeBytes
		if err := domain.ValidateClientMaxBodySize(value); err != nil {
			return bodyPolicy{}, fmt.Errorf("%s.client_max_body_size_bytes: %w", field, err)
		}
		clientMaxBodySizeBytes = &value
	}
	return bodyPolicy{
		mode:                   settings.Mode,
		windowBytes:            settings.WindowBytes,
		overlapBytes:           settings.OverlapBytes,
		streamLimitBytes:       settings.StreamLimit,
		streamForward:          settings.StreamForward,
		clientMaxBodySizeBytes: clientMaxBodySizeBytes,
	}, nil
}
