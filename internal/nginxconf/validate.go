package nginxconf

import (
	"fmt"

	"github.com/0waf/0waf/internal/domain"
)

type preparedSpec struct {
	listeners       []preparedListener
	sites           []preparedSite
	sitesByListener map[string][]int
	packPath        string
	diagnostics     preparedDiagnostics
	runtime         preparedRuntime
}

// Validate applies defaults and runs every renderer validation rule without
// producing a configuration.
func Validate(spec Spec) error {
	_, err := prepare(spec)
	return err
}

func prepare(input Spec) (*preparedSpec, error) {
	spec := input
	if spec.SchemaVersion == 0 {
		spec.SchemaVersion = SchemaVersion
	}
	if spec.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf(
			"schema_version must be %d, got %d",
			SchemaVersion,
			spec.SchemaVersion,
		)
	}

	runtime, err := prepareRuntime(Runtime{
		EventSocket:             spec.EventSocket,
		CCZoneName:              spec.CCZoneName,
		CCZoneSize:              spec.CCZoneSize,
		BanZoneName:             spec.BanZoneName,
		BanZoneSize:             spec.BanZoneSize,
		BanSocket:               spec.BanSocket,
		BanState:                spec.BanState,
		BanEventIntervalSeconds: spec.BanEventIntervalSeconds,
		GeoIPDB:                 spec.GeoIPDB,
		TrustedProxies:          spec.TrustedProxies,
	})
	if err != nil {
		return nil, err
	}
	diagnostics, err := prepareDiagnostics(spec.Diagnostics)
	if err != nil {
		return nil, err
	}
	packPath, err := validateArtifactPath("pack_path", spec.PackPath)
	if err != nil {
		return nil, err
	}
	listeners, listenerByID, err := prepareListeners(spec.Listeners)
	if err != nil {
		return nil, err
	}
	for _, listener := range listeners {
		if listener.port != diagnostics.listenPort {
			continue
		}
		if listenAddressesConflict(diagnostics.listenAddr, listener.bindAddress) {
			return nil, fmt.Errorf(
				"diagnostics.status_listen: %s conflicts with listener %q",
				domain.FormatListenAddress(diagnostics.listenAddr, diagnostics.listenPort),
				listener.id,
			)
		}
	}
	sites, sitesByListener, err := prepareSites(spec.Sites, listenerByID)
	if err != nil {
		return nil, err
	}
	return &preparedSpec{
		listeners:       listeners,
		sites:           sites,
		sitesByListener: sitesByListener,
		packPath:        packPath,
		diagnostics:     diagnostics,
		runtime:         runtime,
	}, nil
}
