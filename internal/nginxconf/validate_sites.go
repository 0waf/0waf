package nginxconf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/0waf/0waf/internal/domain"
)

type preparedSite struct {
	id             string
	host           string
	upstreamHost   string
	customConfig   string
	requestHeaders []domain.RequestHeader
	listenerIDs    []string
	certPath       string
	certKeyPath    string
	upstream       preparedUpstream
	mode           string
	body           bodyPolicy
	blockPage      BlockPagePaths
	policyRevision int
}

type siteHostBinding struct {
	listenerID string
	host       string
}

func prepareSites(
	input []Site,
	listeners map[string]preparedListener,
) ([]preparedSite, map[string][]int, error) {
	prepared := make([]preparedSite, 0, len(input))
	seenSiteIDs := make(map[string]struct{}, len(input))
	seenHosts := make(map[siteHostBinding]string, len(input))

	for index, site := range input {
		entry, err := prepareSite(
			index,
			site,
			listeners,
			seenSiteIDs,
			seenHosts,
		)
		if err != nil {
			return nil, nil, err
		}
		prepared = append(prepared, entry)
	}

	slices.SortFunc(prepared, func(a, b preparedSite) int {
		return strings.Compare(a.id, b.id)
	})
	byListener := make(map[string][]int, len(listeners))
	for siteIndex := range prepared {
		for _, listenerID := range prepared[siteIndex].listenerIDs {
			byListener[listenerID] = append(byListener[listenerID], siteIndex)
		}
	}
	for listenerID := range byListener {
		indices := byListener[listenerID]
		slices.SortFunc(indices, func(a, b int) int {
			if order := strings.Compare(prepared[a].host, prepared[b].host); order != 0 {
				return order
			}
			return strings.Compare(prepared[a].id, prepared[b].id)
		})
	}
	return prepared, byListener, nil
}

func prepareSite(
	index int,
	site Site,
	listeners map[string]preparedListener,
	seenSiteIDs map[string]struct{},
	seenHosts map[siteHostBinding]string,
) (preparedSite, error) {
	field := fmt.Sprintf("sites[%d]", index)
	if err := validateIdentifier(field+".id", site.ID); err != nil {
		return preparedSite{}, err
	}
	if _, exists := seenSiteIDs[site.ID]; exists {
		return preparedSite{}, fmt.Errorf(
			"%s.id: duplicate site id %q",
			field,
			site.ID,
		)
	}
	seenSiteIDs[site.ID] = struct{}{}

	host, err := domain.NormalizeHost(site.Host)
	if err != nil {
		return preparedSite{}, fmt.Errorf("%s.host: %w", field, err)
	}
	upstreamHost := ""
	if site.UpstreamHost != "" {
		upstreamHost, err = domain.NormalizeUpstreamHost(site.UpstreamHost)
		if err != nil {
			return preparedSite{}, fmt.Errorf("%s.upstream_host: %w", field, err)
		}
	}
	customConfig, err := domain.NormalizeCustomConfig(site.CustomConfig)
	if err != nil {
		return preparedSite{}, fmt.Errorf("%s.custom_config: %w", field, err)
	}
	requestHeaders, err := prepareRequestHeaders(field+".request_headers", site.RequestHeaders)
	if err != nil {
		return preparedSite{}, err
	}
	listenerIDs, hasHTTPS, err := prepareSiteListeners(
		field,
		site,
		host,
		listeners,
		seenHosts,
	)
	if err != nil {
		return preparedSite{}, err
	}
	certPath, certKeyPath, err := prepareSiteCertificate(field, site, hasHTTPS)
	if err != nil {
		return preparedSite{}, err
	}
	mode, err := prepareSiteMode(field, site.Mode)
	if err != nil {
		return preparedSite{}, err
	}
	body, err := prepareBody(field+".body", site.Body)
	if err != nil {
		return preparedSite{}, err
	}
	blockPage, err := prepareBlockPagePaths(field+".block_page", site.BlockPage)
	if err != nil {
		return preparedSite{}, err
	}
	if site.PolicyRevision < 0 {
		return preparedSite{}, fmt.Errorf(
			"%s.policy_revision: must not be negative",
			field,
		)
	}
	upstream, err := prepareUpstream(field+".upstream", site.ID, site.Upstream)
	if err != nil {
		return preparedSite{}, err
	}
	return preparedSite{
		id:             site.ID,
		host:           host,
		upstreamHost:   upstreamHost,
		customConfig:   customConfig,
		requestHeaders: requestHeaders,
		listenerIDs:    listenerIDs,
		certPath:       certPath,
		certKeyPath:    certKeyPath,
		upstream:       upstream,
		mode:           mode,
		body:           body,
		blockPage:      blockPage,
		policyRevision: site.PolicyRevision,
	}, nil
}

func prepareRequestHeaders(
	field string,
	input *[]domain.RequestHeader,
) ([]domain.RequestHeader, error) {
	if input == nil {
		return domain.DefaultRequestHeaders(), nil
	}
	return domain.NormalizeRequestHeaders(field, *input)
}

func prepareBlockPagePaths(
	field string,
	input *BlockPagePaths,
) (BlockPagePaths, error) {
	var out BlockPagePaths
	if input == nil {
		return out, nil
	}
	var err error
	if input.Default != "" {
		out.Default, err = validateArtifactPath(field+".default", input.Default)
		if err != nil {
			return BlockPagePaths{}, err
		}
	}
	if input.Ban != "" {
		out.Ban, err = validateArtifactPath(field+".ban", input.Ban)
		if err != nil {
			return BlockPagePaths{}, err
		}
	}
	if input.CC != "" {
		out.CC, err = validateArtifactPath(field+".cc", input.CC)
		if err != nil {
			return BlockPagePaths{}, err
		}
	}
	return out, nil
}

func prepareSiteListeners(
	field string,
	site Site,
	host string,
	listeners map[string]preparedListener,
	seenHosts map[siteHostBinding]string,
) ([]string, bool, error) {
	listenerIDs := append([]string(nil), site.ListenerIDs...)
	slices.Sort(listenerIDs)
	hasHTTPS := false
	for listenerIndex, listenerID := range listenerIDs {
		if err := validateIdentifier(
			fmt.Sprintf("%s.listener_ids[%d]", field, listenerIndex),
			listenerID,
		); err != nil {
			return nil, false, err
		}
		if listenerIndex > 0 && listenerIDs[listenerIndex-1] == listenerID {
			return nil, false, fmt.Errorf(
				"%s.listener_ids[%d]: duplicate listener id %q",
				field,
				listenerIndex,
				listenerID,
			)
		}
		listener, exists := listeners[listenerID]
		if !exists {
			return nil, false, fmt.Errorf(
				"%s.listener_ids[%d]: unknown listener %q",
				field,
				listenerIndex,
				listenerID,
			)
		}
		binding := siteHostBinding{listenerID: listenerID, host: host}
		if previousSiteID, exists := seenHosts[binding]; exists {
			return nil, false, fmt.Errorf(
				"%s: host %q on listener %q is already bound to site %q",
				field,
				host,
				listenerID,
				previousSiteID,
			)
		}
		seenHosts[binding] = site.ID
		if listener.protocol == ProtocolHTTPS {
			hasHTTPS = true
		}
	}
	return listenerIDs, hasHTTPS, nil
}

func prepareSiteCertificate(
	field string,
	site Site,
	hasHTTPS bool,
) (string, string, error) {
	certPath := site.CertificatePath
	certKeyPath := site.CertificateKeyPath
	if !hasHTTPS {
		if certPath != "" || certKeyPath != "" {
			return "", "", fmt.Errorf(
				"%s: HTTP-only sites must not configure certificate paths",
				field,
			)
		}
		return "", "", nil
	}
	if certPath == "" {
		return "", "", fmt.Errorf(
			"%s.certificate_path: HTTPS sites require a certificate path",
			field,
		)
	}
	var err error
	certPath, err = validateArtifactPath(field+".certificate_path", certPath)
	if err != nil {
		return "", "", err
	}
	if certKeyPath == "" {
		// Combined PEM: NGINX accepts the same file for ssl_certificate and
		// ssl_certificate_key.
		return certPath, certPath, nil
	}
	certKeyPath, err = validateArtifactPath(
		field+".certificate_key_path",
		certKeyPath,
	)
	if err != nil {
		return "", "", err
	}
	return certPath, certKeyPath, nil
}

func prepareSiteMode(field, mode string) (string, error) {
	if mode == "" {
		mode = ModeObserve
	}
	switch mode {
	case ModeObserve, ModeEnforce:
	default:
		return "", fmt.Errorf(
			"%s.mode: must be %q or %q",
			field,
			ModeObserve,
			ModeEnforce,
		)
	}
	return mode, nil
}
