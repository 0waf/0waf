package publish

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/pkg/pack"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

// SiteInput is one included site in a global multi-site publish snapshot.
// Config is the complete site configuration: one exact host, listener
// bindings, optional certificate reference, one upstream pool, and policy.
type SiteInput struct {
	Site Site
	siteconfig.Document
	Rules          []pack.Rule
	PolicyRevision int
}

// MultiSiteInput is the explicit, already-validated control-plane snapshot for
// one global publish plan. TargetSiteID is optional metadata identifying the
// site whose change triggered the plan; when Sites is non-empty it must be one
// of the included sites. An empty Sites slice produces a listener-only baseline
// plan with no sites and renders placeholder 404 servers for every listener.
type MultiSiteInput struct {
	TargetSiteID string
	Sites        []SiteInput
	Listeners    []domain.Listener
	ArtifactRoot string
	PackPath     string
	// PackPathFromDigest, when set, resolves the final PackPath from the
	// compiled pack's content digest. It lets callers place the pack at a
	// content-addressed path within a single preview pass, avoiding a second
	// full compile-and-render round.
	PackPathFromDigest      func(packSHA256 string) string
	DiagnosticsStatusPath   string
	DiagnosticsStatusListen string
	// CertificateInstallRoot is the true install root (for example /etc/waf);
	// certificate targets are placed under <root>/certs/<certificate_id>/.
	CertificateInstallRoot string
	Certificates           []CertificateSource
	Runtime                nginxconf.Runtime
	RuleProtection         *ruleconfig.Document
	RuleCatalog            *vulnrules.Catalog
	BlockPage              blockpage.Document
	EvaluationTime         time.Time
	CreatedAt              time.Time
}

type preparedMultiSiteSite struct {
	config     siteconfig.Document
	revision   int
	hasHTTPS   bool
	targetCert string
	targetKey  string
	rules      []pack.Rule
}

type certificateTarget struct {
	certPath string
	keyPath  string
}

type certificateResolutionOptions struct {
	sources       map[string]CertificateSource
	targets       map[string]certificateTarget
	requireSource bool
}

type preparedMultiSiteInput struct {
	preparedMultiSiteSites
	packSites    []pack.Site
	listeners    []domain.Listener
	statusPath   string
	statusListen string
	certificates []CertificateInstall
}

type preparedMultiSiteSites struct {
	target      Site
	siteIDs     []string
	sites       map[string]preparedMultiSiteSite
	certTargets map[string]certificateTarget
	usedCerts   map[string]struct{}
}

// PreviewMultiSite validates a global multi-site snapshot and produces one
// deterministic Plan without writing any files. The compiled Pack v2 and
// rendered inner NGINX configuration include every site in input.Sites, with
// one shared waf_pack path and per-site waf_policy_revision values.
func PreviewMultiSite(input MultiSiteInput) (Plan, error) {
	prepared, err := prepareMultiSiteInput(input)
	if err != nil {
		return Plan{}, err
	}

	var catalog vulnrules.Catalog
	if input.RuleCatalog != nil {
		catalog = *input.RuleCatalog
		if err := catalog.Validate(); err != nil {
			return Plan{}, fmt.Errorf("%w: vulnerability rule catalog: %w", ErrInvalidInput, err)
		}
	} else {
		catalog = vulnrules.EmptyCatalog()
	}
	packPolicy := pack.Policy{Sites: prepared.packSites}
	if input.RuleProtection != nil {
		normalized, err := input.RuleProtection.Normalize()
		if err != nil {
			return Plan{}, fmt.Errorf("%w: rule protection config: %w", ErrInvalidInput, err)
		}
		packPolicy.ProtectionDefaults = &normalized.DefaultPolicy
		packPolicy.CustomRules = normalized.CustomRules
	}
	packArtifact, _, err := pack.CompileV2VulnAt(
		packPolicy,
		catalog,
		input.EvaluationTime,
	)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: compile pack v2: %w", ErrInvalidInput, err)
	}

	packSHA256 := digest(packArtifact.Bytes)
	if input.PackPathFromDigest != nil {
		resolved := input.PackPathFromDigest(packSHA256)
		_, cleanPackPath, err := validateArtifactLocation(input.ArtifactRoot, resolved)
		if err != nil {
			return Plan{}, err
		}
		input.PackPath = cleanPackPath
	}

	pageCollector := newPageCollector(input.ArtifactRoot)
	blockPages := make(map[string]*nginxconf.BlockPagePaths, len(prepared.siteIDs))
	for _, siteID := range prepared.siteIDs {
		effective, err := blockpage.EffectivePages(
			input.BlockPage,
			prepared.sites[siteID].config.BlockPage,
		)
		if err != nil {
			return Plan{}, fmt.Errorf(
				"%w: site %q block page: %w",
				ErrInvalidInput,
				siteID,
				err,
			)
		}
		paths, err := pageCollector.pathsFor(effective)
		if err != nil {
			return Plan{}, fmt.Errorf(
				"%w: site %q block page: %w",
				ErrInvalidInput,
				siteID,
				err,
			)
		}
		if paths != nil {
			blockPages[siteID] = paths
		}
	}
	spec, err := buildMultiSiteSpec(input, prepared, blockPages)
	if err != nil {
		return Plan{}, err
	}
	if err := nginxconf.Validate(spec); err != nil {
		return Plan{}, fmt.Errorf("%w: nginx configuration: %w", ErrInvalidInput, err)
	}

	rendered, err := nginxconf.RenderFiles(spec)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: render nginx configuration: %w", ErrInvalidInput, err)
	}
	configBytes := rendered.Active
	nginxFiles := make([]nginxconf.ConfigFile, 0, len(rendered.Sites))
	siteConfigs := make([]SiteConfig, 0, len(rendered.Sites))
	for _, file := range rendered.Sites {
		if err := nginxconf.ValidateConfigFile(file); err != nil {
			return Plan{}, fmt.Errorf("%w: render nginx configuration: %w", ErrInvalidInput, err)
		}
		nginxFiles = append(nginxFiles, file)
		siteSHA := digest(file.Body)
		siteConfigs = append(siteConfigs, SiteConfig{
			Name:         file.Name,
			SiteID:       file.SiteID,
			Bytes:        append([]byte(nil), file.Body...),
			SHA256:       siteSHA,
			ArtifactName: contentName(siteSHA, ".conf"),
		})
	}

	configSHA256 := nginxconf.ConfigSHA256(configBytes, nginxFiles)
	configFileSHA256 := digest(configBytes)
	manifest := Manifest{
		SchemaVersion:   PlanSchemaVersion,
		SiteIDs:         append([]string{}, prepared.siteIDs...),
		PackPath:        input.PackPath,
		PackSHA256:      packSHA256,
		PackSizeBytes:   len(packArtifact.Bytes),
		ConfigSHA256:    configSHA256,
		ConfigSizeBytes: len(configBytes),
		ConfigFiles: []ConfigFileManifest{{
			Name:      "active.conf",
			Path:      filepath.Join(input.ArtifactRoot, contentName(configSHA256, ".conf")),
			SHA256:    configFileSHA256,
			SizeBytes: int64(len(configBytes)),
		}},
		Certificates: append([]CertificateInstall(nil), prepared.certificates...),
	}
	for _, site := range siteConfigs {
		manifest.ConfigFiles = append(manifest.ConfigFiles, ConfigFileManifest{
			Name:      "sites/" + site.Name,
			Path:      filepath.Join(input.ArtifactRoot, site.ArtifactName),
			SHA256:    site.SHA256,
			SizeBytes: int64(len(site.Bytes)),
		})
	}
	manifestBytes, err := marshalManifest(manifest)
	if err != nil {
		return Plan{}, err
	}
	manifestSHA256 := digest(manifestBytes)

	return Plan{
		Site:              prepared.target,
		ArtifactRoot:      input.ArtifactRoot,
		PackPath:          input.PackPath,
		PackFormatVersion: packArtifact.FormatVersion,
		PackBytes:         append([]byte(nil), packArtifact.Bytes...),
		PackSHA256:        packSHA256,
		PackName:          contentName(packSHA256, ".pack"),
		ConfigBytes:       append([]byte(nil), configBytes...),
		ConfigSHA256:      configSHA256,
		ConfigName:        contentName(configSHA256, ".conf"),
		SiteConfigs:       siteConfigs,
		Pages:             pageCollector.artifacts(),
		Manifest:          manifest,
		ManifestBytes:     append([]byte(nil), manifestBytes...),
		ManifestSHA256:    manifestSHA256,
		ManifestName:      contentName(manifestSHA256, ".json"),
		EvaluationTime:    input.EvaluationTime,
		CreatedAt:         input.CreatedAt,
	}, nil
}

func prepareMultiSiteInput(input MultiSiteInput) (preparedMultiSiteInput, error) {
	if input.EvaluationTime.IsZero() {
		return preparedMultiSiteInput{}, invalidf("evaluation_time is required")
	}
	if _, _, err := validateArtifactLocation(input.ArtifactRoot, input.PackPath); err != nil {
		return preparedMultiSiteInput{}, err
	}
	if len(input.Sites) > 0 && input.TargetSiteID == "" {
		return preparedMultiSiteInput{}, invalidf("target_site_id must not be empty")
	}

	listeners, listenerByID, err := normalizeMultiSiteListeners(input.Listeners)
	if err != nil {
		return preparedMultiSiteInput{}, err
	}
	certSources, err := normalizeCertificateSources(input.Certificates)
	if err != nil {
		return preparedMultiSiteInput{}, err
	}

	sites := append([]SiteInput(nil), input.Sites...)
	slices.SortFunc(sites, func(a, b SiteInput) int {
		return strings.Compare(a.Site.ID, b.Site.ID)
	})

	prepared, err := prepareMultiSiteSites(input, sites, listenerByID, certSources)
	if err != nil {
		return preparedMultiSiteInput{}, err
	}
	if len(input.Sites) > 0 && prepared.target.ID == "" {
		return preparedMultiSiteInput{}, invalidf(
			"target_site_id %q must be one of the included sites",
			input.TargetSiteID,
		)
	}
	if err := validateUsedCertificateSources(certSources, prepared.usedCerts); err != nil {
		return preparedMultiSiteInput{}, err
	}
	installs, err := buildCertificateInstalls(
		certSources,
		prepared.certTargets,
		prepared.usedCerts,
	)
	if err != nil {
		return preparedMultiSiteInput{}, err
	}

	return preparedMultiSiteInput{
		preparedMultiSiteSites: prepared,
		packSites:              buildPackSites(prepared.siteIDs, prepared.sites),
		listeners:              listeners,
		statusPath:             input.DiagnosticsStatusPath,
		statusListen:           input.DiagnosticsStatusListen,
		certificates:           installs,
	}, nil
}

func normalizeMultiSiteListeners(
	input []domain.Listener,
) ([]domain.Listener, map[string]domain.Listener, error) {
	listeners := make([]domain.Listener, 0, len(input))
	listenerByID := make(map[string]domain.Listener, len(input))
	for index, listener := range input {
		normalized, err := domain.NormalizeListener(listener)
		if err != nil {
			return nil, nil, fmt.Errorf(
				"%w: listeners[%d]: %w",
				ErrInvalidInput,
				index,
				err,
			)
		}
		if _, exists := listenerByID[normalized.ID]; exists {
			return nil, nil, invalidf(
				"listeners[%d]: duplicate listener id %q",
				index,
				normalized.ID,
			)
		}
		listenerByID[normalized.ID] = normalized
		listeners = append(listeners, normalized)
	}
	return listeners, listenerByID, nil
}

func normalizeCertificateSources(
	input []CertificateSource,
) (map[string]CertificateSource, error) {
	certSources := make(map[string]CertificateSource, len(input))
	for index, source := range input {
		if err := validateCertificateSource(source); err != nil {
			return nil, fmt.Errorf(
				"%w: certificates[%d]: %w",
				ErrInvalidInput,
				index,
				err,
			)
		}
		if _, exists := certSources[source.CertificateID]; exists {
			return nil, invalidf(
				"certificates[%d]: duplicate certificate_id %q",
				index,
				source.CertificateID,
			)
		}
		certSources[source.CertificateID] = source
	}
	return certSources, nil
}

func prepareMultiSiteSites(
	input MultiSiteInput,
	sites []SiteInput,
	listenerByID map[string]domain.Listener,
	certSources map[string]CertificateSource,
) (preparedMultiSiteSites, error) {
	var result preparedMultiSiteSites
	result.siteIDs = make([]string, 0, len(sites))
	result.sites = make(map[string]preparedMultiSiteSite, len(sites))
	result.usedCerts = make(map[string]struct{}, len(certSources))
	result.certTargets = make(map[string]certificateTarget, len(certSources))
	seenSiteIDs := make(map[string]struct{}, len(sites))
	seenHostBindings := make(map[string]string, len(sites))

	for _, siteInput := range sites {
		if siteInput.Site.ID == "" {
			return preparedMultiSiteSites{}, invalidf("site.id must not be empty")
		}
		if _, exists := seenSiteIDs[siteInput.Site.ID]; exists {
			return preparedMultiSiteSites{}, invalidf(
				"duplicate site id %q",
				siteInput.Site.ID,
			)
		}
		seenSiteIDs[siteInput.Site.ID] = struct{}{}
		if siteInput.Site.ID == input.TargetSiteID {
			result.target = siteInput.Site
		}
		prepared, err := prepareMultiSiteSite(
			siteInput,
			input.CertificateInstallRoot,
			listenerByID,
			certSources,
			result.certTargets,
			seenHostBindings,
		)
		if err != nil {
			return preparedMultiSiteSites{}, err
		}
		if prepared.hasHTTPS {
			result.usedCerts[prepared.config.CertificateID] = struct{}{}
		}
		result.sites[siteInput.Site.ID] = prepared
		result.siteIDs = append(result.siteIDs, siteInput.Site.ID)
	}
	return result, nil
}

func prepareMultiSiteSite(
	siteInput SiteInput,
	certificateInstallRoot string,
	listenerByID map[string]domain.Listener,
	certSources map[string]CertificateSource,
	certTargets map[string]certificateTarget,
	seenHostBindings map[string]string,
) (preparedMultiSiteSite, error) {
	if siteInput.PolicyRevision < 0 {
		return preparedMultiSiteSite{}, invalidf(
			"site %q policy_revision must not be negative",
			siteInput.Site.ID,
		)
	}

	doc, err := siteInput.Document.Normalize()
	if err != nil {
		return preparedMultiSiteSite{}, fmt.Errorf(
			"%w: site %q config: %w",
			ErrInvalidInput,
			siteInput.Site.ID,
			err,
		)
	}
	hasHTTPS, err := prepareSiteForRender(
		siteInput.Site.ID,
		doc,
		listenerByID,
		seenHostBindings,
	)
	if err != nil {
		return preparedMultiSiteSite{}, err
	}

	target, err := resolveSiteCertificate(
		siteInput.Site.ID,
		doc,
		hasHTTPS,
		certificateInstallRoot,
		certificateResolutionOptions{
			sources:       certSources,
			targets:       certTargets,
			requireSource: true,
		},
	)
	if err != nil {
		return preparedMultiSiteSite{}, err
	}

	return preparedMultiSiteSite{
		config:     doc,
		revision:   siteInput.PolicyRevision,
		hasHTTPS:   hasHTTPS,
		targetCert: target.certPath,
		targetKey:  target.keyPath,
		rules:      append([]pack.Rule(nil), siteInput.Rules...),
	}, nil
}

// prepareSiteForRender validates listener bindings for one site and reports
// whether any bound listener uses HTTPS. seenHostBindings is nil for
// single-site previews and non-nil for cross-site publish validation.
func prepareSiteForRender(
	siteID string,
	doc siteconfig.Document,
	listenerByID map[string]domain.Listener,
	seenHostBindings map[string]string,
) (bool, error) {
	hasHTTPS := false
	for _, listenerID := range doc.ListenerIDs {
		listener, exists := listenerByID[listenerID]
		if !exists {
			return false, invalidf(
				"site %q references unknown listener %q",
				siteID,
				listenerID,
			)
		}
		if listener.Protocol == domain.ProtocolHTTPS {
			hasHTTPS = true
		}
		if seenHostBindings == nil {
			continue
		}
		bindingKey := listenerID + "\x00" + doc.Host
		if previousSiteID, exists := seenHostBindings[bindingKey]; exists {
			return false, invalidf(
				"site %q host %q on listener %q is already bound to site %q",
				siteID,
				doc.Host,
				listenerID,
				previousSiteID,
			)
		}
		seenHostBindings[bindingKey] = siteID
	}
	return hasHTTPS, nil
}

func resolveSiteCertificate(
	siteID string,
	doc siteconfig.Document,
	hasHTTPS bool,
	certificateInstallRoot string,
	options certificateResolutionOptions,
) (certificateTarget, error) {
	if !hasHTTPS {
		if doc.CertificateID != "" {
			return certificateTarget{}, invalidf(
				"site %q certificate_id %q requires at least one HTTPS listener",
				siteID,
				doc.CertificateID,
			)
		}
		return certificateTarget{}, nil
	}
	if doc.CertificateID == "" {
		return certificateTarget{}, invalidf(
			"site %q requires certificate_id when bound to an HTTPS listener",
			siteID,
		)
	}
	_, certSourceExists := options.sources[doc.CertificateID]
	if options.requireSource && !certSourceExists {
		return certificateTarget{}, invalidf(
			"site %q certificate_id %q has no certificate source",
			siteID,
			doc.CertificateID,
		)
	}
	if options.targets != nil {
		if target, exists := options.targets[doc.CertificateID]; exists {
			return target, nil
		}
	}
	certPath, keyPath, err := certificateTargetPaths(
		certificateInstallRoot,
		doc.CertificateID,
	)
	if err != nil {
		return certificateTarget{}, fmt.Errorf(
			"%w: site %q certificate: %w",
			ErrInvalidInput,
			siteID,
			err,
		)
	}
	target := certificateTarget{certPath: certPath, keyPath: keyPath}
	if options.targets != nil {
		options.targets[doc.CertificateID] = target
	}
	return target, nil
}

func validateUsedCertificateSources(
	certSources map[string]CertificateSource,
	usedCerts map[string]struct{},
) error {
	certIDs := make([]string, 0, len(certSources))
	for certID := range certSources {
		certIDs = append(certIDs, certID)
	}
	sort.Strings(certIDs)
	for _, certID := range certIDs {
		if _, exists := usedCerts[certID]; !exists {
			return invalidf(
				"certificates: source for %q is not referenced by any site",
				certID,
			)
		}
	}
	return nil
}

func buildPackSites(
	siteIDs []string,
	preparedSites map[string]preparedMultiSiteSite,
) []pack.Site {
	packSites := make([]pack.Site, 0, len(siteIDs))
	for _, siteID := range siteIDs {
		site := preparedSites[siteID]
		policyDoc := site.config.Policy
		packSites = append(packSites, pack.Site{
			ID:     siteID,
			Policy: &policyDoc,
			Rules:  site.rules,
		})
	}
	return packSites
}

func buildCertificateInstalls(
	certSources map[string]CertificateSource,
	certTargets map[string]certificateTarget,
	usedCerts map[string]struct{},
) ([]CertificateInstall, error) {
	certIDs := make([]string, 0, len(usedCerts))
	for certID := range usedCerts {
		certIDs = append(certIDs, certID)
	}
	sort.Strings(certIDs)
	installs := make([]CertificateInstall, 0, len(certIDs))
	for _, certID := range certIDs {
		source := certSources[certID]
		target := certTargets[certID]
		entry := CertificateInstall{
			CertificateID:         certID,
			SourceCertificatePath: source.SourceCertPath,
			SourceKeyPath:         source.SourceKeyPath,
			TargetCertificatePath: target.certPath,
			TargetKeyPath:         target.keyPath,
			CertificateSHA256:     source.CertSHA256,
			CertificateSizeBytes:  source.CertSizeBytes,
			KeySHA256:             source.KeySHA256,
			KeySizeBytes:          source.KeySizeBytes,
		}
		if err := ValidateCertificateInstall(entry); err != nil {
			return nil, err
		}
		installs = append(installs, entry)
	}
	return installs, nil
}

func nginxListenersFromDomain(listeners []domain.Listener) []nginxconf.Listener {
	out := make([]nginxconf.Listener, 0, len(listeners))
	for _, listener := range listeners {
		out = append(out, nginxconf.Listener{
			ID:          listener.ID,
			BindAddress: listener.BindAddress,
			Port:        listener.Port,
			Protocol:    listener.Protocol,
			HTTP2:       listener.HTTP2,
		})
	}
	return out
}

func renderSiteConfig(
	siteID string,
	doc siteconfig.Document,
	revision int,
	listeners []domain.Listener,
	certPath, keyPath string,
	blockPage *nginxconf.BlockPagePaths,
) ([]byte, error) {
	site, err := buildNginxSite(siteID, doc, revision, certPath, keyPath, blockPage)
	if err != nil {
		return nil, err
	}
	rendered, err := nginxconf.RenderSiteFile(
		site,
		nginxListenersFromDomain(listeners),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: render site config: %w", ErrInvalidInput, err)
	}
	return rendered, nil
}

func buildNginxSite(
	siteID string,
	doc siteconfig.Document,
	revision int,
	certPath, keyPath string,
	blockPage *nginxconf.BlockPagePaths,
) (nginxconf.Site, error) {
	servers := make(
		[]nginxconf.UpstreamServer,
		0,
		len(doc.Upstream.Servers),
	)
	for _, server := range doc.Upstream.Servers {
		if !server.Enabled {
			continue
		}
		servers = append(servers, nginxconf.UpstreamServer{
			Address: server.Address,
			Weight:  server.Weight,
		})
	}
	if len(servers) == 0 {
		return nginxconf.Site{}, invalidf(
			"site %q upstream must have at least one enabled server",
			siteID,
		)
	}
	var healthCheck *nginxconf.HealthCheck
	if doc.Upstream.HealthCheck != nil {
		healthCheck = &nginxconf.HealthCheck{
			MaxFails:    doc.Upstream.HealthCheck.MaxFails,
			FailTimeout: doc.Upstream.HealthCheck.FailTimeout,
		}
	}
	body := doc.Policy.WAF.Body
	return nginxconf.Site{
		ID:                 siteID,
		Host:               doc.Host,
		UpstreamHost:       doc.UpstreamHost,
		CustomConfig:       doc.CustomConfig,
		RequestHeaders:     doc.RequestHeaders,
		BlockPage:          blockPage,
		ListenerIDs:        append([]string(nil), doc.ListenerIDs...),
		CertificatePath:    certPath,
		CertificateKeyPath: keyPath,
		Upstream: nginxconf.UpstreamPool{
			Servers:            servers,
			Algorithm:          doc.Upstream.Algorithm,
			HashKey:            doc.Upstream.HashKey,
			HealthCheck:        healthCheck,
			Protocol:           doc.Upstream.Protocol,
			ProxySSLServerName: doc.Upstream.ProxySSLServerName,
			ProxySSLVerify:     doc.Upstream.ProxySSLVerify,
			ProxySSLName:       doc.Upstream.ProxySSLName,
		},
		Mode:           doc.Policy.Mode,
		PolicyRevision: revision,
		Body: nginxconf.BodyPolicy{
			Mode:                   body.Mode,
			WindowBytes:            body.WindowBytes,
			OverlapBytes:           body.OverlapBytes,
			StreamLimitBytes:       body.StreamLimit,
			StreamForward:          body.StreamForward,
			ClientMaxBodySizeBytes: doc.ClientMaxBodySize,
		},
	}, nil
}

func buildMultiSiteSpec(
	input MultiSiteInput,
	prepared preparedMultiSiteInput,
	blockPages map[string]*nginxconf.BlockPagePaths,
) (nginxconf.Spec, error) {
	listeners := nginxListenersFromDomain(prepared.listeners)

	sites := make([]nginxconf.Site, 0, len(prepared.siteIDs))
	for _, siteID := range prepared.siteIDs {
		site := prepared.sites[siteID]
		nginxSite, err := buildNginxSite(
			siteID,
			site.config,
			site.revision,
			site.targetCert,
			site.targetKey,
			blockPages[siteID],
		)
		if err != nil {
			return nginxconf.Spec{}, err
		}
		sites = append(sites, nginxSite)
	}

	return nginxconf.Spec{
		SchemaVersion: nginxconf.SchemaVersion,
		Listeners:     listeners,
		Sites:         sites,
		PackPath:      input.PackPath,
		Diagnostics: nginxconf.Diagnostics{
			StatusPath:   prepared.statusPath,
			MetricsPath:  nginxconf.DefaultMetricsPath,
			StatusListen: prepared.statusListen,
		},
		EventSocket:             input.Runtime.EventSocket,
		CCZoneName:              input.Runtime.CCZoneName,
		CCZoneSize:              input.Runtime.CCZoneSize,
		BanZoneName:             input.Runtime.BanZoneName,
		BanZoneSize:             input.Runtime.BanZoneSize,
		BanSocket:               input.Runtime.BanSocket,
		BanState:                input.Runtime.BanState,
		BanEventIntervalSeconds: input.Runtime.BanEventIntervalSeconds,
		GeoIPDB:                 input.Runtime.GeoIPDB,
		TrustedProxies:          append([]string(nil), input.Runtime.TrustedProxies...),
	}, nil
}
