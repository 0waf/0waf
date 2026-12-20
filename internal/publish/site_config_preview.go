package publish

import (
	"fmt"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/siteconfig"
)

// SiteConfigPreview is the read-only rendered per-site NGINX configuration
// file for one saved site revision.
type SiteConfigPreview struct {
	SiteID   string
	Revision int
	Filename string
	SHA256   string
	Content  string
}

// PreviewSiteConfig renders one site's standalone NGINX file using the same
// site assembly and certificate target layout as a live publish plan. It
// performs no file-system writes or certificate-file reads. Certificate
// source existence is intentionally not required: historical revisions may
// reference certificates that were deleted after they stopped being active.
func PreviewSiteConfig(
	siteID string,
	revision int,
	doc siteconfig.Document,
	listeners []domain.Listener,
	certificateInstallRoot string,
	artifactRoot string,
	globalBlockPage blockpage.Document,
) (SiteConfigPreview, error) {
	if siteID == "" {
		return SiteConfigPreview{}, invalidf("site id must not be empty")
	}
	if revision < 1 {
		return SiteConfigPreview{}, invalidf("revision must be at least 1")
	}
	normalized, err := doc.Normalize()
	if err != nil {
		return SiteConfigPreview{}, fmt.Errorf("%w: site config: %w", ErrInvalidInput, err)
	}

	normalizedListeners, listenerByID, err := normalizeMultiSiteListeners(listeners)
	if err != nil {
		return SiteConfigPreview{}, err
	}
	hasHTTPS, err := prepareSiteForRender(siteID, normalized, listenerByID, nil)
	if err != nil {
		return SiteConfigPreview{}, err
	}
	target, err := resolveSiteCertificate(
		siteID,
		normalized,
		hasHTTPS,
		certificateInstallRoot,
		certificateResolutionOptions{},
	)
	if err != nil {
		return SiteConfigPreview{}, err
	}

	effectivePages, err := blockpage.EffectivePages(globalBlockPage, normalized.BlockPage)
	if err != nil {
		return SiteConfigPreview{}, fmt.Errorf(
			"%w: site %q block page: %w", ErrInvalidInput, siteID, err,
		)
	}
	collector := newPageCollector(artifactRoot)
	blockPages, err := collector.pathsFor(effectivePages)
	if err != nil {
		return SiteConfigPreview{}, fmt.Errorf(
			"%w: site %q block page: %w", ErrInvalidInput, siteID, err,
		)
	}

	rendered, err := renderSiteConfig(
		siteID,
		normalized,
		revision,
		normalizedListeners,
		target.certPath,
		target.keyPath,
		blockPages,
	)
	if err != nil {
		return SiteConfigPreview{}, err
	}
	return SiteConfigPreview{
		SiteID:   siteID,
		Revision: revision,
		Filename: siteID + ".conf",
		SHA256:   digest(rendered),
		Content:  string(rendered),
	}, nil
}
