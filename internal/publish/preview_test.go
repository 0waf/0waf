package publish_test

import (
	"fmt"
	"time"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/publish"
	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/pkg/pack"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

// previewInput is the single-site test fixture shape. The preview helper
// adapts it to the sole production entry point, PreviewMultiSite.
type previewInput struct {
	Site publish.Site
	siteconfig.Document
	Rules                   []pack.Rule
	Listeners               []domain.Listener
	ArtifactRoot            string
	PackPath                string
	DiagnosticsStatusPath   string
	DiagnosticsStatusListen string
	CertificateInstallRoot  string
	Certificates            []publish.CertificateSource
	Runtime                 nginxconf.Runtime
	RuleCatalog             *ruledata.Catalog
	BlockPage               blockpage.Document
	PolicyRevision          int
	EvaluationTime          time.Time
	CreatedAt               time.Time
}

func preview(in previewInput) (publish.Plan, error) {
	if in.Site.ID == "" {
		return publish.Plan{}, fmt.Errorf("%w: site.id must not be empty", publish.ErrInvalidInput)
	}
	return publish.PreviewMultiSite(publish.MultiSiteInput{
		TargetSiteID: in.Site.ID,
		Sites: []publish.SiteInput{{
			Site:           in.Site,
			Document:       in.Document,
			Rules:          in.Rules,
			PolicyRevision: in.PolicyRevision,
		}},
		Listeners:               in.Listeners,
		ArtifactRoot:            in.ArtifactRoot,
		PackPath:                in.PackPath,
		DiagnosticsStatusPath:   in.DiagnosticsStatusPath,
		DiagnosticsStatusListen: in.DiagnosticsStatusListen,
		CertificateInstallRoot:  in.CertificateInstallRoot,
		Certificates:            in.Certificates,
		Runtime:                 in.Runtime,
		RuleCatalog:             in.RuleCatalog,
		BlockPage:               in.BlockPage,
		EvaluationTime:          in.EvaluationTime,
		CreatedAt:               in.CreatedAt,
	})
}
