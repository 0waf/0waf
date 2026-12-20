package publish_test

import (
	"testing"

	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
)

func loadPublishFixtureCatalog(t *testing.T) vulnrules.Catalog {
	t.Helper()
	catalog, err := vulnrules.LoadCatalogFile("../../rules/testdata/catalog.json")
	if err != nil {
		t.Fatalf("load fixture catalog: %v", err)
	}
	return catalog
}
