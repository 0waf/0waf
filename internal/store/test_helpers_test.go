package store

import (
	"context"
	"testing"
)

const testSiteConfigJSON = `{"schema_version":1}`

func seedTestSite(t *testing.T, st *Store, id, name string) Site {
	t.Helper()
	site, _, err := st.CreateSiteWithRevision(
		context.Background(),
		Site{ID: id, Name: name},
		testSiteConfigJSON,
		hashDocument(testSiteConfigJSON),
		"2026-12-15T10:00:00Z",
		nil,
	)
	if err != nil {
		t.Fatalf("CreateSiteWithRevision(%s): %v", id, err)
	}
	return site
}
