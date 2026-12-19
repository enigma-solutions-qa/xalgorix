package engagement

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

// Finding IDs are sequential per scan, so identity must not depend on them.
func TestIdentityIgnoresPerScanFindingID(t *testing.T) {
	a := reporting.Vuln{ID: "XALG-1", Title: "SQL injection in login", Target: "t:3100", Endpoint: "/rest/user/login", Method: "POST"}
	b := a
	b.ID = "XALG-7"
	if normalizeIdentity(a) != normalizeIdentity(b) {
		t.Fatal("same weakness with a different per-scan ID must have the same identity")
	}
	c := a
	c.Title = "Open redirect"
	c.ID = "XALG-1"
	if normalizeIdentity(a) == normalizeIdentity(c) {
		t.Fatal("different weaknesses sharing an ID must not collide")
	}
	u, corr := dedupeVulns([]reporting.Vuln{a, b, c})
	if len(u) != 2 || len(corr) != 1 {
		t.Fatalf("dedupe: got %d unique / %d correlations, want 2 / 1", len(u), len(corr))
	}
}
