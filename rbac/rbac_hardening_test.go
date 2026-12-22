package rbac_test

import (
	"testing"

	"github.com/v-e-r-n/quikstop/rbac"
)

func TestRBAC_MultiSegmentWildcardsAndZeroAlloc(t *testing.T) {
	rs := rbac.NewRoleSet().
		Define("viewer", "org:projects:read").
		Define("project_admin", "org:projects:*").Inherits("viewer").
		Define("super", "*").
		Finalize()

	if !rs.HasPermission("project_admin", "org:projects:delete") {
		t.Fatal("expected multi-segment wildcard org:projects:* to match org:projects:delete")
	}
	if rs.HasPermission("project_admin", "org:billing:read") {
		t.Fatal("expected org:projects:* not to match org:billing:read")
	}
	if rs.HasPermission("super", "") {
		t.Fatal("expected global wildcard * not to match empty permission string")
	}

	allocs := testing.AllocsPerRun(100, func() {
		if !rs.HasPermission("project_admin", "org:projects:delete") {
			t.Fatal("unexpected false")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op for HasPermission, got %.2f", allocs)
	}
}
