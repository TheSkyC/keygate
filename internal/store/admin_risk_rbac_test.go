package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestSetTeamAccessAtomicDelegatedRiskRole(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	ownerEmail := uniqEmail(t, 0, "rbac-owner")
	ownerID := mustCreateOwner(t, s, ctx, ownerEmail)
	targetEmail := uniqEmail(t, 0, "rbac-target")
	if err := s.CreatePlaceholderUser(ctx, targetEmail); err != nil {
		t.Fatalf("create target: %v", err)
	}
	target, err := s.FindUserByEmail(ctx, targetEmail)
	if err != nil {
		t.Fatalf("find target: %v", err)
	}
	defer func() {
		_, _ = s.DB.NewRaw("DELETE FROM users WHERE id IN (?, ?)", ownerID, target.ID).Exec(ctx)
	}()

	previousRole, previousAdminRole, changed, err := s.SetTeamAccessAtomic(ctx, ownerID, target.ID, model.AdminRoleRiskViewer)
	if err != nil {
		t.Fatalf("grant delegated role: %v", err)
	}
	if !changed || previousRole != model.RoleUser || previousAdminRole != "" {
		t.Fatalf("grant result = (%q, %q, %v), want (user, empty, true)", previousRole, previousAdminRole, changed)
	}
	identity := s.FindUserAdminIdentity(ctx, target.ID)
	if !identity.IsAdmin || identity.IsSystemAdmin || identity.AdminRole != model.AdminRoleRiskViewer {
		t.Fatalf("delegated identity = %+v", identity)
	}
	if !s.FindUserIsAdmin(ctx, target.ID) {
		t.Fatal("delegated risk role should enter the admin area")
	}

	admins, _, err := s.ListAdmins(ctx, store.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list admins: %v", err)
	}
	found := false
	for _, admin := range admins {
		if admin.ID == target.ID {
			found = true
			if admin.AdminRole != model.AdminRoleRiskViewer {
				t.Fatalf("listed admin_role = %q", admin.AdminRole)
			}
		}
	}
	if !found {
		t.Fatal("delegated risk role missing from admin list")
	}

	previousRole, previousAdminRole, changed, err = s.SetTeamAccessAtomic(ctx, ownerID, target.ID, model.RoleUser)
	if err != nil {
		t.Fatalf("clear delegated role: %v", err)
	}
	if !changed || previousRole != model.RoleUser || previousAdminRole != model.AdminRoleRiskViewer {
		t.Fatalf("clear result = (%q, %q, %v)", previousRole, previousAdminRole, changed)
	}
	identity = s.FindUserAdminIdentity(ctx, target.ID)
	if identity.IsAdmin || identity.IsSystemAdmin || identity.AdminRole != "" {
		t.Fatalf("removed identity = %+v", identity)
	}

	// A non-owner cannot grant itself a delegated role.
	if _, _, _, err := s.SetTeamAccessAtomic(ctx, target.ID, target.ID, model.AdminRoleRiskOperator); !errors.Is(err, store.ErrNotOwner) {
		t.Fatalf("non-owner grant error = %v, want ErrNotOwner", err)
	}
}
