package store_test

import (
	"context"
	"strings"
	"testing"
)

func TestCreatePlaceholderUserNormalizesEmail(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	email := uniqEmail(t, 0, "Placeholder-Case")
	if err := s.CreatePlaceholderUser(ctx, email); err != nil {
		t.Fatalf("create placeholder user: %v", err)
	}
	user, err := s.FindUserByEmail(ctx, strings.ToUpper(email))
	if err != nil {
		t.Fatalf("find placeholder user case-insensitively: %v", err)
	}
	defer func() {
		_, _ = s.DB.NewRaw("DELETE FROM users WHERE id = ?", user.ID).Exec(ctx)
	}()
	if want := strings.ToLower(strings.TrimSpace(email)); user.Email != want {
		t.Fatalf("stored email = %q, want normalized %q", user.Email, want)
	}
}
