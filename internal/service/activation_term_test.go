package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func TestFirstActivationTokenCarriesStartedTerm(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("skipping integration test: TEST_DATABASE_URL not set")
	}
	s, err := store.New(dsn)
	if err != nil {
		t.Skipf("skipping integration test: %v", err)
	}
	defer s.Close()
	if err := s.RunMigrations("../../db/migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	ctx := context.Background()
	suffix := time.Now().Format("150405.000000000")
	product := &model.Product{Name: "Activation token", Slug: "activation-token-" + suffix, Type: "desktop"}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Day pass", Slug: "day-pass-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: 1,
		GraceDays: 7, ActivationTermMinutes: 12 * 60,
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	key := "ACT-TOKEN-" + suffix
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "activation-token-" + suffix + "@example.com",
		LicenseKey: key, Status: model.StatusActive,
	}
	if err := s.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		t.Fatalf("create license: %v", err)
	}

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	svc := NewLicenseService(s, privateKey, slog.Default(), nil, nil)
	result, err := svc.Activate(ctx, ActivateInput{
		LicenseKey: key, Identifier: "first-machine", IdentifierType: "device",
	})
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	token, err := license.Verify(result.Token, license.PublicKey(privateKey))
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	fresh, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read activated license: %v", err)
	}
	if fresh.ActivatedAt == nil || fresh.ValidUntil == nil {
		t.Fatalf("activation did not write its term: %v %v", fresh.ActivatedAt, fresh.ValidUntil)
	}
	if token.ValidUntil != fresh.ValidUntil.Unix() {
		t.Fatalf("token vun = %d, want committed deadline %d", token.ValidUntil, fresh.ValidUntil.Unix())
	}
	if token.GraceDays != 0 {
		t.Fatalf("token grace = %d, want 0 for an activation-started term", token.GraceDays)
	}
	if token.ExpiresAt != fresh.ValidUntil.Unix() {
		t.Fatalf("token expires at %d, want exact activation deadline %d", token.ExpiresAt, fresh.ValidUntil.Unix())
	}
	if got := fresh.ValidUntil.Sub(*fresh.ActivatedAt); got != 12*time.Hour {
		t.Fatalf("activation term = %v, want 12h", got)
	}
}

func TestActivationTermLicenseHasNoGrace(t *testing.T) {
	deadline := time.Now().Add(-time.Minute)
	lic := &model.License{
		Status:                model.StatusActive,
		ActivationTermMinutes: 60,
		ValidUntil:            &deadline,
		Plan:                  &model.Plan{GraceDays: 7},
	}
	if err := LicenseUsable(lic); err == nil {
		t.Fatal("activation-started term was still usable after its exact deadline")
	}
	if lic.GraceDays() != 0 {
		t.Fatalf("activation-started term grace = %d, want 0", lic.GraceDays())
	}
}
