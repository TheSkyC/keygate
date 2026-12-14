package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
)

func activationTermFixture(t *testing.T, s *store.Store, ctx context.Context, termMinutes, maxActivations int) (*model.Plan, *model.License) {
	t.Helper()
	suffix := time.Now().Format("150405.000000000")
	product := &model.Product{Name: "Activation Term", Slug: "activation-term-" + suffix, Type: "desktop"}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Activation Term", Slug: "activation-term-plan-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: maxActivations,
		ActivationTermMinutes: termMinutes,
		ActivationTermDays:    termMinutes / (24 * 60),
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "activation-term-" + suffix + "@example.com",
		LicenseKey: "ACT-TERM-" + suffix, Status: model.StatusActive,
	}
	if err := s.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		t.Fatalf("create license: %v", err)
	}
	return plan, lic
}

func TestFirstActivationStartsTermOnce(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	_, lic := activationTermFixture(t, s, ctx, 120, 2)
	if lic.ActivationTermMinutes != 120 {
		t.Fatalf("license activation term = %d minutes, want 120", lic.ActivationTermMinutes)
	}
	if lic.ActivationTermScope != model.ActivationTermScopeLicense {
		t.Fatalf("license activation term scope = %q, want license", lic.ActivationTermScope)
	}
	before, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read unactivated license: %v", err)
	}
	if before.ValidUntil != nil || before.ActivatedAt != nil {
		t.Fatalf("unactivated license has activated_at=%v valid_until=%v", before.ActivatedAt, before.ValidUntil)
	}

	if err := s.ActivateWithinLimit(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "first-machine", IdentifierType: "device",
	}, 2); err != nil {
		t.Fatalf("first activation: %v", err)
	}
	first, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read first activation: %v", err)
	}
	if first.ActivatedAt == nil || first.ValidUntil == nil {
		t.Fatalf("first activation did not set activated_at and valid_until: %v %v", first.ActivatedAt, first.ValidUntil)
	}
	if got := first.ValidUntil.Sub(*first.ActivatedAt); got != 2*time.Hour {
		t.Fatalf("first term = %v, want 2h", got)
	}
	activatedAt, validUntil := *first.ActivatedAt, *first.ValidUntil

	time.Sleep(10 * time.Millisecond)
	if err := s.ActivateWithinLimit(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "second-machine", IdentifierType: "device",
	}, 2); err != nil {
		t.Fatalf("second activation: %v", err)
	}
	second, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read second activation: %v", err)
	}
	if second.ActivatedAt == nil || !second.ActivatedAt.Equal(activatedAt) {
		t.Fatalf("second activation changed activated_at: got %v, want %v", second.ActivatedAt, activatedAt)
	}
	if second.ValidUntil == nil || !second.ValidUntil.Equal(validUntil) {
		t.Fatalf("second activation changed valid_until: got %v, want %v", second.ValidUntil, validUntil)
	}
}

func TestCreateLicenseFreezesActivationTermScope(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	suffix := time.Now().Format("150405.000000000")
	product := &model.Product{Name: "Device Seat", Slug: "device-seat-" + suffix, Type: "desktop"}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Device Seat", Slug: "device-seat-plan-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: 100,
		ActivationTermMinutes: 1440, ActivationTermDays: 1,
		ActivationTermScope: model.ActivationTermScopeDevice,
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "device-seat-" + suffix + "@example.com",
		LicenseKey: "DEV-SEAT-" + suffix, Status: model.StatusActive,
	}
	if err := s.CreateLicenseWithSubscription(ctx, lic, plan); err != nil {
		t.Fatalf("create license: %v", err)
	}
	if lic.ActivationTermScope != model.ActivationTermScopeDevice {
		t.Fatalf("license activation term scope = %q, want device", lic.ActivationTermScope)
	}
	fresh, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read license: %v", err)
	}
	if fresh.ActivationTermScope != model.ActivationTermScopeDevice {
		t.Fatalf("stored activation term scope = %q, want device", fresh.ActivationTermScope)
	}
}

func TestFirstActivationRecordsTimeWithoutFiniteTerm(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	_, lic := activationTermFixture(t, s, ctx, 0, 1)
	if err := s.ActivateWithinLimit(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "perpetual-machine", IdentifierType: "device",
	}, 1); err != nil {
		t.Fatalf("activation: %v", err)
	}
	fresh, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read activated license: %v", err)
	}
	if fresh.ActivatedAt == nil {
		t.Fatal("first activation did not record activated_at")
	}
	if fresh.ValidUntil != nil {
		t.Fatalf("zero-term activation set valid_until=%v", fresh.ValidUntil)
	}
}

func TestReleasingAllDevicesDoesNotRestartTerm(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	_, lic := activationTermFixture(t, s, ctx, 120, 1)
	firstActivation := &model.Activation{
		LicenseID: lic.ID, Identifier: "first-machine", IdentifierType: "device",
	}
	if err := s.ActivateWithinLimit(ctx, firstActivation, 1); err != nil {
		t.Fatalf("first activation: %v", err)
	}
	before, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read first activation: %v", err)
	}
	if before.ActivatedAt == nil || before.ValidUntil == nil {
		t.Fatalf("first activation did not write its term: %v %v", before.ActivatedAt, before.ValidUntil)
	}
	activatedAt, validUntil := *before.ActivatedAt, *before.ValidUntil

	if err := s.DeleteActivation(ctx, firstActivation.ID); err != nil {
		t.Fatalf("release first machine: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := s.ActivateWithinLimit(ctx, &model.Activation{
		LicenseID: lic.ID, Identifier: "second-machine", IdentifierType: "device",
	}, 1); err != nil {
		t.Fatalf("activation after release: %v", err)
	}
	after, err := s.FindLicenseByID(ctx, lic.ID)
	if err != nil {
		t.Fatalf("read activation after release: %v", err)
	}
	if after.ActivatedAt == nil || !after.ActivatedAt.Equal(activatedAt) {
		t.Fatalf("activation after release changed activated_at: got %v, want %v", after.ActivatedAt, activatedAt)
	}
	if after.ValidUntil == nil || !after.ValidUntil.Equal(validUntil) {
		t.Fatalf("activation after release changed valid_until: got %v, want %v", after.ValidUntil, validUntil)
	}
}

func TestCreateRejectsFixedExpiryWithActivationTerm(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	suffix := time.Now().Format("150405.000000000")
	product := &model.Product{Name: "Activation Conflict", Slug: "activation-conflict-" + suffix, Type: "desktop"}
	if err := s.CreateProduct(ctx, product); err != nil {
		t.Fatalf("create product: %v", err)
	}
	plan := &model.Plan{
		ProductID: product.ID, Name: "Activation Conflict", Slug: "activation-conflict-plan-" + suffix,
		LicenseType: "perpetual", LicenseModel: "standard", MaxActivations: 1,
		ActivationTermMinutes: 30 * 24 * 60, ActivationTermDays: 30,
	}
	if err := s.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	until := time.Now().Add(24 * time.Hour)
	lic := &model.License{
		ProductID: product.ID, PlanID: plan.ID, Email: "activation-conflict-" + suffix + "@example.com",
		LicenseKey: "ACT-CONFLICT-" + suffix, Status: model.StatusActive, ValidUntil: &until,
	}
	err := s.CreateLicenseWithSubscription(ctx, lic, plan)
	if !errors.Is(err, store.ErrActivationTermConflict) {
		t.Fatalf("create returned %v, want ErrActivationTermConflict", err)
	}
}

func TestExpireActivationTermIgnoresPlanGrace(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()

	plan, lic := activationTermFixture(t, s, ctx, 60, 1)
	if _, err := s.DB.NewRaw(
		"UPDATE plans SET grace_days = 7 WHERE id = ?", plan.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("set plan grace: %v", err)
	}
	if _, err := s.DB.NewRaw(
		"UPDATE licenses SET activated_at = now() - interval '2 days', valid_until = now() - interval '1 minute' WHERE id = ?",
		lic.ID,
	).Exec(ctx); err != nil {
		t.Fatalf("set expired activation term: %v", err)
	}

	ok, err := s.ExpireLicenseAfterGrace(ctx, lic.ID)
	if err != nil {
		t.Fatalf("expire activation term: %v", err)
	}
	if !ok {
		t.Fatal("activation-started term remained active through the plan grace period")
	}
}
