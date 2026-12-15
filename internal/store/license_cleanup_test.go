package store

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/tabloy/keygate/internal/model"
)

func TestNormalizeLicenseCleanupSelectedIDs(t *testing.T) {
	ids, problem := normalizeLicenseCleanupSelectedIDs([]string{" id-a ", "id-b"})
	if problem != "" || len(ids) != 2 || ids[0] != "id-a" || ids[1] != "id-b" {
		t.Fatalf("normalize selected ids = %v, problem %q", ids, problem)
	}

	if _, problem = normalizeLicenseCleanupSelectedIDs([]string{"id-a", " id-a "}); problem == "" {
		t.Fatal("duplicate selected ids were accepted")
	}
	if _, problem = normalizeLicenseCleanupSelectedIDs([]string{"id-a", " "}); problem == "" {
		t.Fatal("blank selected id was accepted")
	}
}

func TestLicenseCleanupSelectionTokenIsOrderIndependent(t *testing.T) {
	first := licenseCleanupSelectionToken("product-a", []string{"id-b", "id-a"})
	second := licenseCleanupSelectionToken("product-a", []string{"id-a", "id-b"})
	if first != second {
		t.Fatalf("selection token changed with input order: %q vs %q", first, second)
	}
	otherProduct := licenseCleanupSelectionToken("product-b", []string{"id-a", "id-b"})
	if first == otherProduct {
		t.Fatal("selection token does not include the product id")
	}
	otherSet := licenseCleanupSelectionToken("product-a", []string{"id-a"})
	if first == otherSet {
		t.Fatal("selection token does not include the eligible set")
	}
}

func TestCleanupLicensesValidationBeforeDatabase(t *testing.T) {
	s := &Store{}
	ctx := context.Background()

	_, err := s.CleanupLicenses(ctx, LicenseCleanupBulkInput{
		SelectionMode:  LicenseCleanupSelectionSelected,
		LicenseIDs:     []string{"id-a"},
		SelectionToken: "v1:token",
		ConfirmCount:   1,
	})
	if !errors.Is(err, ErrLicenseCleanupProductRequired) {
		t.Fatalf("missing product error = %v", err)
	}

	longSelection := make([]string, model.MaxLicenseCleanupBatch+1)
	for i := range longSelection {
		longSelection[i] = fmt.Sprintf("id-%03d", i)
	}

	cases := []struct {
		name  string
		input LicenseCleanupBulkInput
		check func(error) bool
	}{
		{
			name: "unknown selection mode",
			input: LicenseCleanupBulkInput{
				Filter:        LicenseCleanupFilter{ProductID: "product-a"},
				SelectionMode: "everything",
			},
			check: func(err error) bool {
				var target *LicenseCleanupSelectionError
				return errors.As(err, &target)
			},
		},
		{
			name: "missing selection token",
			input: LicenseCleanupBulkInput{
				Filter:        LicenseCleanupFilter{ProductID: "product-a"},
				SelectionMode: LicenseCleanupSelectionSelected,
				LicenseIDs:    []string{"id-a"},
				ConfirmCount:  1,
			},
			check: func(err error) bool {
				var target *LicenseCleanupSelectionError
				return errors.As(err, &target)
			},
		},
		{
			name: "confirm count mismatch",
			input: LicenseCleanupBulkInput{
				Filter:         LicenseCleanupFilter{ProductID: "product-a"},
				SelectionMode:  LicenseCleanupSelectionSelected,
				LicenseIDs:     []string{"id-a"},
				SelectionToken: "v1:token",
				ConfirmCount:   2,
			},
			check: func(err error) bool {
				var target *LicenseCleanupSelectionError
				return errors.As(err, &target)
			},
		},
		{
			name: "selected batch over cap",
			input: LicenseCleanupBulkInput{
				Filter:         LicenseCleanupFilter{ProductID: "product-a"},
				SelectionMode:  LicenseCleanupSelectionSelected,
				LicenseIDs:     longSelection,
				SelectionToken: "v1:token",
				ConfirmCount:   len(longSelection),
			},
			check: func(err error) bool {
				var target *LicenseCleanupLimitError
				return errors.As(err, &target) && target.Count == len(longSelection)
			},
		},
		{
			name: "all batch over cap",
			input: LicenseCleanupBulkInput{
				Filter:         LicenseCleanupFilter{ProductID: "product-a"},
				SelectionMode:  LicenseCleanupSelectionAll,
				SelectionToken: "v1:token",
				ConfirmCount:   model.MaxLicenseCleanupBatch + 1,
			},
			check: func(err error) bool {
				var target *LicenseCleanupLimitError
				return errors.As(err, &target)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CleanupLicenses(ctx, tc.input)
			if err == nil || !tc.check(err) {
				t.Fatalf("CleanupLicenses() error = %v", err)
			}
		})
	}
}
