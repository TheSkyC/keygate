package handler

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/store"
)

type licenseKeyInputError struct {
	message string
}

func (e *licenseKeyInputError) Error() string { return e.message }

func invalidLicenseKeyInput(format string, args ...any) error {
	return &licenseKeyInputError{message: fmt.Sprintf(format, args...)}
}

const (
	licenseKeyModeRandom   = "random"
	licenseKeyModeExact    = "exact"
	licenseKeyModeTemplate = "template"
)

// resolveLicenseCreateKey applies the key mode shared by single and batch
// creation. Random mode deliberately keeps using the product's current prefix;
// administrator-supplied keys never do.
func resolveLicenseCreateKey(ctx context.Context, s *store.Store, productID, mode, keyValue, keyTemplate, batchID string, sequence, count int) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = licenseKeyModeRandom
	}

	switch mode {
	case licenseKeyModeRandom:
		if strings.TrimSpace(keyValue) != "" || strings.TrimSpace(keyTemplate) != "" {
			return "", invalidLicenseKeyInput("key_value and key_template must be omitted in random mode")
		}
		return s.NewLicenseKey(ctx, productID)
	case licenseKeyModeExact:
		if strings.TrimSpace(keyTemplate) != "" {
			return "", invalidLicenseKeyInput("key_template must be omitted in exact mode")
		}
		key, err := license.NormalizeCustomKey(keyValue)
		if err != nil {
			return "", &licenseKeyInputError{message: err.Error()}
		}
		return key, nil
	case licenseKeyModeTemplate:
		if strings.TrimSpace(keyValue) != "" {
			return "", invalidLicenseKeyInput("key_value must be omitted in template mode")
		}
		if batchID == "" {
			batchID = uuid.NewString()
		}
		template, err := license.NormalizeKeyTemplate(keyTemplate, count)
		if err != nil {
			return "", &licenseKeyInputError{message: err.Error()}
		}
		key, err := license.ExpandKeyTemplate(template, license.KeyTemplateContext{
			BatchID: batchID, Sequence: sequence, Count: count,
		})
		if err != nil {
			return "", &licenseKeyInputError{message: err.Error()}
		}
		return key, nil
	default:
		return "", invalidLicenseKeyInput("key_mode must be random, exact, or template")
	}
}

func isLicenseKeyInputError(err error) bool {
	var inputErr *licenseKeyInputError
	return errors.As(err, &inputErr)
}
