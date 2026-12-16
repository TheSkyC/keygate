package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tabloy/keygate/internal/model"
)

// ErrLicenseEmailAlreadySet reports that an email can no longer be filled:
// another request or an earlier administrator already set one.
var ErrLicenseEmailAlreadySet = errors.New("license email is already set")

// FillLicenseEmail sets the email only while the license still has none.
// The conditional UPDATE is what makes concurrent fills safe: one request
// can win, and every later request sees the winner's address and receives
// ErrLicenseEmailAlreadySet.
func (s *Store) FillLicenseEmail(ctx context.Context, id, email string) error {
	res, err := s.DB.NewUpdate().Model((*model.License)(nil)).
		Set("email = ?", email).
		Set("updated_at = now()").
		Where("id = ?", id).
		Where("email = ''").
		Exec(ctx)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}

	// The conditional update matched nothing. Re-read to tell a missing
	// license from one whose email was set by another writer.
	var current string
	err = s.DB.NewSelect().Model((*model.License)(nil)).
		Column("email").
		Where("id = ?", id).
		Scan(ctx, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrLicenseNotFound
	}
	if err != nil {
		return err
	}
	if current != "" {
		return ErrLicenseEmailAlreadySet
	}
	return fmt.Errorf("license %s email did not update despite an empty stored value", id)
}
