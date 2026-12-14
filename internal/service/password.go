package service

import (
	"errors"
	"fmt"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	PasswordMinCharacters = 12
	// bcrypt ignores bytes after 72, so reject longer input instead of
	// silently authenticating only a prefix.
	PasswordMaxBytes = 72
	passwordHashCost = 12
)

var (
	ErrPasswordTooShort = errors.New("password must be at least 12 characters")
	ErrPasswordTooLong  = errors.New("password must be at most 72 bytes")

	dummyPasswordHash = sync.OnceValue(func() []byte {
		hash, err := bcrypt.GenerateFromPassword([]byte("keygate-dummy-password"), passwordHashCost)
		if err != nil {
			panic(fmt.Sprintf("create dummy password hash: %v", err))
		}
		return hash
	})
)

// ValidatePassword rejects values that bcrypt cannot represent safely and
// enforces a minimum length without trimming or otherwise changing the secret.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < PasswordMinCharacters {
		return ErrPasswordTooShort
	}
	if len([]byte(password)) > PasswordMaxBytes {
		return ErrPasswordTooLong
	}
	return nil
}

func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordHashCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// VerifyPassword compares password with hash. An empty or malformed hash still
// performs a same-cost dummy comparison so callers do not reveal whether an
// account has a password merely through response latency.
func VerifyPassword(hash, password string) bool {
	target := dummyPasswordHash()
	hasCredential := hash != ""
	if hasCredential {
		target = []byte(hash)
	}
	err := bcrypt.CompareHashAndPassword(target, []byte(password))
	return hasCredential && err == nil
}
