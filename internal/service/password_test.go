package service

import (
	"errors"
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	password := "correct horse battery staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if strings.Contains(hash, password) {
		t.Fatal("hash contains the plaintext password")
	}
	if !VerifyPassword(hash, password) {
		t.Fatal("correct password did not verify")
	}
	if VerifyPassword(hash, password+"!") {
		t.Fatal("wrong password verified")
	}
	if VerifyPassword("", password) {
		t.Fatal("empty credential verified")
	}
}

func TestValidatePassword(t *testing.T) {
	if err := ValidatePassword("short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short password error = %v", err)
	}
	if err := ValidatePassword(strings.Repeat("a", PasswordMaxBytes+1)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("long password error = %v", err)
	}
	if err := ValidatePassword("twelve chars"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}
