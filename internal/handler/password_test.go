package handler

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/config"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/service"
)

func TestPasswordLoginUsesExistingCredentialOnly(t *testing.T) {
	s := scratchStore(t)
	ctx := context.Background()
	password := "correct horse battery staple"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Email: "password-login@example.com", Name: "Password User", PasswordHash: passwordHash}
	if err := s.UpsertUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	h := &AuthHandler{Store: s, Config: &config.Config{JWTSecret: "password-test-secret"}}
	r := gin.New()
	r.POST("/login", h.PasswordLogin)
	call := func(email, candidate string) *httptest.ResponseRecorder {
		t.Helper()
		body := `{"email":"` + email + `","password":"` + candidate + `"}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	if w := call(user.Email, password+"!"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d %s", w.Code, w.Body.String())
	}
	if w := call("missing@example.com", password); w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown email = %d %s", w.Code, w.Body.String())
	}
	ok := call(user.Email, password)
	if ok.Code != http.StatusOK {
		t.Fatalf("correct password = %d %s", ok.Code, ok.Body.String())
	}
	cookies := ok.Result().Cookies()
	foundSession, foundRefresh := false, false
	for _, cookie := range cookies {
		foundSession = foundSession || cookie.Name == "session"
		foundRefresh = foundRefresh || cookie.Name == "refresh_token"
	}
	if !foundSession || !foundRefresh {
		t.Fatal("password login did not set both session cookies")
	}
}

func TestSetPasswordBootstrapsThenRequiresCurrentPassword(t *testing.T) {
	s := scratchStore(t)
	ctx := context.Background()
	user := &model.User{Email: "password-change@example.com", Name: "Password Change"}
	if err := s.UpsertUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRefreshToken(ctx, user.ID, "old-refresh-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	h := &AuthHandler{Store: s, Config: &config.Config{JWTSecret: "password-test-secret"}}
	r := gin.New()
	r.PUT("/password", func(c *gin.Context) {
		c.Set("user_id", user.ID)
		h.SetPassword(c)
	})
	call := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/password", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	const firstPassword = "initial password 123"
	if w := call(`{"new_password":"` + firstPassword + `"}`); w.Code != http.StatusOK {
		t.Fatalf("bootstrap password = %d %s", w.Code, w.Body.String())
	}
	updated, err := s.FindUserByID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !service.VerifyPassword(updated.PasswordHash, firstPassword) {
		t.Fatal("stored password did not verify")
	}
	if _, err := s.FindRefreshToken(ctx, "old-refresh-token"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old refresh token still exists: %v", err)
	}

	if w := call(`{"current_password":"wrong","new_password":"another password 456"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password = %d %s", w.Code, w.Body.String())
	}
	if w := call(`{"current_password":"` + firstPassword + `","new_password":"another password 456"}`); w.Code != http.StatusOK {
		t.Fatalf("change with current password = %d %s", w.Code, w.Body.String())
	}
}

func TestSetupCanCreatePasswordForOwner(t *testing.T) {
	s := scratchStore(t)
	gin.SetMode(gin.TestMode)
	h := NewSetupHandler(s, nil)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	const password = "owner password 123"
	c.Request = httptest.NewRequest(http.MethodPost, "/setup/initialize", strings.NewReader(
		`{"admin_email":"owner-password@example.com","admin_name":"Owner","admin_password":"`+password+`","site_name":"Acme","product_name":"Acme","product_slug":"acme-password","product_type":"desktop"}`,
	))
	c.Request.Header.Set("Content-Type", "application/json")
	h.Initialize(c)
	if w.Code != http.StatusCreated {
		t.Fatalf("setup = %d %s", w.Code, w.Body.String())
	}
	user, err := s.FindUserByEmail(context.Background(), "owner-password@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !service.VerifyPassword(user.PasswordHash, password) {
		t.Fatal("setup password did not verify")
	}
}
