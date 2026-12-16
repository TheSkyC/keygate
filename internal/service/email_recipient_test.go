package service

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A license without an email must not fall through to a provider with
// an empty recipient. Configure a real provider endpoint so the check
// proves Send returns before resolving or transmitting, not merely that
// an unconfigured service happens to skip.
func TestSendSkipsEmptyRecipient(t *testing.T) {
	db := providerTestStore(t)
	ctx := context.Background()
	keys := []string{"email_provider", "cloudflare_from", "cloudflare_account_id", "cloudflare_api_token"}
	for _, k := range keys {
		_ = db.DeleteSetting(ctx, k)
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = db.DeleteSetting(ctx, k)
		}
	})

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":{"delivered":["x@example.com"],"permanent_bounces":[],"queued":[]}}`))
	}))
	defer srv.Close()

	oldEndpoint := cfEndpoint
	cfEndpoint = srv.URL + "/accounts/%s/email/sending/send"
	defer func() { cfEndpoint = oldEndpoint }()

	if err := db.SetSettings(ctx, map[string]string{
		"email_provider":        "cloudflare",
		"cloudflare_from":       "noreply@example.com",
		"cloudflare_account_id": "acct-empty-recipient",
		"cloudflare_api_token":  "tok-empty-recipient",
	}); err != nil {
		t.Fatalf("configure email provider: %v", err)
	}

	svc := &EmailService{logger: slog.Default(), store: db}
	for _, to := range []string{"", "   ", "\t\n"} {
		if err := svc.Send(to, "Subject", "<p>Body</p>"); err != nil {
			t.Fatalf("Send(%q) = %v, want nil", to, err)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("empty recipients reached provider %d times, want 0", got)
	}
}
