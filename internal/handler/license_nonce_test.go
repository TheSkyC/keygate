package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/license"
	"github.com/tabloy/keygate/internal/service"
)

func TestLicenseHandlersBindRequestNonce(t *testing.T) {
	f := newAPIFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lh := NewLicenseHandler(service.NewLicenseService(f.s, priv, slog.Default(), nil, nil))

	for _, tc := range []struct {
		name string
		fn   gin.HandlerFunc
	}{
		{name: "activate", fn: lh.Activate},
		{name: "verify", fn: lh.Verify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nonce := tc.name + "_nonce-0123456789abcdef"
			body := fmt.Sprintf(`{"license_key":%q,"identifier":"device-1","nonce":%q}`,
				f.licA.LicenseKey, nonce)
			status, out := f.call(tc.fn, http.MethodPost, "/license/"+tc.name, body, nil)
			if status != http.StatusOK {
				t.Fatalf("%s: %d %v", tc.name, status, out)
			}
			data := out["data"].(map[string]any)
			tok, err := license.Verify(data["token"].(string), pub)
			if err != nil {
				t.Fatalf("%s token: %v", tc.name, err)
			}
			if tok.Nonce != nonce {
				t.Fatalf("%s nce = %q, want %q", tc.name, tok.Nonce, nonce)
			}
		})
	}
}
