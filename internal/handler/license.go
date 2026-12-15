package handler

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/pkg/apperr"
	"github.com/tabloy/keygate/pkg/response"
)

// peerIP returns the direct TCP peer address, stripped of its port.
// It is recorded separately from c.ClientIP() so an administrator can
// spot a reverse proxy that is not preserving the client address.
func peerIP(c *gin.Context) string {
	return ippolicy.PeerIP(c.Request.RemoteAddr)
}

const (
	maxIdentifierLen = 256
	maxLabelLen      = 256 // characters
	minNonceLen      = 8
	maxNonceLen      = 128
)

// cleanIdentifier trims the identifier and checks it, writing a 400 and
// returning false when it is unusable. One made only of spaces passed
// the required check and then took an activation slot as "".
func cleanIdentifier(c *gin.Context, raw string) (string, bool) {
	// NUL bytes are dropped when an activation is stored; drop them first
	// so what is checked is what is stored.
	id := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if id == "" {
		response.BadRequest(c, "identifier is required")
		return "", false
	}
	if len(id) > maxIdentifierLen {
		response.BadRequest(c, "identifier too long")
		return "", false
	}
	return id, true
}

// cleanNonce validates the optional request nonce the signed token must
// echo. An omitted nonce keeps the server-generated nonce behaviour for
// clients that do not participate in request binding.
func cleanNonce(c *gin.Context, raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if len(raw) < minNonceLen || len(raw) > maxNonceLen {
		response.BadRequest(c, "nonce must be 8-128 base64url characters")
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch >= 'a' && ch <= 'z' ||
			ch >= 'A' && ch <= 'Z' ||
			ch >= '0' && ch <= '9' ||
			ch == '-' || ch == '_' {
			continue
		}
		response.BadRequest(c, "nonce must be base64url encoded")
		return "", false
	}
	return raw, true
}

type LicenseHandler struct {
	svc *service.LicenseService
}

func NewLicenseHandler(svc *service.LicenseService) *LicenseHandler {
	return &LicenseHandler{svc: svc}
}

func (h *LicenseHandler) Activate(c *gin.Context) {
	var req struct {
		LicenseKey     string `json:"license_key" binding:"required"`
		Identifier     string `json:"identifier" binding:"required"`
		IdentifierType string `json:"identifier_type"`
		Label          string `json:"label"`
		Nonce          string `json:"nonce"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key and identifier are required")
		return
	}
	var ok bool
	if req.Identifier, ok = cleanIdentifier(c, req.Identifier); !ok {
		return
	}
	if req.Nonce, ok = cleanNonce(c, req.Nonce); !ok {
		return
	}
	// The column takes only these two; anything else used to reach the
	// database and come back as a 500.
	switch req.IdentifierType {
	case "", "device", "user":
	default:
		response.BadRequest(c, "identifier_type must be device or user")
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if utf8.RuneCountInString(req.Label) > maxLabelLen {
		response.BadRequest(c, "label too long (max 256 characters)")
		return
	}

	productID, _ := c.Get("product_id")
	result, err := h.svc.Activate(c.Request.Context(), service.ActivateInput{
		LicenseKey:     req.LicenseKey,
		Identifier:     req.Identifier,
		IdentifierType: req.IdentifierType,
		Label:          req.Label,
		Nonce:          req.Nonce,
		IPAddress:      c.ClientIP(),
		PeerIP:         peerIP(c),
		ProductID:      str(productID),
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, result)
}

func (h *LicenseHandler) Verify(c *gin.Context) {
	var req struct {
		LicenseKey string `json:"license_key" binding:"required"`
		Identifier string `json:"identifier" binding:"required"`
		Nonce      string `json:"nonce"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key and identifier are required")
		return
	}
	var ok bool
	if req.Identifier, ok = cleanIdentifier(c, req.Identifier); !ok {
		return
	}
	if req.Nonce, ok = cleanNonce(c, req.Nonce); !ok {
		return
	}

	productID, _ := c.Get("product_id")
	result, err := h.svc.Verify(c.Request.Context(), service.VerifyInput{
		LicenseKey: req.LicenseKey,
		Identifier: req.Identifier,
		Nonce:      req.Nonce,
		ProductID:  str(productID),
		IPAddress:  c.ClientIP(),
		PeerIP:     peerIP(c),
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, result)
}

func (h *LicenseHandler) Deactivate(c *gin.Context) {
	var req struct {
		LicenseKey string `json:"license_key" binding:"required"`
		Identifier string `json:"identifier" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "license_key and identifier are required")
		return
	}
	var ok bool
	if req.Identifier, ok = cleanIdentifier(c, req.Identifier); !ok {
		return
	}

	productID, _ := c.Get("product_id")
	err := h.svc.Deactivate(c.Request.Context(), service.DeactivateInput{
		LicenseKey: req.LicenseKey,
		Identifier: req.Identifier,
		ProductID:  str(productID),
		IPAddress:  c.ClientIP(),
		PeerIP:     peerIP(c),
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, gin.H{"status": "deactivated"})
}

// writeAppErr translates an AppError into a consistent API response.
func writeAppErr(c *gin.Context, err error) {
	var ae *apperr.AppError
	if errors.As(err, &ae) {
		if ae.Details != nil {
			// A refusal that says how long to wait says it in the
			// header too, so a client that reads neither the body nor
			// our error codes still backs off.
			if d, ok := ae.Details.(map[string]any); ok {
				if secs, ok := d["retry_after"].(int); ok && secs > 0 {
					c.Header("Retry-After", strconv.Itoa(secs))
				}
			}
			response.ErrWithDetails(c, ae.Status, ae.Code, ae.Message, ae.Details)
		} else {
			response.Err(c, ae.Status, ae.Code, ae.Message)
		}
		// A 500 carries a cause the client never sees. It was being
		// dropped here, which left every SDK-facing failure —
		// activate, verify, usage, floating — as a bare status code
		// with nothing in the log to explain it. The 4xx answers are
		// self-explanatory and stay quiet.
		if ae.Status >= 500 && ae.Cause != nil {
			response.LogInternal(c, ae.Cause)
		}
		return
	}
	response.Internal(c, err)
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
