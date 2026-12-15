package handler

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	maxDeviceSeatNoteRunes     = 500
	minDeviceSeatDeadlineYear  = 2000
	maxDeviceSeatDeadlineYear  = 2200
	deviceSeatDefaultStatus    = "all"
	deviceSeatStatusActive     = "active"
	deviceSeatStatusExpired    = "expired"
	deviceSeatStatusRevoked    = "revoked"
	deviceSeatActionExpiry     = "expiry_changed"
	deviceSeatActionExtended   = "extended"
	deviceSeatActionRevoked    = "revoked"
	deviceSeatActionRestored   = "restored"
	deviceSeatNoteTooLongError = "note must be at most 500 characters"
)

// adminDeviceSeat is the safe admin view of one device seat. The embedded
// model omits DeviceIdentifier from JSON; DeviceRef is the only device
// identity returned to the dashboard.
type adminDeviceSeat struct {
	*model.DeviceSeat
	RemainingSeconds int64 `json:"remaining_seconds"`
}

type adminDeviceSeatSummary struct {
	Capacity  int `json:"capacity"`
	Consumed  int `json:"consumed"`
	Available int `json:"available"`
	Active    int `json:"active"`
	Expired   int `json:"expired"`
	Revoked   int `json:"revoked"`
}

// GET /api/v1/admin/licenses/:id/device-seats
//
// Lists durable device seats in seat-number order. Unlike the team-member
// seats endpoint, these rows are the activation slots of a shared Key.
func (h *AdminHandler) ListDeviceSeats(c *gin.Context) {
	id := c.Param("id")
	if !h.checkLicenseScope(c, id) {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status == "" {
		status = deviceSeatDefaultStatus
	}
	if status != "all" && status != deviceSeatStatusActive &&
		status != deviceSeatStatusExpired && status != deviceSeatStatusRevoked {
		response.BadRequest(c, "status must be all, active, expired, or revoked")
		return
	}

	lic, err := h.Store.FindLicenseByID(c.Request.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		response.NotFound(c, "license not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	_, capacity := lic.Limits()

	page := listPage(c)
	result, err := h.Store.ListDeviceSeats(c.Request.Context(), id, status, page)
	if err != nil {
		writeDeviceSeatAdminError(c, err)
		return
	}

	views := make([]adminDeviceSeat, 0, len(result.Seats))
	for _, seat := range result.Seats {
		views = append(views, deviceSeatAdminView(seat, result.Now, result.LicenseValidUntil))
	}
	available := capacity - result.Usage.Consumed
	if available < 0 {
		available = 0
	}
	summary := adminDeviceSeatSummary{
		Capacity:  capacity,
		Consumed:  result.Usage.Consumed,
		Available: available,
		Active:    result.Usage.Active,
		Expired:   result.Usage.Expired,
		Revoked:   result.Usage.Revoked,
	}
	listOK(c, "device_seats", views, result.Total, page, gin.H{"summary": summary})
}

// PATCH /api/v1/admin/licenses/:id/device-seats/:seat_id
//
// Sets an absolute seat deadline and switches the expiry source to manual.
// The admin may move it into the future or into the past; revocation is a
// separate action.
func (h *AdminHandler) SetDeviceSeatValidUntil(c *gin.Context) {
	licenseID, seatID, ok := h.deviceSeatRoute(c)
	if !ok {
		return
	}
	var req struct {
		ValidUntil string  `json:"valid_until"`
		Note       *string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	validUntil, err := parseDeviceSeatDeadline(req.ValidUntil)
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	note, ok := normalizeDeviceSeatNote(c, req.Note)
	if !ok {
		return
	}

	change, err := h.Store.SetDeviceSeatValidUntil(c.Request.Context(), licenseID, seatID, validUntil, note)
	if err != nil {
		writeDeviceSeatAdminError(c, err)
		return
	}
	h.auditDeviceSeatChange(c, deviceSeatActionExpiry, change, map[string]any{
		"valid_until": map[string]any{
			"from": formatDeviceSeatTime(change.Before.ValidUntil),
			"to":   formatDeviceSeatTime(change.After.ValidUntil),
		},
		"expiry_source": map[string]any{
			"from": change.Before.ExpirySource,
			"to":   change.After.ExpirySource,
		},
		"expiry_note": map[string]any{
			"from": change.Before.ExpiryNote,
			"to":   change.After.ExpiryNote,
		},
	})
	response.OK(c, deviceSeatAdminView(change.After, change.Now, change.LicenseValidUntil))
}

// POST /api/v1/admin/licenses/:id/device-seats/:seat_id/extend
//
// Extends from max(now, current deadline), making an expired seat usable again
// without losing an active seat's remaining time.
func (h *AdminHandler) ExtendDeviceSeat(c *gin.Context) {
	licenseID, seatID, ok := h.deviceSeatRoute(c)
	if !ok {
		return
	}
	var req struct {
		Minutes int     `json:"minutes"`
		Note    *string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	if req.Minutes <= 0 || req.Minutes > store.MaxDeviceSeatExtensionMinutes {
		response.BadRequest(c, "minutes must be between 1 and 5256000")
		return
	}
	note, ok := normalizeDeviceSeatNote(c, req.Note)
	if !ok {
		return
	}

	change, err := h.Store.ExtendDeviceSeat(c.Request.Context(), licenseID, seatID, req.Minutes, note)
	if err != nil {
		writeDeviceSeatAdminError(c, err)
		return
	}
	h.auditDeviceSeatChange(c, deviceSeatActionExtended, change, map[string]any{
		"minutes": req.Minutes,
		"valid_until": map[string]any{
			"from": formatDeviceSeatTime(change.Before.ValidUntil),
			"to":   formatDeviceSeatTime(change.After.ValidUntil),
		},
		"expiry_source": map[string]any{
			"from": change.Before.ExpirySource,
			"to":   change.After.ExpirySource,
		},
		"expiry_note": map[string]any{
			"from": change.Before.ExpiryNote,
			"to":   change.After.ExpiryNote,
		},
	})
	response.OK(c, deviceSeatAdminView(change.After, change.Now, change.LicenseValidUntil))
}

// POST /api/v1/admin/licenses/:id/device-seats/:seat_id/revoke
func (h *AdminHandler) RevokeDeviceSeat(c *gin.Context) {
	h.setDeviceSeatRevocation(c, true)
}

// POST /api/v1/admin/licenses/:id/device-seats/:seat_id/restore
func (h *AdminHandler) RestoreDeviceSeat(c *gin.Context) {
	h.setDeviceSeatRevocation(c, false)
}

func (h *AdminHandler) setDeviceSeatRevocation(c *gin.Context, revoke bool) {
	licenseID, seatID, ok := h.deviceSeatRoute(c)
	if !ok {
		return
	}
	var req struct {
		Note *string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		response.BadRequest(c, "invalid request body")
		return
	}
	note, ok := normalizeDeviceSeatNote(c, req.Note)
	if !ok {
		return
	}

	var (
		change *store.DeviceSeatChange
		err    error
		action string
	)
	if revoke {
		action = deviceSeatActionRevoked
		change, err = h.Store.RevokeDeviceSeat(c.Request.Context(), licenseID, seatID)
	} else {
		action = deviceSeatActionRestored
		change, err = h.Store.RestoreDeviceSeat(c.Request.Context(), licenseID, seatID)
	}
	if err != nil {
		writeDeviceSeatAdminError(c, err)
		return
	}

	if change.Changed {
		extra := map[string]any{
			"revoked_at": map[string]any{
				"from": formatDeviceSeatTimePtr(change.Before.RevokedAt),
				"to":   formatDeviceSeatTimePtr(change.After.RevokedAt),
			},
		}
		if note != nil {
			extra["note"] = *note
		}
		h.auditDeviceSeatChange(c, action, change, extra)
	}
	response.OK(c, deviceSeatAdminView(change.After, change.Now, change.LicenseValidUntil))
}

func (h *AdminHandler) deviceSeatRoute(c *gin.Context) (licenseID, seatID string, ok bool) {
	licenseID = c.Param("id")
	seatID = c.Param("seat_id")
	if !h.checkLicenseScope(c, licenseID) {
		return "", "", false
	}
	if strings.TrimSpace(seatID) == "" {
		response.BadRequest(c, "seat_id is required")
		return "", "", false
	}
	return licenseID, seatID, true
}

func (h *AdminHandler) auditDeviceSeatChange(c *gin.Context, action string, change *store.DeviceSeatChange, extra map[string]any) {
	changes := map[string]any{
		"license_id": change.After.LicenseID,
		"seat_no":    change.After.SeatNo,
		"device_ref": model.DeviceSeatReference(change.After.DeviceIdentifier),
	}
	for key, value := range extra {
		changes[key] = value
	}
	h.Store.Audit(c.Request.Context(), &model.AuditLog{
		Entity:    "device_seat",
		EntityID:  change.After.ID,
		Action:    action,
		ActorType: "admin",
		ActorID:   adminID(c),
		IPAddress: c.ClientIP(),
		Changes:   changes,
	})
}

func deviceSeatAdminView(seat *model.DeviceSeat, now time.Time, licenseValidUntil *time.Time) adminDeviceSeat {
	view := *seat
	view.DeviceRef = model.DeviceSeatReference(seat.DeviceIdentifier)
	effective := model.DeviceSeatEffectiveDeadline(seat.ValidUntil, licenseValidUntil)
	switch {
	case seat.RevokedAt != nil:
		view.Status = model.DeviceSeatStatusRevoked
	case !now.Before(effective):
		view.Status = model.DeviceSeatStatusExpired
	default:
		view.Status = model.DeviceSeatStatusActive
	}
	var remaining int64
	if view.Status == model.DeviceSeatStatusActive {
		remaining = int64(effective.Sub(now) / time.Second)
		if remaining < 0 {
			remaining = 0
		}
	}
	return adminDeviceSeat{DeviceSeat: &view, RemainingSeconds: remaining}
}

func parseDeviceSeatDeadline(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("valid_until is required")
	}
	deadline, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New("valid_until must be an RFC 3339 timestamp")
	}
	deadline = deadline.UTC()
	if deadline.Year() < minDeviceSeatDeadlineYear || deadline.Year() > maxDeviceSeatDeadlineYear {
		return time.Time{}, errors.New("valid_until year must be between 2000 and 2200")
	}
	return deadline, nil
}

func normalizeDeviceSeatNote(c *gin.Context, raw *string) (*string, bool) {
	if raw == nil {
		return nil, true
	}
	note := strings.TrimSpace(*raw)
	if !utf8.ValidString(note) {
		response.BadRequest(c, "note must be valid UTF-8")
		return nil, false
	}
	if utf8.RuneCountInString(note) > maxDeviceSeatNoteRunes {
		response.BadRequest(c, deviceSeatNoteTooLongError)
		return nil, false
	}
	return &note, true
}

func writeDeviceSeatAdminError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrLicenseNotFound):
		response.NotFound(c, "license not found")
	case errors.Is(err, store.ErrDeviceSeatNotFound):
		response.Err(c, http.StatusNotFound, "DEVICE_SEAT_NOT_FOUND", "device seat not found on this license")
	case errors.Is(err, store.ErrDeviceSeatInvalidExtension):
		response.BadRequest(c, "minutes must be between 1 and 5256000")
	case errors.Is(err, store.ErrDeviceSeatIPLimit):
		response.Conflict(c, "DEVICE_SEAT_IP_LIMIT",
			"another active device seat on this license already claims this IP", nil)
	default:
		response.Internal(c, err)
	}
}

func formatDeviceSeatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func formatDeviceSeatTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatDeviceSeatTime(*t)
}
