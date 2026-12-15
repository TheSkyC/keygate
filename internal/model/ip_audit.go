package model

import (
	"time"

	"github.com/uptrace/bun"
)

// License IP audit outcomes.
const (
	IPOutcomeAllowed = "allowed"
	IPOutcomeBlocked = "blocked"
	IPOutcomeFailed  = "failed"
)

// License IP audit actions. These name the SDK operation that observed
// the address, not the HTTP route, so a rule can cover a whole family of
// calls without coupling audit rows to route spelling.
const (
	IPActionActivate          = "activate"
	IPActionVerify            = "verify"
	IPActionDeactivate        = "deactivate"
	IPActionUsage             = "usage"
	IPActionUsageStatus       = "usage_status"
	IPActionEntitlement       = "entitlement"
	IPActionFloatingCheckout  = "floating_checkout"
	IPActionFloatingHeartbeat = "floating_heartbeat"
	IPActionFloatingCheckin   = "floating_checkin"
	IPActionDownload          = "download"
	IPActionFeed              = "feed"
)

// LicenseIPAllowlist is one CIDR an administrator allows to use a
// license. It is deliberately separate from License so the policy
// details never ride along in every license response, especially the
// customer portal's.
type LicenseIPAllowlist struct {
	bun.BaseModel `bun:"table:license_ip_allowlist"`

	ID        string    `bun:",pk" json:"id"`
	LicenseID string    `bun:",notnull" json:"-"`
	CIDR      string    `bun:",notnull" json:"cidr"`
	Note      string    `bun:",notnull,default:''" json:"note,omitempty"`
	CreatedBy string    `bun:",notnull,default:''" json:"created_by,omitempty"`
	CreatedAt time.Time `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt time.Time `bun:",nullzero,default:now()" json:"updated_at"`
}

// LicenseIPEvent is one observable use of a license from an IP, or one
// policy decision about it. Events are append-only; the aggregate lives
// in LicenseIPSummary so the admin page does not scan this table.
type LicenseIPEvent struct {
	bun.BaseModel `bun:"table:license_ip_events"`

	ID           string    `bun:",pk" json:"id"`
	LicenseID    string    `bun:",notnull" json:"-"`
	ActivationID string    `bun:",nullzero" json:"activation_id,omitempty"`
	DeviceSeatID string    `bun:",nullzero" json:"device_seat_id,omitempty"`
	DeviceRef    string    `bun:",notnull,default:''" json:"device_ref,omitempty"`
	Action       string    `bun:",notnull" json:"action"`
	Outcome      string    `bun:",notnull" json:"outcome"`
	ReasonCode   string    `bun:",notnull,default:''" json:"reason_code,omitempty"`
	IPAddress    string    `bun:",notnull" json:"ip_address"`
	PeerIP       string    `bun:",notnull,default:''" json:"peer_ip,omitempty"`
	CreatedAt    time.Time `bun:",nullzero,default:now()" json:"created_at"`
}

// LicenseIPSummary is the per-license, per-IP aggregate shown in the
// admin activity list. It counts every observed call, including blocked
// policy decisions, while LicenseIPEvent holds the sampled detail.
type LicenseIPSummary struct {
	bun.BaseModel `bun:"table:license_ip_summary"`

	LicenseID    string    `bun:",pk" json:"-"`
	IPAddress    string    `bun:",pk" json:"ip_address"`
	FirstSeenAt  time.Time `bun:",notnull" json:"first_seen_at"`
	LastSeenAt   time.Time `bun:",notnull" json:"last_seen_at"`
	UseCount     int64     `bun:",notnull,default:0" json:"use_count"`
	BlockedCount int64     `bun:",notnull,default:0" json:"blocked_count"`
	LastAction   string    `bun:",notnull,default:''" json:"last_action"`
	LastOutcome  string    `bun:",notnull,default:''" json:"last_outcome"`
}
