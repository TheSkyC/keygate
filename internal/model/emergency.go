package model

import (
	"time"

	"github.com/uptrace/bun"
)

// EmergencySwitch is an explicit, time-bounded pause for one operation
// domain. It is an administrative control-plane decision, not a risk
// rule or a license lifecycle state.
type EmergencySwitch struct {
	bun.BaseModel `bun:"table:emergency_switches"`

	ID            string     `bun:",pk" json:"id"`
	Operation     string     `bun:",notnull" json:"operation"`
	Reason        string     `bun:",notnull" json:"reason"`
	StartsAt      time.Time  `bun:",notnull,default:now()" json:"starts_at"`
	ExpiresAt     time.Time  `bun:",notnull" json:"expires_at"`
	CreatedBy     string     `bun:",notnull,default:''" json:"created_by,omitempty"`
	RevokedBy     string     `bun:",notnull,default:''" json:"revoked_by,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `bun:",notnull,default:''" json:"revoked_reason,omitempty"`
	CreatedAt     time.Time  `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt     time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
	Status        string     `bun:"-" json:"status,omitempty"`
}

// StatusAt derives the visible state without storing a second source of
// truth. Expiry is evaluated from the server clock.
func (s *EmergencySwitch) StatusAt(now time.Time) string {
	if s == nil {
		return ""
	}
	if s.RevokedAt != nil {
		return "revoked"
	}
	if !now.Before(s.ExpiresAt) {
		return "expired"
	}
	if now.Before(s.StartsAt) {
		return "scheduled"
	}
	return "active"
}
