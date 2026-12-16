package model

import (
	"time"

	"github.com/uptrace/bun"

	"github.com/tabloy/keygate/internal/risk"
)

// RiskPolicy is the stable identity of an admin-managed risk policy.
// Rule bodies live in immutable RiskPolicyVersion rows; ActiveVersionID
// points at the version currently evaluated.
type RiskPolicy struct {
	bun.BaseModel `bun:"table:risk_policies"`

	ID              string             `bun:",pk" json:"id"`
	Name            string             `bun:",notnull" json:"name"`
	Description     string             `bun:",notnull,default:''" json:"description"`
	ScopeType       string             `bun:",notnull" json:"scope_type"`
	ScopeID         string             `bun:",notnull,default:''" json:"scope_id"`
	Enabled         bool               `bun:",notnull,default:false" json:"enabled"`
	Priority        int                `bun:",notnull,default:0" json:"priority"`
	ActiveVersionID string             `bun:",notnull,default:''" json:"active_version_id,omitempty"`
	CreatedBy       string             `bun:",notnull,default:''" json:"created_by,omitempty"`
	CreatedAt       time.Time          `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt       time.Time          `bun:",nullzero,default:now()" json:"updated_at"`
	ActiveVersion   *RiskPolicyVersion `bun:"rel:belongs-to,join:active_version_id=id" json:"active_version,omitempty"`
}

// RiskPolicyVersion is an immutable snapshot of policy mode and typed
// rules. SchemaVersion lets a future engine refuse an unsupported body.
type RiskPolicyVersion struct {
	bun.BaseModel `bun:"table:risk_policy_versions"`

	ID            string      `bun:",pk" json:"id"`
	PolicyID      string      `bun:",notnull" json:"policy_id"`
	Version       int         `bun:",notnull" json:"version"`
	SchemaVersion int         `bun:",notnull,default:1" json:"schema_version"`
	Mode          string      `bun:",notnull" json:"mode"`
	Rules         []risk.Rule `bun:"type:jsonb" json:"rules"`
	Note          string      `bun:",notnull,default:''" json:"note"`
	Checksum      string      `bun:",notnull" json:"checksum"`
	CreatedBy     string      `bun:",notnull,default:''" json:"created_by,omitempty"`
	CreatedAt     time.Time   `bun:",nullzero,default:now()" json:"created_at"`
}

// RiskIPLabel annotates a normalized IP/CIDR without replacing the
// license hard allowlist.
type RiskIPLabel struct {
	bun.BaseModel `bun:"table:risk_ip_labels"`

	ID        string     `bun:",pk" json:"id"`
	ScopeType string     `bun:",notnull" json:"scope_type"`
	ScopeID   string     `bun:",notnull,default:''" json:"scope_id"`
	Label     string     `bun:",notnull" json:"label"`
	CIDR      string     `bun:",notnull" json:"cidr"`
	Note      string     `bun:",notnull,default:''" json:"note"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedBy string     `bun:",notnull,default:''" json:"created_by,omitempty"`
	CreatedAt time.Time  `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
}

// RiskRestriction is a time-bounded admin or rule disposition. It does
// not change the license's lifecycle status.
type RiskRestriction struct {
	bun.BaseModel `bun:"table:risk_restrictions"`

	ID                string     `bun:",pk" json:"id"`
	SubjectType       string     `bun:",notnull" json:"subject_type"`
	SubjectID         string     `bun:",notnull" json:"subject_id"`
	Action            string     `bun:",notnull" json:"action"`
	Reason            string     `bun:",notnull" json:"reason"`
	Source            string     `bun:",notnull,default:'manual'" json:"source"`
	GuardrailOverride bool       `bun:",notnull,default:false" json:"guardrail_override,omitempty"`
	PolicyID          string     `bun:",notnull,default:''" json:"policy_id,omitempty"`
	PolicyVersionID   string     `bun:",notnull,default:''" json:"policy_version_id,omitempty"`
	StartsAt          time.Time  `bun:",notnull,default:now()" json:"starts_at"`
	ExpiresAt         time.Time  `bun:",notnull" json:"expires_at"`
	Status            string     `bun:",notnull,default:'active'" json:"status"`
	CreatedBy         string     `bun:",notnull,default:''" json:"created_by,omitempty"`
	RevokedBy         string     `bun:",notnull,default:''" json:"revoked_by,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokedReason     string     `bun:",notnull,default:''" json:"revoked_reason,omitempty"`
	CreatedAt         time.Time  `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt         time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
}

// RiskGuardrail controls safe preconditions for risk restrictions. It is
// scoped like a risk policy and is additive to, never a replacement for,
// license lifecycle state or hard IP/seat constraints.
type RiskGuardrail struct {
	bun.BaseModel `bun:"table:risk_guardrails"`

	ScopeType                   string    `bun:",pk" json:"scope_type"`
	ScopeID                     string    `bun:",pk,default:''" json:"scope_id"`
	ProtectInactive             bool      `bun:",notnull,default:true" json:"protect_inactive"`
	NewLicenseProtectionMinutes int       `bun:",notnull,default:0" json:"new_license_protection_minutes"`
	MaxAutoDurationMinutes      int       `bun:",notnull,default:10080" json:"max_auto_duration_minutes"`
	AllowManualOverride         bool      `bun:",notnull,default:true" json:"allow_manual_override"`
	UpdatedBy                   string    `bun:",notnull,default:''" json:"updated_by,omitempty"`
	CreatedAt                   time.Time `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt                   time.Time `bun:",nullzero,default:now()" json:"updated_at"`
}

// RiskEscalationState is reconstructible runtime state for a progressive
// response ladder. It never replaces license lifecycle state.
type RiskEscalationState struct {
	bun.BaseModel `bun:"table:risk_escalation_states"`

	SubjectType         string     `bun:",pk" json:"subject_type"`
	SubjectID           string     `bun:",pk" json:"subject_id"`
	RuleKey             string     `bun:",pk" json:"rule_key"`
	Operation           string     `bun:",pk" json:"operation"`
	PolicyID            string     `bun:",notnull,default:''" json:"policy_id,omitempty"`
	PolicyVersionID     string     `bun:",notnull,default:''" json:"policy_version_id,omitempty"`
	Tier                int        `bun:",notnull,default:1" json:"tier"`
	ViolationCount      int64      `bun:",notnull,default:1" json:"violation_count"`
	WindowStartedAt     time.Time  `bun:",notnull" json:"window_started_at"`
	LastTriggeredAt     time.Time  `bun:",notnull" json:"last_triggered_at"`
	ResetAt             time.Time  `bun:",notnull" json:"reset_at"`
	LastDecision        string     `bun:",notnull,default:'observe'" json:"last_decision"`
	LastAction          string     `bun:",notnull,default:'observe'" json:"last_action"`
	ActiveRestrictionID string     `bun:",notnull,default:''" json:"active_restriction_id,omitempty"`
	ActiveUntil         *time.Time `json:"active_until,omitempty"`
	UpdatedAt           time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
}

// RiskEscalationTransition is one auditable tier/decision transition.
// It is retained for reporting and never drives enforcement.
type RiskEscalationTransition struct {
	bun.BaseModel `bun:"table:risk_escalation_transitions"`

	ID               string    `bun:",pk" json:"id"`
	SubjectType      string    `bun:",notnull" json:"subject_type"`
	SubjectID        string    `bun:",notnull" json:"subject_id"`
	RuleKey          string    `bun:",notnull" json:"rule_key"`
	Operation        string    `bun:",notnull,default:''" json:"operation"`
	FromTier         int       `bun:",notnull" json:"from_tier"`
	ToTier           int       `bun:",notnull" json:"to_tier"`
	ViolationCount   int64     `bun:",notnull" json:"violation_count"`
	Decision         string    `bun:",notnull" json:"decision"`
	Action           string    `bun:",notnull,default:''" json:"action"`
	GuardrailApplied bool      `bun:",notnull,default:false" json:"guardrail_applied"`
	PolicyID         string    `bun:",notnull,default:''" json:"policy_id,omitempty"`
	PolicyVersionID  string    `bun:",notnull,default:''" json:"policy_version_id,omitempty"`
	Reason           string    `bun:",notnull,default:''" json:"reason,omitempty"`
	CreatedAt        time.Time `bun:",nullzero,default:now()" json:"created_at"`
}

// RiskSignal is one normalized observation used for windows and scoring.
type RiskSignal struct {
	bun.BaseModel `bun:"table:risk_signals"`

	ID           string         `bun:",pk" json:"id"`
	EventID      string         `bun:",notnull,default:''" json:"event_id,omitempty"`
	LicenseID    string         `bun:",notnull,default:''" json:"license_id,omitempty"`
	ProductID    string         `bun:",notnull,default:''" json:"product_id,omitempty"`
	ActivationID string         `bun:",notnull,default:''" json:"activation_id,omitempty"`
	DeviceSeatID string         `bun:",notnull,default:''" json:"device_seat_id,omitempty"`
	DeviceRef    string         `bun:",notnull,default:''" json:"device_ref,omitempty"`
	IPAddress    string         `bun:",notnull,default:''" json:"ip_address,omitempty"`
	SignalType   string         `bun:",notnull" json:"signal_type"`
	Category     string         `bun:",notnull" json:"category"`
	Value        *float64       `json:"value,omitempty"`
	Severity     string         `bun:",notnull,default:'info'" json:"severity"`
	ScoreDelta   int            `bun:",notnull,default:0" json:"score_delta"`
	Context      map[string]any `bun:"type:jsonb,default:'{}'" json:"context,omitempty"`
	DedupeKey    string         `bun:",notnull,default:''" json:"dedupe_key,omitempty"`
	OccurredAt   time.Time      `bun:",notnull,default:now()" json:"occurred_at"`
	ExpiresAt    *time.Time     `json:"expires_at,omitempty"`
	CreatedAt    time.Time      `bun:",nullzero,default:now()" json:"created_at"`
}

// RiskEvent is the admin-facing, deduplicated statement that a rule hit.
type RiskEvent struct {
	bun.BaseModel `bun:"table:risk_events"`

	ID              string         `bun:",pk" json:"id"`
	LicenseID       string         `bun:",notnull,default:''" json:"license_id,omitempty"`
	ProductID       string         `bun:",notnull,default:''" json:"product_id,omitempty"`
	ActivationID    string         `bun:",notnull,default:''" json:"activation_id,omitempty"`
	DeviceSeatID    string         `bun:",notnull,default:''" json:"device_seat_id,omitempty"`
	DeviceRef       string         `bun:",notnull,default:''" json:"device_ref,omitempty"`
	IPAddress       string         `bun:",notnull,default:''" json:"ip_address,omitempty"`
	PolicyID        string         `bun:",notnull,default:''" json:"policy_id,omitempty"`
	PolicyVersionID string         `bun:",notnull,default:''" json:"policy_version_id,omitempty"`
	RuleKey         string         `bun:",notnull" json:"rule_key"`
	Category        string         `bun:",notnull" json:"category"`
	Severity        string         `bun:",notnull" json:"severity"`
	Status          string         `bun:",notnull,default:'open'" json:"status"`
	Decision        string         `bun:",notnull" json:"decision"`
	ScoreDelta      int            `bun:",notnull,default:0" json:"score_delta"`
	ReasonCode      string         `bun:",notnull" json:"reason_code"`
	InternalReason  string         `bun:",notnull,default:''" json:"internal_reason,omitempty"`
	Context         map[string]any `bun:"type:jsonb,default:'{}'" json:"context"`
	DedupeKey       string         `bun:",notnull" json:"dedupe_key"`
	Occurrences     int            `bun:",notnull,default:1" json:"occurrences"`
	FirstSeenAt     time.Time      `bun:",notnull,default:now()" json:"first_seen_at"`
	LastSeenAt      time.Time      `bun:",notnull,default:now()" json:"last_seen_at"`
	AcknowledgedBy  string         `bun:",notnull,default:''" json:"acknowledged_by,omitempty"`
	AcknowledgedAt  *time.Time     `json:"acknowledged_at,omitempty"`
	ResolvedBy      string         `bun:",notnull,default:''" json:"resolved_by,omitempty"`
	ResolvedAt      *time.Time     `json:"resolved_at,omitempty"`
	ResolutionNote  string         `bun:",notnull,default:''" json:"resolution_note,omitempty"`
	CreatedAt       time.Time      `bun:",nullzero,default:now()" json:"created_at"`
	UpdatedAt       time.Time      `bun:",nullzero,default:now()" json:"updated_at"`
	// Redacted is set only on API responses for roles without raw
	// evidence access; it is never persisted.
	Redacted bool `bun:"-" json:"redacted,omitempty"`
}

// RiskCase groups related events for investigation.
type RiskCase struct {
	bun.BaseModel `bun:"table:risk_cases"`

	ID             string     `bun:",pk" json:"id"`
	ProductID      string     `bun:",notnull,default:''" json:"product_id,omitempty"`
	SubjectType    string     `bun:",notnull" json:"subject_type"`
	SubjectID      string     `bun:",notnull" json:"subject_id"`
	Title          string     `bun:",notnull" json:"title"`
	Severity       string     `bun:",notnull,default:'medium'" json:"severity"`
	Status         string     `bun:",notnull,default:'open'" json:"status"`
	AssigneeUserID string     `bun:",notnull,default:''" json:"assignee_user_id,omitempty"`
	Summary        string     `bun:",notnull,default:''" json:"summary"`
	Resolution     string     `bun:",notnull,default:''" json:"resolution"`
	OpenedAt       time.Time  `bun:",nullzero,default:now()" json:"opened_at"`
	UpdatedAt      time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	EventCount     int        `bun:"-" json:"event_count,omitempty"`
}

type RiskCaseEvent struct {
	bun.BaseModel `bun:"table:risk_case_events"`

	CaseID   string    `bun:",pk" json:"case_id"`
	EventID  string    `bun:",pk" json:"event_id"`
	LinkedAt time.Time `bun:",nullzero,default:now()" json:"linked_at"`
}

type RiskCaseNote struct {
	bun.BaseModel `bun:"table:risk_case_notes"`

	ID        string    `bun:",pk" json:"id"`
	CaseID    string    `bun:",notnull" json:"case_id"`
	AuthorID  string    `bun:",notnull,default:''" json:"author_id,omitempty"`
	Body      string    `bun:",notnull" json:"body"`
	CreatedAt time.Time `bun:",nullzero,default:now()" json:"created_at"`
}

// RiskDecision is a lightweight evaluation trace. Allow decisions are
// sampled; every non-allow decision is retained.
type RiskDecision struct {
	bun.BaseModel `bun:"table:risk_decisions"`

	ID              string    `bun:",pk" json:"id"`
	TraceID         string    `bun:",notnull" json:"trace_id"`
	LicenseID       string    `bun:",notnull,default:''" json:"license_id,omitempty"`
	ProductID       string    `bun:",notnull,default:''" json:"product_id,omitempty"`
	Operation       string    `bun:",notnull" json:"operation"`
	Decision        string    `bun:",notnull" json:"decision"`
	ReasonCode      string    `bun:",notnull" json:"reason_code"`
	PolicyVersionID string    `bun:",notnull,default:''" json:"policy_version_id,omitempty"`
	MatchedRuleKeys []string  `bun:",array" json:"matched_rule_keys"`
	ScoreBefore     int       `bun:",notnull" json:"score_before"`
	ScoreAfter      int       `bun:",notnull" json:"score_after"`
	IPAddress       string    `bun:",notnull,default:''" json:"ip_address,omitempty"`
	DeviceRef       string    `bun:",notnull,default:''" json:"device_ref,omitempty"`
	DurationMS      int       `bun:",notnull,default:0" json:"duration_ms"`
	Sampled         bool      `bun:",notnull,default:false" json:"sampled"`
	CreatedAt       time.Time `bun:",nullzero,default:now()" json:"created_at"`
}

// LicenseRiskState is a derived, lifecycle-independent summary. It is
// never used as a substitute for License.Status.
type LicenseRiskState struct {
	bun.BaseModel `bun:"table:license_risk_state"`

	LicenseID      string     `bun:",pk" json:"license_id"`
	RiskScore      int        `bun:",notnull,default:0" json:"risk_score"`
	RiskState      string     `bun:",notnull,default:'normal'" json:"risk_state"`
	OpenEvents     int        `bun:",notnull,default:0" json:"open_events"`
	OpenCases      int        `bun:",notnull,default:0" json:"open_cases"`
	LastRiskAt     *time.Time `json:"last_risk_at,omitempty"`
	ScoreUpdatedAt time.Time  `bun:",nullzero,default:now()" json:"score_updated_at"`
}

type RiskDeviceProfile struct {
	bun.BaseModel `bun:"table:risk_device_profiles"`

	ProductID    string         `bun:",pk" json:"product_id"`
	DeviceRef    string         `bun:",pk" json:"device_ref"`
	FirstSeenAt  time.Time      `bun:",notnull" json:"first_seen_at"`
	LastSeenAt   time.Time      `bun:",notnull" json:"last_seen_at"`
	FirstIP      string         `bun:",notnull,default:''" json:"first_ip,omitempty"`
	LastIP       string         `bun:",notnull,default:''" json:"last_ip,omitempty"`
	LicenseCount int            `bun:",notnull,default:0" json:"license_count"`
	SeatCount    int            `bun:",notnull,default:0" json:"seat_count"`
	RiskScore    int            `bun:",notnull,default:0" json:"risk_score"`
	RiskState    string         `bun:",notnull,default:'normal'" json:"risk_state"`
	Metadata     map[string]any `bun:"type:jsonb,default:'{}'" json:"metadata,omitempty"`
	UpdatedAt    time.Time      `bun:",nullzero,default:now()" json:"updated_at"`
}

type RiskIPProfile struct {
	bun.BaseModel `bun:"table:risk_ip_profiles"`

	IPAddress            string     `bun:",pk" json:"ip_address"`
	FirstSeenAt          time.Time  `bun:",notnull" json:"first_seen_at"`
	LastSeenAt           time.Time  `bun:",notnull" json:"last_seen_at"`
	LicenseCount         int        `bun:",notnull,default:0" json:"license_count"`
	DeviceCount          int        `bun:",notnull,default:0" json:"device_count"`
	RequestCount         int64      `bun:",notnull,default:0" json:"request_count"`
	BlockedCount         int64      `bun:",notnull,default:0" json:"blocked_count"`
	RiskScore            int        `bun:",notnull,default:0" json:"risk_score"`
	RiskState            string     `bun:",notnull,default:'normal'" json:"risk_state"`
	ASN                  string     `bun:",notnull,default:''" json:"asn,omitempty"`
	Organization         string     `bun:",notnull,default:''" json:"organization,omitempty"`
	CountryCode          string     `bun:",notnull,default:''" json:"country_code,omitempty"`
	Region               string     `bun:",notnull,default:''" json:"region,omitempty"`
	IsHosting            bool       `bun:",notnull,default:false" json:"is_hosting"`
	IsProxy              bool       `bun:",notnull,default:false" json:"is_proxy"`
	IsVPN                bool       `bun:",notnull,default:false" json:"is_vpn"`
	IsTor                bool       `bun:",notnull,default:false" json:"is_tor"`
	IsSharedNetwork      bool       `bun:",notnull,default:false" json:"is_shared_network"`
	IsTrustedEgress      bool       `bun:",notnull,default:false" json:"is_trusted_egress"`
	ClassificationSource string     `bun:",notnull,default:''" json:"classification_source,omitempty"`
	EnrichedAt           *time.Time `json:"enriched_at,omitempty"`
	EnrichmentExpiresAt  *time.Time `json:"enrichment_expires_at,omitempty"`
	Note                 string     `bun:",notnull,default:''" json:"note,omitempty"`
	UpdatedAt            time.Time  `bun:",nullzero,default:now()" json:"updated_at"`
}

type RiskMetricBucket struct {
	bun.BaseModel `bun:"table:risk_metric_buckets"`

	BucketStart time.Time `bun:",pk" json:"bucket_start"`
	ScopeType   string    `bun:",pk" json:"scope_type"`
	ScopeID     string    `bun:",pk" json:"scope_id"`
	Metric      string    `bun:",pk" json:"metric"`
	Value       int64     `bun:",notnull,default:0" json:"value"`
	UpdatedAt   time.Time `bun:",nullzero,default:now()" json:"updated_at"`
}

type RiskDeviceLicense struct {
	bun.BaseModel `bun:"table:risk_device_licenses"`

	ProductID   string    `bun:",pk" json:"product_id"`
	DeviceRef   string    `bun:",pk" json:"device_ref"`
	LicenseID   string    `bun:",pk" json:"license_id"`
	FirstSeenAt time.Time `bun:",notnull" json:"first_seen_at"`
	LastSeenAt  time.Time `bun:",notnull" json:"last_seen_at"`
}
