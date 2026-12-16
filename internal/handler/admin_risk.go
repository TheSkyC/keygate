package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	maxRiskReasonRunes = 500
	maxRiskNoteRunes   = 4000
	maxRiskTitleRunes  = 200
	maxRiskSummary     = 4000
	maxRiskRuleKey     = 80
)

// AdminRiskHandler exposes the admin-only IP / device risk center.
// It intentionally has no portal-facing methods: risk scores, rule
// names and internal evidence never leave this handler.
type AdminRiskHandler struct {
	Store     *store.Store
	Risk      *service.RiskService
	Emergency *service.EmergencyService
}

func riskText(value string, maxRunes int) (string, bool) {
	value = strings.TrimSpace(value)
	return value, utf8.RuneCountInString(value) <= maxRunes
}

func validRiskEventStatus(status string) bool {
	switch status {
	case "", "all", "open", "acknowledged", "resolved", "dismissed":
		return true
	default:
		return false
	}
}

func validRiskDecision(decision string) bool {
	switch decision {
	case "", risk.DecisionObserve, risk.DecisionNotify, risk.DecisionThrottle,
		risk.DecisionRequireReview, risk.DecisionBlock, risk.DecisionRestrict:
		return true
	default:
		return false
	}
}

func validRiskCaseStatus(status string) bool {
	return status == "open" || status == "investigating" || status == "closed"
}

func validRiskCaseSubject(subject string) bool {
	return subject == risk.SubjectLicense || subject == risk.SubjectIP || subject == risk.SubjectDevice
}

func validRiskRestrictionAction(action string) bool {
	switch action {
	case "throttle", "require_review", "block_activation", "block_seat_claim",
		"block_verify", "block_download":
		return true
	default:
		return false
	}
}

func parseRiskQueryTime(c *gin.Context, name string) (*time.Time, bool) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		response.BadRequest(c, name+" must be an RFC3339 timestamp")
		return nil, false
	}
	t = t.UTC()
	return &t, true
}

// riskRequestHasEvidenceAccess mirrors the route capability check for
// response-shaping decisions. Raw IPs, device references and evidence
// context are omitted unless the caller carries evidence permission.
func riskRequestHasEvidenceAccess(c *gin.Context) bool {
	switch c.GetString("auth_type") {
	case "api_key":
		v, _ := c.Get("api_key")
		ak, _ := v.(*model.APIKey)
		return ak.HasScope(model.ScopeRiskEvidenceRead)
	case "session":
		if c.GetBool("is_system_admin") {
			return true
		}
		role := c.GetString("admin_role")
		return role == model.AdminRoleRiskAnalyst ||
			role == model.AdminRoleRiskOperator
	default:
		return false
	}
}

// riskRequestCanDispose separates event triage from time-bounded
// disposition. Analysts may triage events and cases but only an
// operator (or a system admin / API key with risk:write) may create
// or revoke restrictions.
func riskRequestCanDispose(c *gin.Context) bool {
	switch c.GetString("auth_type") {
	case "api_key":
		v, _ := c.Get("api_key")
		ak, _ := v.(*model.APIKey)
		return ak.HasScope(model.ScopeRiskWrite)
	case "session":
		if c.GetBool("is_system_admin") {
			return true
		}
		return c.GetString("admin_role") == model.AdminRoleRiskOperator
	default:
		return false
	}
}

func riskRequestCanExport(c *gin.Context) bool {
	switch c.GetString("auth_type") {
	case "api_key":
		v, _ := c.Get("api_key")
		ak, _ := v.(*model.APIKey)
		return ak.HasScope(model.ScopeRiskExport)
	case "session":
		return c.GetBool("is_system_admin")
	default:
		return false
	}
}

func redactedRiskEvent(ev *model.RiskEvent) *model.RiskEvent {
	if ev == nil {
		return nil
	}
	out := *ev
	out.LicenseID = ""
	out.ActivationID = ""
	out.DeviceSeatID = ""
	out.DeviceRef = ""
	out.IPAddress = ""
	out.InternalReason = ""
	out.Context = map[string]any{}
	out.DedupeKey = ""
	out.ResolutionNote = ""
	out.Redacted = true
	return &out
}

func (h *AdminRiskHandler) riskEventResponse(c *gin.Context, ev *model.RiskEvent) *model.RiskEvent {
	if ev == nil {
		return nil
	}
	if riskRequestHasEvidenceAccess(c) {
		return ev
	}
	return redactedRiskEvent(ev)
}

// requireRiskDisposition enforces the handler half of the role matrix in
// addition to route-level scope middleware.
func (h *AdminRiskHandler) requireRiskDisposition(c *gin.Context) bool {
	if riskRequestCanDispose(c) {
		return true
	}
	response.Err(c, http.StatusForbidden, "FORBIDDEN", "risk disposition permission required")
	return false
}

func (h *AdminRiskHandler) checkLicenseScope(c *gin.Context, licenseID string) bool {
	pid, err := h.Store.GetLicenseProductID(c.Request.Context(), licenseID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return false
		}
		response.Internal(c, err)
		return false
	}
	return requireKeyProductScope(c, pid)
}

func (h *AdminRiskHandler) dispatchRiskEvent(c *gin.Context, event, productID string, data map[string]any) {
	if h.Risk == nil || productID == "" {
		return
	}
	h.Risk.DispatchAdminEvent(c.Request.Context(), event, productID, data)
}

func (h *AdminRiskHandler) auditRisk(c *gin.Context, productID, entity, entityID, action string, changes map[string]any) {
	h.Store.Audit(c.Request.Context(), &model.AuditLog{
		Entity: entity, EntityID: entityID, Action: action,
		ActorType: "admin", ActorID: adminID(c), IPAddress: c.ClientIP(),
		ProductID: productID, Changes: changes,
	})
}

// Overview returns the product-scoped risk dashboard aggregate.
func (h *AdminRiskHandler) Overview(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	out, err := h.Store.RiskOverview(c.Request.Context(), productID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	if !riskRequestHasEvidenceAccess(c) {
		// Low-privilege viewers get aggregate counts and rule trends,
		// not customer identifiers or raw network evidence.
		out.TopLicenses = out.TopLicenses[:0]
		out.TopIPs = out.TopIPs[:0]
		for i, ev := range out.RecentEvents {
			out.RecentEvents[i] = redactedRiskEvent(ev)
		}
	}
	response.OK(c, out)
}

// RuleCatalog returns the allowlisted policy vocabulary to the admin UI.
func (h *AdminRiskHandler) RuleCatalog(c *gin.Context) {
	response.OK(c, gin.H{
		"rules":      risk.Catalog(),
		"windows":    []string{"5m", "15m", "1h", "24h", "7d"},
		"operators":  []string{"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in"},
		"severities": []string{risk.SeverityInfo, risk.SeverityLow, risk.SeverityMedium, risk.SeverityHigh, risk.SeverityCritical},
		"modes":      []string{risk.ModeObserve, risk.ModeAlert, risk.ModeEnforce},
		"actions": []string{
			risk.ActionObserve, risk.ActionNotify, risk.ActionThrottle,
			risk.ActionRequireReview, risk.ActionBlockActivation,
			risk.ActionBlockSeatClaim, risk.ActionBlockVerify,
			risk.ActionBlockDownload, risk.ActionCreateEvent,
		},
	})
}

// ListRiskEvents lists deduplicated admin evidence with product scoping.
func (h *AdminRiskHandler) ListEvents(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if !validRiskEventStatus(status) {
		response.BadRequest(c, "invalid risk event status")
		return
	}
	severity := strings.TrimSpace(c.Query("severity"))
	if severity != "" && !risk.IsValidSeverity(severity) {
		response.BadRequest(c, "invalid risk severity")
		return
	}
	decision := strings.TrimSpace(c.Query("decision"))
	if !validRiskDecision(decision) {
		response.BadRequest(c, "invalid risk decision")
		return
	}
	ruleKey := strings.TrimSpace(c.Query("rule_key"))
	if ruleKey != "" {
		if len(ruleKey) > maxRiskRuleKey {
			response.BadRequest(c, "rule_key is too long")
			return
		}
		if _, found := risk.LookupRule(ruleKey); !found {
			response.BadRequest(c, "unknown rule_key")
			return
		}
	}
	if !riskRequestHasEvidenceAccess(c) &&
		(strings.TrimSpace(c.Query("ip")) != "" ||
			strings.TrimSpace(c.Query("device_ref")) != "" ||
			strings.TrimSpace(c.Query("license_id")) != "") {
		response.Err(c, http.StatusForbidden, "FORBIDDEN", "risk evidence permission required")
		return
	}
	from, ok := parseRiskQueryTime(c, "from")
	if !ok {
		return
	}
	to, ok := parseRiskQueryTime(c, "to")
	if !ok {
		return
	}
	if from != nil && to != nil && !from.Before(*to) {
		response.BadRequest(c, "from must be before to")
		return
	}
	page := listPage(c)
	sort, ok := listSort(c, map[string]sortCol{
		"last_seen_at":  {Expr: "risk_event.last_seen_at", Desc: true},
		"first_seen_at": {Expr: "risk_event.first_seen_at", Desc: true},
		"created_at":    {Expr: "risk_event.created_at", Desc: true},
		"occurrences":   {Expr: "risk_event.occurrences", Desc: true},
		"score_delta":   {Expr: "risk_event.score_delta", Desc: true},
		"severity":      {Expr: "CASE risk_event.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END", Desc: true},
		"status":        {Expr: "risk_event.status", Desc: false},
		"rule_key":      {Expr: "risk_event.rule_key", Desc: false},
	}, "last_seen_at")
	if !ok {
		return
	}
	events, total, err := h.Store.ListRiskEvents(c.Request.Context(), store.RiskEventFilter{
		Status: status, Severity: severity, Decision: decision, RuleKey: ruleKey,
		LicenseID: strings.TrimSpace(c.Query("license_id")), IPAddress: strings.TrimSpace(c.Query("ip")),
		ProductID: productID, DeviceRef: strings.TrimSpace(c.Query("device_ref")),
		From: from, To: to, Sort: sort, Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	if !riskRequestHasEvidenceAccess(c) {
		for i, ev := range events {
			events[i] = redactedRiskEvent(ev)
		}
	}
	listOK(c, "events", events, total, page)
}

func (h *AdminRiskHandler) eventScoped(c *gin.Context, id string) (*model.RiskEvent, bool) {
	ev, err := h.Store.FindRiskEvent(c.Request.Context(), id)
	if errors.Is(err, store.ErrRiskEventNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_EVENT_NOT_FOUND", "risk event not found")
		return nil, false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, false
	}
	if !requireKeyProductScope(c, ev.ProductID) {
		return nil, false
	}
	return ev, true
}

// GetEvent returns one event with the admin-only evidence context.
func (h *AdminRiskHandler) GetEvent(c *gin.Context) {
	ev, ok := h.eventScoped(c, c.Param("id"))
	if !ok {
		return
	}
	response.OK(c, h.riskEventResponse(c, ev))
}

func (h *AdminRiskHandler) transitionEvent(c *gin.Context, action string) {
	ev, ok := h.eventScoped(c, c.Param("id"))
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
		Note   string `json:"note"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid request body")
			return
		}
	}
	reason, ok := riskText(req.Reason, maxRiskReasonRunes)
	if !ok {
		response.BadRequest(c, "reason must be at most 500 characters")
		return
	}
	note, ok := riskText(req.Note, maxRiskNoteRunes)
	if !ok {
		response.BadRequest(c, "note must be at most 4000 characters")
		return
	}
	if action == "resolve" || action == "dismiss" {
		if reason == "" {
			response.BadRequest(c, "reason is required for this action")
			return
		}
		if note == "" {
			note = reason
		}
	}
	updated, err := h.Store.TransitionRiskEvent(c.Request.Context(), ev.ID, action, adminID(c), note)
	if errors.Is(err, store.ErrRiskEventNotFound) {
		response.Err(c, http.StatusNotFound, "RISK_EVENT_NOT_FOUND", "risk event not found")
		return
	}
	if errors.Is(err, store.ErrRiskEventState) {
		response.Err(c, http.StatusConflict, "RISK_EVENT_STATE", "risk event cannot make that transition")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	actionName := map[string]string{"ack": "acknowledged", "resolve": "resolved", "dismiss": "dismissed"}[action]
	h.auditRisk(c, updated.ProductID, "risk_event", updated.ID, "risk_event_"+actionName, map[string]any{
		"from_status": ev.Status, "to_status": updated.Status, "reason": reason,
	})
	if eventName := map[string]string{
		"ack": model.EventRiskEventAcknowledged, "resolve": model.EventRiskEventResolved,
	}[action]; eventName != "" {
		h.dispatchRiskEvent(c, eventName, updated.ProductID, map[string]any{
			"event_id": updated.ID, "license_id": updated.LicenseID, "rule_key": updated.RuleKey,
			"severity": updated.Severity, "decision": updated.Decision, "status": updated.Status,
		})
	}
	response.OK(c, h.riskEventResponse(c, updated))
}

func (h *AdminRiskHandler) AckEvent(c *gin.Context)     { h.transitionEvent(c, "ack") }
func (h *AdminRiskHandler) ResolveEvent(c *gin.Context) { h.transitionEvent(c, "resolve") }
func (h *AdminRiskHandler) DismissEvent(c *gin.Context) { h.transitionEvent(c, "dismiss") }

// ListCases lists investigation cases, product-scoped for bound keys.
func (h *AdminRiskHandler) ListCases(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	if status != "" && status != "all" && !validRiskCaseStatus(status) {
		response.BadRequest(c, "invalid risk case status")
		return
	}
	severity := strings.TrimSpace(c.Query("severity"))
	if severity != "" && !risk.IsValidSeverity(severity) {
		response.BadRequest(c, "invalid risk severity")
		return
	}
	subjectType := strings.TrimSpace(c.Query("subject_type"))
	if subjectType != "" && !validRiskCaseSubject(subjectType) {
		response.BadRequest(c, "invalid risk case subject_type")
		return
	}
	page := listPage(c)
	sort, ok := listSort(c, map[string]sortCol{
		"updated_at": {Expr: "risk_case.updated_at", Desc: true},
		"opened_at":  {Expr: "risk_case.opened_at", Desc: true},
		"severity":   {Expr: "CASE risk_case.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END", Desc: true},
		"status":     {Expr: "risk_case.status", Desc: false},
		"title":      {Expr: "risk_case.title", Desc: false},
	}, "updated_at")
	if !ok {
		return
	}
	cases, total, err := h.Store.ListRiskCases(c.Request.Context(), store.RiskCaseFilter{
		Status: status, Severity: severity, SubjectType: subjectType,
		SubjectID: strings.TrimSpace(c.Query("subject_id")), ProductID: productID,
		Sort: sort, Offset: page.Offset, Limit: page.Limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	listOK(c, "cases", cases, total, page)
}

func (h *AdminRiskHandler) CreateCase(c *gin.Context) {
	var req struct {
		ProductID   string   `json:"product_id"`
		SubjectType string   `json:"subject_type"`
		SubjectID   string   `json:"subject_id"`
		Title       string   `json:"title"`
		Severity    string   `json:"severity"`
		Summary     string   `json:"summary"`
		EventIDs    []string `json:"event_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	req.SubjectType = strings.TrimSpace(req.SubjectType)
	req.SubjectID = strings.TrimSpace(req.SubjectID)
	if !validRiskCaseSubject(req.SubjectType) {
		response.BadRequest(c, "subject_type must be license, ip, or device")
		return
	}
	if req.SubjectID == "" || len(req.SubjectID) > 256 {
		response.BadRequest(c, "subject_id is required")
		return
	}
	title, ok := riskText(req.Title, maxRiskTitleRunes)
	if !ok || title == "" {
		response.BadRequest(c, "title is required and must be at most 200 characters")
		return
	}
	summary, ok := riskText(req.Summary, maxRiskSummary)
	if !ok {
		response.BadRequest(c, "summary must be at most 4000 characters")
		return
	}
	if req.Severity == "" {
		req.Severity = risk.SeverityMedium
	}
	if !risk.IsValidSeverity(req.Severity) {
		response.BadRequest(c, "invalid risk severity")
		return
	}
	if len(req.EventIDs) > 100 {
		response.BadRequest(c, "at most 100 event_ids are allowed")
		return
	}

	productID, ok := keyProductFilter(c, strings.TrimSpace(req.ProductID))
	if !ok {
		return
	}
	switch req.SubjectType {
	case risk.SubjectLicense:
		pid, err := h.Store.GetLicenseProductID(c.Request.Context(), req.SubjectID)
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		if err != nil {
			response.Internal(c, err)
			return
		}
		if !requireKeyProductScope(c, pid) {
			return
		}
		if productID != "" && productID != pid {
			response.BadRequest(c, "product_id does not match the license")
			return
		}
		productID = pid
	case risk.SubjectDevice:
		if prefix, ref, found := strings.Cut(req.SubjectID, ":"); found {
			if prefix == "" || ref == "" {
				response.BadRequest(c, "device subject_id must be product_id:device_ref")
				return
			}
			if productID != "" && productID != prefix {
				response.BadRequest(c, "product_id does not match the device subject")
				return
			}
			productID = prefix
			if !requireKeyProductScope(c, productID) {
				return
			}
		} else if productID == "" {
			response.BadRequest(c, "product_id is required for device cases")
			return
		}
	case risk.SubjectIP:
		// An IP case can be scoped to a product or global. A bound API
		// key is narrowed by keyProductFilter above.
	}
	if productID != "" && !requireKeyProductScope(c, productID) {
		return
	}

	caseRecord := &model.RiskCase{
		ProductID: productID, SubjectType: req.SubjectType, SubjectID: req.SubjectID,
		Title: title, Severity: req.Severity, Status: "open", Summary: summary,
	}
	eventIDs := make([]string, 0, len(req.EventIDs))
	for _, eventID := range req.EventIDs {
		eventID = strings.TrimSpace(eventID)
		if eventID == "" {
			continue
		}
		ev, err := h.Store.FindRiskEvent(c.Request.Context(), eventID)
		if errors.Is(err, store.ErrRiskEventNotFound) || errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "RISK_EVENT_NOT_FOUND", "risk event not found")
			return
		}
		if err != nil {
			response.Internal(c, err)
			return
		}
		if !requireKeyProductScope(c, ev.ProductID) {
			return
		}
		if productID == "" {
			productID = ev.ProductID
			caseRecord.ProductID = productID
		} else if ev.ProductID != "" && ev.ProductID != productID {
			response.BadRequest(c, "event product does not match the case")
			return
		}
		eventIDs = append(eventIDs, eventID)
	}
	if err := h.Store.CreateRiskCase(c.Request.Context(), caseRecord, eventIDs); err != nil {
		if errors.Is(err, store.ErrRiskEventNotFound) {
			response.Err(c, http.StatusNotFound, "RISK_EVENT_NOT_FOUND", "risk event not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, caseRecord.ProductID, "risk_case", caseRecord.ID, "risk_case_created", map[string]any{
		"subject_type": caseRecord.SubjectType, "subject_id": caseRecord.SubjectID,
		"severity": caseRecord.Severity, "event_count": len(eventIDs),
	})
	h.dispatchRiskEvent(c, model.EventRiskCaseOpened, caseRecord.ProductID, map[string]any{
		"case_id": caseRecord.ID, "subject_type": caseRecord.SubjectType,
		"severity": caseRecord.Severity, "status": caseRecord.Status, "event_count": len(eventIDs),
	})
	response.Created(c, caseRecord)
}

func (h *AdminRiskHandler) caseScoped(c *gin.Context, id string) (*model.RiskCase, bool) {
	cs, err := h.Store.FindRiskCase(c.Request.Context(), id)
	if errors.Is(err, store.ErrRiskCaseNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_CASE_NOT_FOUND", "risk case not found")
		return nil, false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, false
	}
	if !requireKeyProductScope(c, cs.ProductID) {
		return nil, false
	}
	return cs, true
}

func (h *AdminRiskHandler) GetCase(c *gin.Context) {
	cs, ok := h.caseScoped(c, c.Param("id"))
	if !ok {
		return
	}
	ctx := c.Request.Context()
	events, err := h.Store.ListRiskCaseEvents(ctx, cs.ID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	notes, err := h.Store.ListRiskCaseNotes(ctx, cs.ID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"case": cs, "events": response.Array(events), "notes": response.Array(notes),
	})
}

func (h *AdminRiskHandler) UpdateCase(c *gin.Context) {
	cs, ok := h.caseScoped(c, c.Param("id"))
	if !ok {
		return
	}
	var req struct {
		Title          *string `json:"title"`
		Severity       *string `json:"severity"`
		Status         *string `json:"status"`
		AssigneeUserID *string `json:"assignee_user_id"`
		Summary        *string `json:"summary"`
		Resolution     *string `json:"resolution"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	update := store.RiskCaseUpdate{}
	changes := map[string]any{}
	if req.Title != nil {
		title, ok := riskText(*req.Title, maxRiskTitleRunes)
		if !ok || title == "" {
			response.BadRequest(c, "title must be 1–200 characters")
			return
		}
		update.Title = &title
		changes["title"] = map[string]any{"from": cs.Title, "to": title}
	}
	if req.Severity != nil {
		severity := strings.TrimSpace(*req.Severity)
		if !risk.IsValidSeverity(severity) {
			response.BadRequest(c, "invalid risk severity")
			return
		}
		update.Severity = &severity
		changes["severity"] = map[string]any{"from": cs.Severity, "to": severity}
	}
	if req.Status != nil {
		status := strings.TrimSpace(*req.Status)
		if !validRiskCaseStatus(status) {
			response.BadRequest(c, "status must be open, investigating, or closed")
			return
		}
		update.Status = &status
		changes["status"] = map[string]any{"from": cs.Status, "to": status}
	}
	if req.AssigneeUserID != nil {
		assignee, ok := riskText(*req.AssigneeUserID, 128)
		if !ok {
			response.BadRequest(c, "assignee_user_id must be at most 128 characters")
			return
		}
		update.AssigneeUserID = &assignee
		changes["assignee_user_id"] = map[string]any{"from": cs.AssigneeUserID, "to": assignee}
	}
	if req.Summary != nil {
		summary, ok := riskText(*req.Summary, maxRiskSummary)
		if !ok {
			response.BadRequest(c, "summary must be at most 4000 characters")
			return
		}
		update.Summary = &summary
		changes["summary_changed"] = true
	}
	if req.Resolution != nil {
		resolution, ok := riskText(*req.Resolution, maxRiskSummary)
		if !ok {
			response.BadRequest(c, "resolution must be at most 4000 characters")
			return
		}
		update.Resolution = &resolution
		changes["resolution_changed"] = true
	}
	if req.Status != nil && *req.Status == "closed" {
		resolution := cs.Resolution
		if update.Resolution != nil {
			resolution = *update.Resolution
		}
		if strings.TrimSpace(resolution) == "" {
			response.BadRequest(c, "resolution is required when closing a case")
			return
		}
	}
	if len(changes) == 0 {
		response.BadRequest(c, "at least one case field is required")
		return
	}
	updated, err := h.Store.UpdateRiskCase(c.Request.Context(), cs.ID, update)
	if errors.Is(err, store.ErrRiskCaseNotFound) {
		response.Err(c, http.StatusNotFound, "RISK_CASE_NOT_FOUND", "risk case not found")
		return
	}
	if err != nil {
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, updated.ProductID, "risk_case", updated.ID, "risk_case_updated", changes)
	if cs.Status != "closed" && updated.Status == "closed" {
		h.dispatchRiskEvent(c, model.EventRiskCaseClosed, updated.ProductID, map[string]any{
			"case_id": updated.ID, "subject_type": updated.SubjectType,
			"severity": updated.Severity, "status": updated.Status,
		})
	}
	response.OK(c, updated)
}

func (h *AdminRiskHandler) AddCaseNote(c *gin.Context) {
	cs, ok := h.caseScoped(c, c.Param("id"))
	if !ok {
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	body, ok := riskText(req.Body, maxRiskNoteRunes)
	if !ok || body == "" {
		response.BadRequest(c, "body is required and must be at most 4000 characters")
		return
	}
	note := &model.RiskCaseNote{CaseID: cs.ID, AuthorID: adminID(c), Body: body}
	if err := h.Store.AddRiskCaseNote(c.Request.Context(), note); err != nil {
		response.Internal(c, err)
		return
	}
	h.auditRisk(c, cs.ProductID, "risk_case", cs.ID, "risk_case_note_added", map[string]any{
		"note_id": note.ID,
	})
	response.Created(c, note)
}

// GetLicenseRisk returns the derived state and active restrictions for
// one license. The license lifecycle status remains separate.
func (h *AdminRiskHandler) GetLicenseRisk(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	if _, err := h.Store.FindLicenseByID(c.Request.Context(), licenseID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		response.Internal(c, err)
		return
	}
	state, err := h.Store.ListLicenseRiskState(c.Request.Context(), licenseID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	restrictions, total, err := h.Store.ListRiskRestrictions(c.Request.Context(), store.RiskRestrictionFilter{
		SubjectType: risk.SubjectLicense, SubjectID: licenseID, Status: "active", Limit: 200,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	events, eventTotal, err := h.Store.ListRiskEvents(c.Request.Context(), store.RiskEventFilter{
		LicenseID: licenseID, Limit: 20,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"state": state, "restrictions": response.Array(restrictions),
		"restriction_total": total, "events": response.Array(events), "event_total": eventTotal,
	})
}

func (h *AdminRiskHandler) GetLicenseRiskTimeline(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	if _, err := h.Store.FindLicenseByID(c.Request.Context(), licenseID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		response.Internal(c, err)
		return
	}
	limit := queryInt(c, "limit", 100)
	if limit < 1 {
		limit = 100
	}
	if limit > 200 {
		limit = 200
	}
	events, err := h.Store.ListLicenseRiskTimeline(c.Request.Context(), licenseID, limit)
	if err != nil {
		response.Internal(c, err)
		return
	}
	signals, _, err := h.Store.ListRiskSignals(c.Request.Context(), store.RiskSignalFilter{
		LicenseID: licenseID, Limit: limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	restrictions, _, err := h.Store.ListRiskRestrictions(c.Request.Context(), store.RiskRestrictionFilter{
		SubjectType: risk.SubjectLicense, SubjectID: licenseID, Status: "all", Limit: limit,
	})
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{
		"events": response.Array(events), "signals": response.Array(signals),
		"restrictions": response.Array(restrictions),
	})
}

func (h *AdminRiskHandler) RecheckLicenseRisk(c *gin.Context) {
	licenseID := c.Param("id")
	if !h.checkLicenseScope(c, licenseID) {
		return
	}
	if _, err := h.Store.FindLicenseByID(c.Request.Context(), licenseID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "LICENSE_NOT_FOUND", "license not found")
			return
		}
		response.Internal(c, err)
		return
	}
	if h.Risk == nil {
		writeAppErr(c, apperr.Internal(errors.New("risk service is not configured")))
		return
	}
	state, err := h.Risk.RecheckLicense(c.Request.Context(), licenseID)
	if err != nil {
		writeAppErr(c, err)
		return
	}
	h.auditRisk(c, "", "license", licenseID, "risk_rechecked", map[string]any{
		"risk_score": state.RiskScore, "risk_state": state.RiskState,
	})
	response.OK(c, state)
}
