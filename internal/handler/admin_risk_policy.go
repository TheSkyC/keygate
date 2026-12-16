package handler

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/tabloy/keygate/internal/ippolicy"
	"github.com/tabloy/keygate/internal/model"
	"github.com/tabloy/keygate/internal/risk"
	"github.com/tabloy/keygate/internal/service"
	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/response"
)

const (
	maxRiskPolicyNameRunes = 120
	maxRiskPolicyTextRunes = 1000
	maxRiskLabelNoteRunes  = 500
)

func (h *AdminRiskHandler) markPolicyCacheStale(c *gin.Context) {
	if h.Risk == nil {
		return
	}
	if err := h.Risk.RefreshCache(c.Request.Context()); err != nil {
		slog.Warn("risk policy cache refresh failed after admin write", "error", err)
	}
}

func riskPolicyRuleKeys(rules []risk.Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.RuleKey)
	}
	return out
}

func (h *AdminRiskHandler) riskScopeProduct(c *gin.Context, scopeType, scopeID string) (string, bool) {
	if !risk.IsValidScope(scopeType, scopeID) {
		response.BadRequest(c, "invalid risk scope")
		return "", false
	}
	productID, err := h.Store.RiskPolicyProductID(c.Request.Context(), scopeType, scopeID)
	if errors.Is(err, sql.ErrNoRows) {
		response.BadRequest(c, "risk scope target does not exist")
		return "", false
	}
	if err != nil {
		response.Internal(c, err)
		return "", false
	}
	if !requireKeyProductScope(c, productID) {
		return "", false
	}
	return productID, true
}

func (h *AdminRiskHandler) policyScoped(c *gin.Context, id string) (*model.RiskPolicy, string, bool) {
	p, err := h.Store.FindRiskPolicy(c.Request.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrRiskPolicyNotFound) {
		response.Err(c, http.StatusNotFound, "RISK_POLICY_NOT_FOUND", "risk policy not found")
		return nil, "", false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, "", false
	}
	productID, err := h.Store.RiskPolicyProductID(c.Request.Context(), p.ScopeType, p.ScopeID)
	if errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_SCOPE", "risk policy scope target does not exist")
		return nil, "", false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, "", false
	}
	if !requireKeyProductScope(c, productID) {
		return nil, "", false
	}
	return p, productID, true
}

func validateRiskPolicyText(name, description, note string) (string, string, string, bool) {
	name, nameOK := riskText(name, maxRiskPolicyNameRunes)
	description, descriptionOK := riskText(description, maxRiskPolicyTextRunes)
	note, noteOK := riskText(note, maxRiskPolicyTextRunes)
	return name, description, note, nameOK && name != "" && descriptionOK && noteOK
}

// ListPolicies lists the visible effective scope chain for the admin UI.
func (h *AdminRiskHandler) ListPolicies(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	sort, ok := listSort(c, map[string]sortCol{
		"updated_at": {Expr: "risk_policy.updated_at", Desc: true},
		"created_at": {Expr: "risk_policy.created_at", Desc: true},
		"name":       {Expr: "risk_policy.name", Desc: false},
		"priority":   {Expr: "risk_policy.priority", Desc: false},
		"enabled":    {Expr: "risk_policy.enabled", Desc: true},
	}, "updated_at")
	if !ok {
		return
	}
	policies, err := h.Store.ListRiskPoliciesSorted(c.Request.Context(), productID, sort)
	if err != nil {
		response.Internal(c, err)
		return
	}
	page := listPage(c)
	total := len(policies)
	start := min(page.Offset, total)
	end := min(start+page.Limit, total)
	listOK(c, "policies", policies[start:end], total, page, gin.H{"catalog": risk.Catalog()})
}

func (h *AdminRiskHandler) GetPolicy(c *gin.Context) {
	p, _, ok := h.policyScoped(c, c.Param("id"))
	if !ok {
		return
	}
	response.OK(c, p)
}

type riskPolicyCreateRequest struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	ScopeType   string      `json:"scope_type"`
	ScopeID     string      `json:"scope_id"`
	Enabled     bool        `json:"enabled"`
	Priority    int         `json:"priority"`
	Mode        string      `json:"mode"`
	Rules       []risk.Rule `json:"rules"`
	Note        string      `json:"note"`
}

func (h *AdminRiskHandler) persistRiskPolicy(c *gin.Context, req riskPolicyCreateRequest, templateID string) {
	var ok bool
	req.Name, req.Description, req.Note, ok = validateRiskPolicyText(req.Name, req.Description, req.Note)
	if !ok {
		response.BadRequest(c, "name is required (120 chars max); description and note are 1000 chars max")
		return
	}
	req.ScopeType = strings.TrimSpace(req.ScopeType)
	req.ScopeID = strings.TrimSpace(req.ScopeID)
	if req.Mode == "" {
		req.Mode = risk.ModeObserve
	}
	if !risk.IsValidMode(req.Mode) {
		response.BadRequest(c, "mode must be observe, alert, or enforce")
		return
	}
	if req.Priority < -1000 || req.Priority > 1000 {
		response.BadRequest(c, "priority must be between -1000 and 1000")
		return
	}
	rules, err := risk.NormalizeAndValidateRules(req.Rules)
	if err != nil {
		response.Err(c, http.StatusBadRequest, "INVALID_RISK_RULE", err.Error())
		return
	}
	productID, ok := h.riskScopeProduct(c, req.ScopeType, req.ScopeID)
	if !ok {
		return
	}
	p := &model.RiskPolicy{
		Name: req.Name, Description: req.Description, ScopeType: req.ScopeType,
		ScopeID: req.ScopeID, Enabled: req.Enabled, Priority: req.Priority,
		CreatedBy: adminID(c),
	}
	v := &model.RiskPolicyVersion{Mode: req.Mode, Rules: rules, Note: req.Note, CreatedBy: adminID(c)}
	if err := h.Store.CreateRiskPolicy(c.Request.Context(), p, v); err != nil {
		response.Internal(c, err)
		return
	}
	p.ActiveVersion = v
	h.markPolicyCacheStale(c)
	changes := map[string]any{
		"scope_type": p.ScopeType, "scope_id": p.ScopeID, "enabled": p.Enabled,
		"priority": p.Priority, "mode": v.Mode, "rule_keys": riskPolicyRuleKeys(v.Rules),
		"checksum": v.Checksum,
	}
	eventData := map[string]any{
		"policy_id": p.ID, "scope_type": p.ScopeType, "version": v.Version,
		"mode": v.Mode, "enabled": p.Enabled, "rule_keys": riskPolicyRuleKeys(v.Rules),
	}
	if templateID != "" {
		changes["template_id"] = templateID
		eventData["template_id"] = templateID
	}
	h.auditRisk(c, productID, "risk_policy", p.ID, "risk_policy_created", changes)
	h.dispatchRiskEvent(c, model.EventRiskPolicyUpdated, productID, eventData)
	response.Created(c, p)
}

func (h *AdminRiskHandler) CreatePolicy(c *gin.Context) {
	var req riskPolicyCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	h.persistRiskPolicy(c, req, "")
}

// ListPolicyTemplates returns static, observe-first scenario presets.
// Templates are not stored or evaluated until an administrator creates
// an ordinary versioned policy from one.
func (h *AdminRiskHandler) ListPolicyTemplates(c *gin.Context) {
	response.OK(c, gin.H{"templates": risk.PolicyTemplates()})
}

func (h *AdminRiskHandler) CreatePolicyFromTemplate(c *gin.Context) {
	var req struct {
		TemplateID  string `json:"template_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		ScopeType   string `json:"scope_type"`
		ScopeID     string `json:"scope_id"`
		Enabled     bool   `json:"enabled"`
		Priority    int    `json:"priority"`
		Note        string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	templateID := strings.TrimSpace(req.TemplateID)
	template, ok := risk.PolicyTemplateByID(templateID)
	if !ok {
		response.Err(c, http.StatusNotFound, "RISK_POLICY_TEMPLATE_NOT_FOUND", "risk policy template not found")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = template.Name
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = template.Summary
	}
	h.persistRiskPolicy(c, riskPolicyCreateRequest{
		Name: req.Name, Description: req.Description, ScopeType: req.ScopeType,
		ScopeID: req.ScopeID, Enabled: req.Enabled, Priority: req.Priority,
		Mode: risk.ModeObserve, Rules: template.Rules, Note: req.Note,
	}, templateID)
}

func (h *AdminRiskHandler) UpdatePolicy(c *gin.Context) {
	existing, existingProductID, ok := h.policyScoped(c, c.Param("id"))
	if !ok {
		return
	}
	var req struct {
		Name        *string      `json:"name"`
		Description *string      `json:"description"`
		ScopeType   *string      `json:"scope_type"`
		ScopeID     *string      `json:"scope_id"`
		Enabled     *bool        `json:"enabled"`
		Priority    *int         `json:"priority"`
		Mode        *string      `json:"mode"`
		Rules       *[]risk.Rule `json:"rules"`
		Note        *string      `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	if req.Name == nil && req.Description == nil && req.ScopeType == nil && req.ScopeID == nil &&
		req.Enabled == nil && req.Priority == nil && req.Mode == nil && req.Rules == nil && req.Note == nil {
		response.BadRequest(c, "at least one policy field is required")
		return
	}
	next := *existing
	if req.Name != nil {
		next.Name = *req.Name
	}
	if req.Description != nil {
		next.Description = *req.Description
	}
	if req.ScopeType != nil {
		next.ScopeType = *req.ScopeType
	}
	if req.ScopeID != nil {
		next.ScopeID = *req.ScopeID
	}
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.Priority != nil {
		next.Priority = *req.Priority
	}
	next.Name, next.Description, _, ok = validateRiskPolicyText(next.Name, next.Description, "")
	if !ok {
		response.BadRequest(c, "name is required (120 chars max) and description is 1000 chars max")
		return
	}
	if next.Priority < -1000 || next.Priority > 1000 {
		response.BadRequest(c, "priority must be between -1000 and 1000")
		return
	}
	next.ScopeType = strings.TrimSpace(next.ScopeType)
	next.ScopeID = strings.TrimSpace(next.ScopeID)
	productID := existingProductID
	if next.ScopeType != existing.ScopeType || next.ScopeID != existing.ScopeID {
		productID, ok = h.riskScopeProduct(c, next.ScopeType, next.ScopeID)
		if !ok {
			return
		}
	} else if !requireKeyProductScope(c, productID) {
		return
	}

	var version *model.RiskPolicyVersion
	versionChanged := req.Mode != nil || req.Rules != nil || req.Note != nil
	if versionChanged {
		mode := risk.ModeObserve
		rules := []risk.Rule{}
		if existing.ActiveVersion != nil {
			mode = existing.ActiveVersion.Mode
			rules = existing.ActiveVersion.Rules
		}
		if req.Mode != nil {
			mode = strings.TrimSpace(*req.Mode)
		}
		if !risk.IsValidMode(mode) {
			response.BadRequest(c, "mode must be observe, alert, or enforce")
			return
		}
		if req.Rules != nil {
			rules = *req.Rules
		}
		normalized, err := risk.NormalizeAndValidateRules(rules)
		if err != nil {
			response.Err(c, http.StatusBadRequest, "INVALID_RISK_RULE", err.Error())
			return
		}
		note := ""
		if req.Note != nil {
			note = strings.TrimSpace(*req.Note)
			if utf8.RuneCountInString(note) > maxRiskPolicyTextRunes {
				response.BadRequest(c, "note must be at most 1000 characters")
				return
			}
		}
		version = &model.RiskPolicyVersion{Mode: mode, Rules: normalized, Note: note, CreatedBy: adminID(c)}
	}
	if err := h.Store.UpdateRiskPolicy(c.Request.Context(), &next, version); err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrRiskPolicyNotFound) {
			response.Err(c, http.StatusNotFound, "RISK_POLICY_NOT_FOUND", "risk policy not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	changes := map[string]any{}
	if existing.Name != next.Name {
		changes["name"] = map[string]any{"from": existing.Name, "to": next.Name}
	}
	if existing.Description != next.Description {
		changes["description_changed"] = true
	}
	if existing.ScopeType != next.ScopeType || existing.ScopeID != next.ScopeID {
		changes["scope"] = map[string]any{
			"from": existing.ScopeType + ":" + existing.ScopeID,
			"to":   next.ScopeType + ":" + next.ScopeID,
		}
	}
	if existing.Enabled != next.Enabled {
		changes["enabled"] = map[string]any{"from": existing.Enabled, "to": next.Enabled}
	}
	if existing.Priority != next.Priority {
		changes["priority"] = map[string]any{"from": existing.Priority, "to": next.Priority}
	}
	if version != nil {
		changes["mode"] = map[string]any{
			"from": func() string {
				if existing.ActiveVersion != nil {
					return existing.ActiveVersion.Mode
				}
				return ""
			}(),
			"to": version.Mode,
		}
		changes["rule_keys"] = riskPolicyRuleKeys(version.Rules)
		changes["checksum"] = version.Checksum
	}
	h.auditRisk(c, productID, "risk_policy", next.ID, "risk_policy_updated", changes)
	versionNumber := int64(0)
	mode := ""
	if version != nil {
		versionNumber = int64(version.Version)
		mode = version.Mode
	} else if next.ActiveVersion != nil {
		mode = next.ActiveVersion.Mode
	}
	h.dispatchRiskEvent(c, model.EventRiskPolicyUpdated, productID, map[string]any{
		"policy_id": next.ID, "scope_type": next.ScopeType, "version": versionNumber,
		"mode": mode, "enabled": next.Enabled,
	})
	fresh, err := h.Store.FindRiskPolicy(c.Request.Context(), next.ID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, fresh)
}

func (h *AdminRiskHandler) DeletePolicy(c *gin.Context) {
	p, productID, ok := h.policyScoped(c, c.Param("id"))
	if !ok {
		return
	}
	if err := h.Store.DisableRiskPolicy(c.Request.Context(), p.ID); err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrRiskPolicyNotFound) {
			response.Err(c, http.StatusNotFound, "RISK_POLICY_NOT_FOUND", "risk policy not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_policy", p.ID, "risk_policy_disabled", map[string]any{
		"enabled": map[string]any{"from": p.Enabled, "to": false},
	})
	h.dispatchRiskEvent(c, model.EventRiskPolicyUpdated, productID, map[string]any{
		"policy_id": p.ID, "scope_type": p.ScopeType, "enabled": false,
	})
	response.NoContent(c)
}

func (h *AdminRiskHandler) ListPolicyVersions(c *gin.Context) {
	p, _, ok := h.policyScoped(c, c.Param("id"))
	if !ok {
		return
	}
	versions, err := h.Store.ListRiskPolicyVersions(c.Request.Context(), p.ID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	response.OK(c, gin.H{"policy_id": p.ID, "versions": response.Array(versions)})
}

func (h *AdminRiskHandler) SimulatePolicy(c *gin.Context) {
	var req struct {
		PolicyID      string         `json:"policy_id"`
		Mode          string         `json:"mode"`
		Rules         []risk.Rule    `json:"rules"`
		ScopeType     string         `json:"scope_type"`
		ScopeID       string         `json:"scope_id"`
		LicenseID     string         `json:"license_id"`
		ProductID     string         `json:"product_id"`
		PlanID        string         `json:"plan_id"`
		Operation     string         `json:"operation"`
		IPAddress     string         `json:"ip_address"`
		DeviceRef     string         `json:"device_ref"`
		ClientVersion string         `json:"client_version"`
		Metrics       map[string]any `json:"metrics"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	if h.Risk == nil {
		response.Internal(c, errors.New("risk service is not configured"))
		return
	}
	if req.PolicyID != "" {
		if _, _, ok := h.policyScoped(c, req.PolicyID); !ok {
			return
		}
	}
	if req.LicenseID != "" {
		pid, err := h.Store.GetLicenseProductID(c.Request.Context(), req.LicenseID)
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
		if req.ProductID != "" && req.ProductID != pid {
			response.BadRequest(c, "product_id does not match the license")
			return
		}
		req.ProductID = pid
	}
	if req.ProductID != "" {
		productID, ok := keyProductFilter(c, req.ProductID)
		if !ok {
			return
		}
		req.ProductID = productID
	}
	if req.ScopeType != "" {
		if !risk.IsValidScope(req.ScopeType, req.ScopeID) {
			response.BadRequest(c, "invalid simulation scope")
			return
		}
		if _, ok := h.riskScopeProduct(c, req.ScopeType, req.ScopeID); !ok {
			return
		}
	}
	if req.Mode != "" && !risk.IsValidMode(req.Mode) {
		response.BadRequest(c, "mode must be observe, alert, or enforce")
		return
	}
	result, err := h.Risk.Simulate(c.Request.Context(), service.SimulateInput{
		PolicyID: req.PolicyID, Mode: req.Mode, Rules: req.Rules,
		ScopeType: req.ScopeType, ScopeID: req.ScopeID,
		LicenseID: req.LicenseID, ProductID: req.ProductID, PlanID: req.PlanID,
		Operation: req.Operation, IPAddress: req.IPAddress, DeviceRef: req.DeviceRef,
		ClientVersion: req.ClientVersion, Metrics: req.Metrics,
	})
	if err != nil {
		writeAppErr(c, err)
		return
	}
	response.OK(c, result)
}

func validRiskLabel(label string) bool {
	return label == "trusted_egress" || label == "shared_nat" || label == "watch"
}

func (h *AdminRiskHandler) ListNetworkLabels(c *gin.Context) {
	productID, ok := keyProductFilter(c, strings.TrimSpace(c.Query("product_id")))
	if !ok {
		return
	}
	labels, err := h.Store.ListRiskIPLabels(c.Request.Context(), productID)
	if err != nil {
		response.Internal(c, err)
		return
	}
	page := listPage(c)
	total := len(labels)
	start := min(page.Offset, total)
	end := min(start+page.Limit, total)
	listOK(c, "labels", labels[start:end], total, page)
}

func validateRiskLabelRequest(scopeType, scopeID, label, cidr, note string, expiresAt *time.Time) (string, string, string, bool) {
	scopeType = strings.TrimSpace(scopeType)
	scopeID = strings.TrimSpace(scopeID)
	label = strings.TrimSpace(label)
	cidr = strings.TrimSpace(cidr)
	note = strings.TrimSpace(note)
	if !risk.IsValidScope(scopeType, scopeID) {
		return "", "", "", false
	}
	if !validRiskLabel(label) {
		return "", "", "", false
	}
	normalized, err := ippolicy.NormalizePrefix(cidr)
	if err != nil {
		return "", "", "", false
	}
	if utf8.RuneCountInString(note) > maxRiskLabelNoteRunes {
		return "", "", "", false
	}
	if expiresAt != nil && !expiresAt.After(time.Now().UTC()) {
		return "", "", "", false
	}
	return normalized, label, note, true
}

func (h *AdminRiskHandler) CreateNetworkLabel(c *gin.Context) {
	var req struct {
		ScopeType string     `json:"scope_type"`
		ScopeID   string     `json:"scope_id"`
		Label     string     `json:"label"`
		CIDR      string     `json:"cidr"`
		Note      string     `json:"note"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	cidr, label, note, valid := validateRiskLabelRequest(req.ScopeType, req.ScopeID, req.Label, req.CIDR, req.Note, req.ExpiresAt)
	if !valid {
		response.BadRequest(c, "scope, label, cidr, note, and expires_at must form a valid network label")
		return
	}
	productID, ok := h.riskScopeProduct(c, strings.TrimSpace(req.ScopeType), strings.TrimSpace(req.ScopeID))
	if !ok {
		return
	}
	l := &model.RiskIPLabel{
		ScopeType: strings.TrimSpace(req.ScopeType), ScopeID: strings.TrimSpace(req.ScopeID),
		Label: label, CIDR: cidr, Note: note, ExpiresAt: req.ExpiresAt, CreatedBy: adminID(c),
	}
	if err := h.Store.CreateRiskIPLabel(c.Request.Context(), l); err != nil {
		if errors.Is(err, store.ErrRiskLabelExists) {
			response.Err(c, http.StatusConflict, "RISK_LABEL_CONFLICT", "this network label already exists")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_network_label", l.ID, "risk_network_label_created", map[string]any{
		"scope_type": l.ScopeType, "scope_id": l.ScopeID, "label": l.Label,
		"cidr": l.CIDR, "expires_at": l.ExpiresAt,
	})
	response.Created(c, l)
}

func (h *AdminRiskHandler) labelScoped(c *gin.Context, id string) (*model.RiskIPLabel, string, bool) {
	l, err := h.Store.FindRiskIPLabel(c.Request.Context(), id)
	if errors.Is(err, store.ErrRiskLabelNotFound) || errors.Is(err, sql.ErrNoRows) {
		response.Err(c, http.StatusNotFound, "RISK_LABEL_NOT_FOUND", "risk network label not found")
		return nil, "", false
	}
	if err != nil {
		response.Internal(c, err)
		return nil, "", false
	}
	productID, err := h.Store.RiskPolicyProductID(c.Request.Context(), l.ScopeType, l.ScopeID)
	if errors.Is(err, sql.ErrNoRows) {
		productID = ""
	} else if err != nil {
		response.Internal(c, err)
		return nil, "", false
	}
	if !requireKeyProductScope(c, productID) {
		return nil, "", false
	}
	return l, productID, true
}

func (h *AdminRiskHandler) UpdateNetworkLabel(c *gin.Context) {
	existing, productID, ok := h.labelScoped(c, c.Param("id"))
	if !ok {
		return
	}
	var req struct {
		Label          *string    `json:"label"`
		CIDR           *string    `json:"cidr"`
		Note           *string    `json:"note"`
		ExpiresAt      *time.Time `json:"expires_at"`
		ClearExpiresAt bool       `json:"clear_expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "invalid request body")
		return
	}
	if req.Label == nil && req.CIDR == nil && req.Note == nil && req.ExpiresAt == nil && !req.ClearExpiresAt {
		response.BadRequest(c, "at least one label field is required")
		return
	}
	next := *existing
	if req.Label != nil {
		next.Label = *req.Label
	}
	if req.CIDR != nil {
		next.CIDR = *req.CIDR
	}
	if req.Note != nil {
		next.Note = *req.Note
	}
	if req.ClearExpiresAt {
		next.ExpiresAt = nil
	} else if req.ExpiresAt != nil {
		next.ExpiresAt = req.ExpiresAt
	}
	cidr, label, note, valid := validateRiskLabelRequest(next.ScopeType, next.ScopeID, next.Label, next.CIDR, next.Note, next.ExpiresAt)
	if !valid {
		response.BadRequest(c, "label, cidr, note, and expires_at must be valid")
		return
	}
	next.CIDR, next.Label, next.Note = cidr, label, note
	if err := h.Store.UpdateRiskIPLabel(c.Request.Context(), &next); err != nil {
		if errors.Is(err, store.ErrRiskLabelExists) {
			response.Err(c, http.StatusConflict, "RISK_LABEL_CONFLICT", "this network label already exists")
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "RISK_LABEL_NOT_FOUND", "risk network label not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_network_label", next.ID, "risk_network_label_updated", map[string]any{
		"label":      map[string]any{"from": existing.Label, "to": next.Label},
		"cidr":       map[string]any{"from": existing.CIDR, "to": next.CIDR},
		"expires_at": map[string]any{"from": existing.ExpiresAt, "to": next.ExpiresAt},
	})
	response.OK(c, &next)
}

func (h *AdminRiskHandler) DeleteNetworkLabel(c *gin.Context) {
	l, productID, ok := h.labelScoped(c, c.Param("id"))
	if !ok {
		return
	}
	if err := h.Store.DeleteRiskIPLabel(c.Request.Context(), l.ID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			response.Err(c, http.StatusNotFound, "RISK_LABEL_NOT_FOUND", "risk network label not found")
			return
		}
		response.Internal(c, err)
		return
	}
	h.markPolicyCacheStale(c)
	h.auditRisk(c, productID, "risk_network_label", l.ID, "risk_network_label_deleted", map[string]any{
		"scope_type": l.ScopeType, "scope_id": l.ScopeID, "label": l.Label, "cidr": l.CIDR,
	})
	response.NoContent(c)
}
