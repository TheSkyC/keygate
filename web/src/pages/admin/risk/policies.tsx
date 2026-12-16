import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Ban,
  Code2,
  Eye,
  EyeOff,
  History,
  LayoutTemplate,
  ListChecks,
  Pencil,
  Play,
  Plus,
  SlidersHorizontal,
  Trash2,
} from "lucide-react"
import { useState } from "react"
import { HelpTip } from "@/components/help-tip"
import { showToast } from "@/components/toast"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import {
  DataTable,
  DataTableBody,
  DataTableCell,
  DataTableEmpty,
  DataTableHead,
  DataTableHeader,
  DataTablePagination,
  DataTableRow,
  useServerPagination,
} from "@/components/ui/data-table"
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { useI18n } from "@/i18n"
import {
  admin,
  type RiskCatalog,
  type RiskMode,
  type RiskPolicy,
  type RiskPolicyFromTemplateInput,
  type RiskPolicyInput,
  type RiskPolicyTemplate,
  type RiskPolicyVersion,
  type RiskRule,
  type RiskRuleAction,
  type RiskRuleDefinition,
  type RiskScopeType,
  type RiskSeverity,
  type RiskSimulateResult,
} from "@/lib/api"
import { formatDate } from "@/lib/utils"
import {
  decisionTone,
  label,
  prettyJSON,
  RISK_MODES,
  RISK_OPERATORS,
  RISK_RULE_ACTIONS,
  RISK_SCOPES,
  RISK_SEVERITIES,
  RISK_SUBJECTS,
  RISK_WINDOWS,
  riskErrorText,
  severityTone,
} from "./shared"

type ConditionDraft = { id: string; field: string; op: string; value: string }
type EscalationTierDraft = {
  id: string
  at: string
  actions: RiskRuleAction[]
  duration: string
}
type RuleDraft = {
  id: string
  rule_key: string
  subject: string
  enabled: boolean
  window: string
  conditions: ConditionDraft[]
  severity: RiskSeverity
  score_delta: string
  actions: RiskRuleAction[]
  dedupe_window: string
  cooldown: string
  trusted_egress_exempt: boolean
  escalation_enabled: boolean
  escalation_reset_after: string
  escalation_tiers: EscalationTierDraft[]
}

function customDefinition(key: string): RiskRuleDefinition {
  return {
    key,
    category: "custom",
    subject: "license",
    description: "Customer-supplied custom risk signal",
    fields: ["signal_value", "signal_severity"],
    severity: "medium",
  }
}

function definitionFor(catalog: RiskCatalog | undefined, key: string): RiskRuleDefinition | undefined {
  if (!catalog) return undefined
  const builtin = catalog.rules.find((r) => r.key === key)
  if (builtin) return builtin
  if (key.startsWith("custom.")) return customDefinition(key)
  return undefined
}

function fieldOptions(def: RiskRuleDefinition | undefined): string[] {
  if (!def) return ["is_trusted_egress", "is_shared_network"]
  return [...def.fields, "is_trusted_egress", "is_shared_network"]
}

function scalarFromText(field: string, raw: string): unknown {
  const value = raw.trim()
  if (field.startsWith("is_") || field === "signal_severity") {
    if (value === "true") return true
    if (value === "false") return false
  }
  if (value !== "" && /^-?\d+(\.\d+)?$/.test(value)) return Number(value)
  if (value === "true") return true
  if (value === "false") return false
  return value
}

function conditionValue(field: string, op: string, raw: string): unknown {
  if (op === "in" || op === "not_in") {
    return raw
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => scalarFromText(field, part))
  }
  return scalarFromText(field, raw)
}

function valueToText(value: unknown): string {
  if (Array.isArray(value)) return value.map((v) => String(v)).join(", ")
  if (typeof value === "boolean") return value ? "true" : "false"
  if (value === undefined || value === null) return ""
  return String(value)
}

let draftSequence = 0
function nextDraftId(prefix: string): string {
  draftSequence += 1
  return `${prefix}-${draftSequence}`
}

function rulesToDrafts(rules: RiskRule[]): RuleDraft[] {
  return rules.map((rule) => {
    const nodes = rule.conditions?.all?.length
      ? rule.conditions.all
      : rule.conditions?.any?.length
        ? rule.conditions.any
        : [rule.conditions]
    if (rule.conditions?.any?.length) {
      throw new Error("OR condition groups must be edited in JSON mode")
    }
    const conditions = nodes.map((node) => {
      if (node.all?.length || node.any?.length) {
        throw new Error("nested condition groups must be edited in JSON mode")
      }
      return {
        id: nextDraftId("condition"),
        field: node.field || "",
        op: node.op || "gte",
        value: valueToText(node.value),
      }
    })
    return {
      id: nextDraftId("rule"),
      rule_key: rule.rule_key,
      subject: rule.subject || definitionFor(undefined, rule.rule_key)?.subject || "license",
      enabled: rule.enabled !== false,
      window: rule.window || "15m",
      conditions,
      severity: rule.severity || "medium",
      score_delta: String(rule.score_delta ?? 0),
      actions: rule.actions?.length ? rule.actions : ["observe"],
      dedupe_window: rule.dedupe_window || "",
      cooldown: rule.cooldown || "",
      trusted_egress_exempt: !!rule.trusted_egress_exempt,
      escalation_enabled: !!rule.escalation?.enabled,
      escalation_reset_after: rule.escalation?.reset_after || "24h",
      escalation_tiers: (rule.escalation?.tiers || []).map((tier) => ({
        id: nextDraftId("tier"),
        at: String(tier.at),
        actions: tier.actions?.length ? tier.actions : ["notify"],
        duration: tier.duration || rule.cooldown || "",
      })),
    }
  })
}

function draftsToRules(drafts: RuleDraft[]): RiskRule[] {
  return drafts.map((rule) => {
    if (!rule.enabled) {
      return { rule_key: rule.rule_key.trim(), subject: rule.subject, enabled: false, conditions: {} }
    }
    const leaves = rule.conditions
      .filter((condition) => condition.field && condition.op && condition.value.trim() !== "")
      .map((condition) => ({
        field: condition.field,
        op: condition.op,
        value: conditionValue(condition.field, condition.op, condition.value),
      }))
    const ruleKey = rule.rule_key.trim()
    const tiers = rule.escalation_tiers
      .filter((tier) => tier.actions.length > 0)
      .map((tier) => ({
        at: Number(tier.at) || 1,
        actions: tier.actions,
        duration: tier.duration.trim() || undefined,
      }))
    return {
      rule_key: ruleKey,
      ...(ruleKey.startsWith("custom.") ? { subject: rule.subject } : {}),
      enabled: true,
      window: rule.window,
      conditions: leaves.length === 1 ? leaves[0] : { all: leaves },
      severity: rule.severity,
      score_delta: Number(rule.score_delta) || 0,
      actions: rule.actions,
      dedupe_window: rule.dedupe_window.trim() || undefined,
      cooldown: rule.cooldown.trim() || undefined,
      trusted_egress_exempt: rule.trusted_egress_exempt,
      ...(rule.escalation_enabled && tiers.length > 0
        ? {
            escalation: {
              enabled: true,
              reset_after: rule.escalation_reset_after.trim() || undefined,
              tiers,
            },
          }
        : {}),
    }
  })
}

function newRuleDraft(catalog: RiskCatalog | undefined): RuleDraft {
  const def = catalog?.rules[0]
  const field = def?.fields[0] || "distinct_ips"
  return {
    id: nextDraftId("rule"),
    rule_key: def?.key || "license.distinct_ips",
    subject: def?.subject || "license",
    enabled: true,
    window: "15m",
    conditions: [{ id: nextDraftId("condition"), field, op: "gte", value: "5" }],
    severity: def?.severity || "medium",
    score_delta: "20",
    actions: ["observe"],
    dedupe_window: "",
    cooldown: "",
    trusted_egress_exempt: false,
    escalation_enabled: false,
    escalation_reset_after: "24h",
    escalation_tiers: [{ id: nextDraftId("tier"), at: "1", actions: ["notify"], duration: "30m" }],
  }
}

function templateCopy(t: ReturnType<typeof useI18n>["t"], template: RiskPolicyTemplate) {
  const nameKey = `risk.template.name.${template.id}` as Parameters<typeof t>[0]
  const summaryKey = `risk.template.summary.${template.id}` as Parameters<typeof t>[0]
  const name = t(nameKey)
  const summary = t(summaryKey)
  return {
    name: name === nameKey ? template.name : name,
    summary: summary === summaryKey ? template.summary : summary,
  }
}

function PolicyTemplatesDialog({
  productId,
  onClose,
  onUse,
}: {
  productId: string
  onClose: () => void
  onUse: (template: RiskPolicyTemplate) => void
}) {
  const { t } = useI18n()
  const [previewID, setPreviewID] = useState<string | null>(null)
  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "policy-templates"],
    queryFn: () => admin.listRiskPolicyTemplates(),
    staleTime: 5 * 60_000,
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-4xl">
        <DialogHeader>
          <DialogTitle>{t("risk.templatesTitle")}</DialogTitle>
          <DialogDescription>{t("risk.templatesDesc")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {isLoading ? (
            <div className="h-64 animate-pulse rounded-lg bg-muted" />
          ) : error ? (
            <p className="text-sm text-destructive">{riskErrorText(error, t)}</p>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2">
              {(data?.templates || []).map((template) => {
                const copy = templateCopy(t, template)
                const previewing = previewID === template.id
                return (
                  <div key={template.id} className="rounded-lg border p-4">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <h3 className="font-semibold">{copy.name}</h3>
                        <p className="mt-1 text-xs text-muted-foreground">{copy.summary}</p>
                      </div>
                      <Badge className="shrink-0 bg-slate-100 text-slate-700">{label(t, "mode", template.mode)}</Badge>
                    </div>
                    <div className="mt-3 flex flex-wrap gap-1">
                      {template.rules.map((rule) => (
                        <code key={rule.rule_key} className="rounded bg-muted px-1.5 py-0.5 text-[11px]">
                          {rule.rule_key}
                        </code>
                      ))}
                    </div>
                    {previewing && (
                      <pre className="mt-3 max-h-52 overflow-auto rounded-md bg-muted p-3 text-[11px]">
                        {prettyJSON(template.rules)}
                      </pre>
                    )}
                    <div className="mt-3 flex flex-wrap gap-2">
                      <Button size="sm" variant="outline" onClick={() => setPreviewID(previewing ? null : template.id)}>
                        {previewing ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                        {previewing ? t("risk.hidePreview") : t("risk.preview")}
                      </Button>
                      <Button size="sm" onClick={() => onUse(template)}>
                        <Plus className="h-3.5 w-3.5" /> {t("risk.useTemplate")}
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </DialogBody>
        {productId && (
          <DialogFooter>
            <span className="text-xs text-muted-foreground">{t("risk.templateProductDefault")}</span>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  )
}

function PolicyFromTemplateDialog({
  template,
  productId,
  onClose,
}: {
  template: RiskPolicyTemplate
  productId: string
  onClose: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const copy = templateCopy(t, template)
  const [name, setName] = useState(copy.name)
  const [description, setDescription] = useState(copy.summary)
  const [scopeType, setScopeType] = useState<RiskScopeType>(productId ? "product" : "system")
  const [scopeId, setScopeId] = useState(productId)
  const [enabled, setEnabled] = useState(true)
  const [priority, setPriority] = useState("0")

  const mut = useMutation({
    mutationFn: () => {
      const input: RiskPolicyFromTemplateInput = {
        template_id: template.id,
        name: name.trim(),
        description: description.trim(),
        scope_type: scopeType,
        scope_id: scopeType === "system" ? "" : scopeId.trim(),
        enabled,
        priority: Number(priority) || 0,
      }
      return admin.createRiskPolicyFromTemplate(input)
    },
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.policyCreated"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("risk.createFromTemplate")}</DialogTitle>
          <DialogDescription>{copy.name}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{t("risk.policyName")}</Label>
                <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.priority")}</Label>
                <Input
                  type="number"
                  min={-1000}
                  max={1000}
                  value={priority}
                  onChange={(e) => setPriority(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.scopeType")}</Label>
                <Select
                  value={scopeType}
                  onValueChange={(v) => {
                    const next = v as RiskScopeType
                    setScopeType(next)
                    if (next === "system") setScopeId("")
                    else if (next === "product" && !scopeId) setScopeId(productId)
                  }}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {RISK_SCOPES.map((scope) => (
                      <SelectItem key={scope} value={scope}>
                        {label(t, "scope", scope)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.scopeId")}</Label>
                <Input
                  value={scopeId}
                  disabled={scopeType === "system"}
                  onChange={(e) => setScopeId(e.target.value)}
                  placeholder={scopeType === "system" ? "-" : t("risk.scopeIdPlaceholder")}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.description")}</Label>
              <Textarea
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                maxLength={1000}
                className="min-h-20"
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="h-4 w-4"
                />
                {t("risk.policyEnabled")}
              </label>
              <Badge className="bg-slate-100 text-slate-700">{t("risk.templateStartsObserve")}</Badge>
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => mut.mutate()} disabled={mut.isPending}>
            <Plus className="h-4 w-4" /> {mut.isPending ? t("risk.saving") : t("risk.createPolicy")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PolicyEditorDialog({
  policy,
  productId,
  catalog,
  onClose,
}: {
  policy: RiskPolicy | null
  productId: string
  catalog: RiskCatalog | undefined
  onClose: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [name, setName] = useState(policy?.name || "")
  const [description, setDescription] = useState(policy?.description || "")
  const [scopeType, setScopeType] = useState<RiskScopeType>(policy?.scope_type || (productId ? "product" : "system"))
  const [scopeId, setScopeId] = useState(policy?.scope_id || productId || "")
  const [enabled, setEnabled] = useState(policy?.enabled ?? true)
  const [priority, setPriority] = useState(String(policy?.priority ?? 0))
  const [mode, setMode] = useState<RiskMode>(policy?.active_version?.mode || "observe")
  const [note, setNote] = useState(policy?.active_version?.note || "")
  const initialDrafts = (() => {
    try {
      return { drafts: rulesToDrafts(policy?.active_version?.rules || []), advanced: false }
    } catch {
      return { drafts: [] as RuleDraft[], advanced: true }
    }
  })()
  const [advanced, setAdvanced] = useState(initialDrafts.advanced)
  const [rulesJSON, setRulesJSON] = useState(prettyJSON(policy?.active_version?.rules || []))
  const [drafts, setDrafts] = useState<RuleDraft[]>(initialDrafts.drafts)

  const mut = useMutation({
    mutationFn: () => {
      const rules = advanced ? (JSON.parse(rulesJSON) as RiskRule[]) : draftsToRules(drafts)
      const input: RiskPolicyInput = {
        name: name.trim(),
        description: description.trim(),
        scope_type: scopeType,
        scope_id: scopeType === "system" ? "" : scopeId.trim(),
        enabled,
        priority: Number(priority) || 0,
        mode,
        rules,
        note: note.trim(),
      }
      if (policy) return admin.updateRiskPolicy(policy.id, input)
      return admin.createRiskPolicy(input)
    },
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(policy ? t("risk.policyUpdated") : t("risk.policyCreated"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const toggleAdvanced = () => {
    if (!advanced) {
      try {
        setRulesJSON(prettyJSON(draftsToRules(drafts)))
        setAdvanced(true)
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err), "error")
      }
      return
    }
    try {
      const parsed = JSON.parse(rulesJSON) as RiskRule[]
      if (!Array.isArray(parsed)) throw new Error(t("risk.rulesMustBeArray"))
      setDrafts(rulesToDrafts(parsed))
      setAdvanced(false)
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), "error")
    }
  }

  const updateDraft = (index: number, next: RuleDraft) => {
    setDrafts((current) => current.map((item, i) => (i === index ? next : item)))
  }

  const changeRuleKey = (index: number, key: string) => {
    const current = drafts[index]
    if (key === "__custom__") {
      updateDraft(index, {
        ...current,
        rule_key: "custom.",
        subject: "license",
        conditions: [{ id: nextDraftId("condition"), field: "signal_value", op: "gte", value: "1" }],
      })
      return
    }
    const def = definitionFor(catalog, key)
    updateDraft(index, {
      ...current,
      rule_key: key,
      subject: def?.subject || "license",
      severity: def?.severity || current.severity,
      conditions: [
        {
          id: nextDraftId("condition"),
          field: def?.fields[0] || current.conditions[0]?.field || "",
          op: current.conditions[0]?.op || "gte",
          value: current.conditions[0]?.value || "1",
        },
      ],
    })
  }

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-5xl">
        <DialogHeader>
          <DialogTitle>{policy ? t("risk.editPolicy") : t("risk.createPolicy")}</DialogTitle>
          <DialogDescription>{t("risk.policyEditorDesc")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-6">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{t("risk.policyName")}</Label>
                <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.priority")}</Label>
                <Input
                  type="number"
                  min={-1000}
                  max={1000}
                  value={priority}
                  onChange={(e) => setPriority(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.scopeType")}</Label>
                <Select
                  value={scopeType}
                  onValueChange={(v) => {
                    const next = v as RiskScopeType
                    setScopeType(next)
                    if (next === "system") setScopeId("")
                    else if (next === "product" && !scopeId) setScopeId(productId)
                  }}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {RISK_SCOPES.map((scope) => (
                      <SelectItem key={scope} value={scope}>
                        {label(t, "scope", scope)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.scopeId")}</Label>
                <Input
                  value={scopeId}
                  disabled={scopeType === "system"}
                  onChange={(e) => setScopeId(e.target.value)}
                  placeholder={scopeType === "system" ? "-" : t("risk.scopeIdPlaceholder")}
                />
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.mode")}</Label>
                <Select value={mode} onValueChange={(v) => setMode(v as RiskMode)}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {RISK_MODES.map((value) => (
                      <SelectItem key={value} value={value}>
                        {label(t, "mode", value)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-end">
                <label className="flex h-9 items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    className="h-4 w-4"
                  />
                  {t("risk.policyEnabled")}
                </label>
              </div>
              <div className="space-y-1.5 sm:col-span-2">
                <Label>{t("risk.description")}</Label>
                <Input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} />
              </div>
              <div className="space-y-1.5 sm:col-span-2">
                <Label>{t("risk.versionNote")}</Label>
                <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
              </div>
            </div>

            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold">{t("risk.rules")}</h3>
                  <p className="text-xs text-muted-foreground">{t("risk.rulesDesc")}</p>
                </div>
                <div className="flex gap-2">
                  <Button type="button" variant="outline" onClick={toggleAdvanced}>
                    {advanced ? <ListChecks className="h-4 w-4" /> : <Code2 className="h-4 w-4" />}
                    {advanced ? t("risk.builderMode") : t("risk.jsonMode")}
                  </Button>
                  {!advanced && (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setDrafts((current) => [...current, newRuleDraft(catalog)])}
                    >
                      <Plus className="h-4 w-4" /> {t("risk.addRule")}
                    </Button>
                  )}
                </div>
              </div>

              {advanced ? (
                <Textarea
                  value={rulesJSON}
                  onChange={(e) => setRulesJSON(e.target.value)}
                  className="min-h-96 font-mono text-xs"
                  spellCheck={false}
                />
              ) : (
                <div className="space-y-3">
                  {drafts.length === 0 && (
                    <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
                      {t("risk.noRules")}
                    </div>
                  )}
                  {drafts.map((draft, index) => (
                    <RuleEditorCard
                      key={draft.id}
                      draft={draft}
                      catalog={catalog}
                      onChange={(next) => updateDraft(index, next)}
                      onRuleKeyChange={(key) => changeRuleKey(index, key)}
                      onRemove={() => setDrafts((current) => current.filter((_, i) => i !== index))}
                    />
                  ))}
                </div>
              )}
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            onClick={() => mut.mutate()}
            disabled={mut.isPending || !name.trim() || (scopeType !== "system" && !scopeId.trim())}
          >
            {mut.isPending ? t("risk.saving") : t("common.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function RuleEditorCard({
  draft,
  catalog,
  onChange,
  onRuleKeyChange,
  onRemove,
}: {
  draft: RuleDraft
  catalog: RiskCatalog | undefined
  onChange: (next: RuleDraft) => void
  onRuleKeyChange: (key: string) => void
  onRemove: () => void
}) {
  const { t } = useI18n()
  const def = definitionFor(catalog, draft.rule_key)
  const fields = fieldOptions(def)
  const isCustom = draft.rule_key.startsWith("custom.")

  const updateCondition = (index: number, next: ConditionDraft) => {
    onChange({
      ...draft,
      conditions: draft.conditions.map((item, i) => (i === index ? next : item)),
    })
  }

  const toggleAction = (action: RiskRuleAction) => {
    onChange({
      ...draft,
      actions: draft.actions.includes(action)
        ? draft.actions.filter((value) => value !== action)
        : [...draft.actions, action],
    })
  }

  const updateTier = (index: number, next: EscalationTierDraft) => {
    onChange({
      ...draft,
      escalation_tiers: draft.escalation_tiers.map((tier, i) => (i === index ? next : tier)),
    })
  }

  const toggleTierAction = (index: number, action: RiskRuleAction) => {
    const tier = draft.escalation_tiers[index]
    updateTier(index, {
      ...tier,
      actions: tier.actions.includes(action)
        ? tier.actions.filter((value) => value !== action)
        : [...tier.actions, action],
    })
  }

  const addEscalationTier = () => {
    const last = draft.escalation_tiers[draft.escalation_tiers.length - 1]
    const nextAt = Math.min(1_000_000, Math.max(1, Number(last?.at) || 1) + 1)
    onChange({
      ...draft,
      escalation_tiers: [
        ...draft.escalation_tiers,
        {
          id: nextDraftId("tier"),
          at: String(nextAt),
          actions: ["notify"],
          duration: draft.cooldown || "30m",
        },
      ],
    })
  }

  const toggleEscalation = (enabled: boolean) => {
    onChange({
      ...draft,
      escalation_enabled: enabled,
      escalation_tiers:
        enabled && draft.escalation_tiers.length === 0
          ? [
              {
                id: nextDraftId("tier"),
                at: "1",
                actions: draft.actions.length ? draft.actions : ["notify"],
                duration: draft.cooldown || "30m",
              },
            ]
          : draft.escalation_tiers,
    })
  }

  return (
    <div className="rounded-lg border p-4">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-56 flex-1 space-y-1">
          <Label>{t("risk.rule")}</Label>
          <Select value={isCustom ? "__custom__" : draft.rule_key} onValueChange={onRuleKeyChange}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(catalog?.rules || []).map((rule) => (
                <SelectItem key={rule.key} value={rule.key}>
                  {rule.key}
                </SelectItem>
              ))}
              <SelectItem value="__custom__">{t("risk.customRule")}</SelectItem>
            </SelectContent>
          </Select>
          {isCustom && (
            <div className="mt-2 grid gap-2 sm:grid-cols-[1fr_9rem]">
              <div className="flex items-center gap-2">
                <Input
                  value={draft.rule_key}
                  onChange={(e) => onChange({ ...draft, rule_key: e.target.value })}
                  placeholder="custom.signal_name"
                  className="font-mono"
                />
                <HelpTip text={t("risk.customRuleHint")} />
              </div>
              <Select value={draft.subject} onValueChange={(v) => onChange({ ...draft, subject: v })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RISK_SUBJECTS.filter((subject) => subject !== "activation").map((subject) => (
                    <SelectItem key={subject} value={subject}>
                      {label(t, "subject", subject)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          {def && <p className="text-xs text-muted-foreground">{def.description}</p>}
        </div>
        <div className="grid w-full gap-3 sm:w-auto sm:grid-cols-4">
          <div className="space-y-1">
            <Label>{t("risk.window")}</Label>
            <Select value={draft.window} onValueChange={(v) => onChange({ ...draft, window: v })}>
              <SelectTrigger className="w-24">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RISK_WINDOWS.map((v) => (
                  <SelectItem key={v} value={v}>
                    {v}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label>{t("risk.severity")}</Label>
            <Select value={draft.severity} onValueChange={(v) => onChange({ ...draft, severity: v as RiskSeverity })}>
              <SelectTrigger className="w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RISK_SEVERITIES.map((v) => (
                  <SelectItem key={v} value={v}>
                    {label(t, "severity", v)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label>{t("risk.scoreDelta")}</Label>
            <Input
              type="number"
              min={0}
              max={100}
              className="w-24"
              value={draft.score_delta}
              onChange={(e) => onChange({ ...draft, score_delta: e.target.value })}
            />
          </div>
          <div className="flex items-end">
            <Button type="button" variant="ghost" size="icon" onClick={onRemove} title={t("common.delete")}>
              <Trash2 className="h-4 w-4 text-destructive" />
            </Button>
          </div>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-4 text-sm">
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={draft.enabled}
            onChange={(e) => onChange({ ...draft, enabled: e.target.checked })}
            className="h-4 w-4"
          />
          {t("risk.ruleEnabled")}
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={draft.trusted_egress_exempt}
            onChange={(e) => onChange({ ...draft, trusted_egress_exempt: e.target.checked })}
            className="h-4 w-4"
          />
          {t("risk.trustedExempt")}
        </label>
      </div>

      {draft.enabled && (
        <>
          <div className="mt-4">
            <div className="mb-2 flex items-center justify-between">
              <Label>{t("risk.conditions")}</Label>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  onChange({
                    ...draft,
                    conditions: [
                      ...draft.conditions,
                      { id: nextDraftId("condition"), field: fields[0] || "", op: "gte", value: "1" },
                    ],
                  })
                }
              >
                <Plus className="h-3.5 w-3.5" /> {t("risk.addCondition")}
              </Button>
            </div>
            <div className="space-y-2">
              {draft.conditions.map((condition, index) => {
                const boolField = condition.field.startsWith("is_")
                return (
                  <div key={condition.id} className="grid gap-2 sm:grid-cols-[1.1fr_0.7fr_1fr_auto]">
                    <Select
                      value={condition.field}
                      onValueChange={(v) =>
                        updateCondition(index, {
                          ...condition,
                          field: v,
                          value: v.startsWith("is_") ? "true" : condition.value,
                        })
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {fields.map((field) => (
                          <SelectItem key={field} value={field}>
                            {field}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select value={condition.op} onValueChange={(v) => updateCondition(index, { ...condition, op: v })}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {RISK_OPERATORS.map((op) => (
                          <SelectItem key={op} value={op}>
                            {op}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    {boolField && condition.op !== "in" && condition.op !== "not_in" ? (
                      <Select
                        value={condition.value}
                        onValueChange={(v) => updateCondition(index, { ...condition, value: v })}
                      >
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="true">true</SelectItem>
                          <SelectItem value="false">false</SelectItem>
                        </SelectContent>
                      </Select>
                    ) : (
                      <Input
                        value={condition.value}
                        onChange={(e) => updateCondition(index, { ...condition, value: e.target.value })}
                        placeholder={condition.op === "in" || condition.op === "not_in" ? "1, 2, 3" : "value"}
                        className="font-mono"
                      />
                    )}
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() => onChange({ ...draft, conditions: draft.conditions.filter((_, i) => i !== index) })}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                )
              })}
            </div>
          </div>

          <div className="mt-4">
            <Label>{t("risk.actions")}</Label>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {RISK_RULE_ACTIONS.map((action) => (
                <Button
                  key={action}
                  type="button"
                  size="sm"
                  variant={draft.actions.includes(action) ? "default" : "outline"}
                  onClick={() => toggleAction(action)}
                >
                  {label(t, "action", action)}
                </Button>
              ))}
            </div>
          </div>

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label>{t("risk.dedupeWindow")}</Label>
              <Input
                value={draft.dedupe_window}
                onChange={(e) => onChange({ ...draft, dedupe_window: e.target.value })}
                placeholder="1h"
              />
            </div>
            <div className="space-y-1">
              <Label>{t("risk.cooldown")}</Label>
              <Input
                value={draft.cooldown}
                onChange={(e) => onChange({ ...draft, cooldown: e.target.value })}
                placeholder="30m"
              />
            </div>
          </div>

          <div className="mt-4 rounded-md border bg-muted/20 p-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={draft.escalation_enabled}
                  onChange={(e) => toggleEscalation(e.target.checked)}
                  className="mt-0.5 h-4 w-4"
                />
                <span>
                  <span className="font-medium">{t("risk.escalation")}</span>
                  <span className="block text-xs text-muted-foreground">{t("risk.escalationHint")}</span>
                </span>
              </label>
              {draft.escalation_enabled && (
                <div className="w-36 space-y-1">
                  <Label>{t("risk.escalationResetAfter")}</Label>
                  <Input
                    value={draft.escalation_reset_after}
                    onChange={(e) => onChange({ ...draft, escalation_reset_after: e.target.value })}
                    placeholder="24h"
                  />
                </div>
              )}
            </div>

            {draft.escalation_enabled && (
              <div className="mt-3 space-y-3">
                {draft.escalation_tiers.map((tier, tierIndex) => (
                  <div key={tier.id} className="rounded-md border bg-background p-3">
                    <div className="flex flex-wrap items-end gap-3">
                      <div className="w-28 space-y-1">
                        <Label>{t("risk.tierAt")}</Label>
                        <Input
                          type="number"
                          min={1}
                          max={1_000_000}
                          value={tier.at}
                          disabled={tierIndex === 0}
                          onChange={(e) => updateTier(tierIndex, { ...tier, at: e.target.value })}
                        />
                      </div>
                      <div className="w-32 space-y-1">
                        <Label>{t("risk.tierDuration")}</Label>
                        <Input
                          value={tier.duration}
                          onChange={(e) => updateTier(tierIndex, { ...tier, duration: e.target.value })}
                          placeholder="30m"
                        />
                      </div>
                      <div className="ml-auto">
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          disabled={draft.escalation_tiers.length <= 1}
                          title={t("risk.removeTier")}
                          onClick={() =>
                            onChange({
                              ...draft,
                              escalation_tiers: draft.escalation_tiers.filter((_, i) => i !== tierIndex),
                            })
                          }
                        >
                          <Trash2 className="h-4 w-4 text-destructive" />
                        </Button>
                      </div>
                    </div>
                    <div className="mt-2">
                      <Label>{t("risk.tierActions")}</Label>
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {RISK_RULE_ACTIONS.map((action) => (
                          <Button
                            key={action}
                            type="button"
                            size="sm"
                            variant={tier.actions.includes(action) ? "default" : "outline"}
                            onClick={() => toggleTierAction(tierIndex, action)}
                          >
                            {label(t, "action", action)}
                          </Button>
                        ))}
                      </div>
                    </div>
                  </div>
                ))}
                <Button type="button" size="sm" variant="outline" onClick={addEscalationTier}>
                  <Plus className="h-3.5 w-3.5" /> {t("risk.addTier")}
                </Button>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  )
}

function PolicyVersionsDialog({ policy, onClose }: { policy: RiskPolicy; onClose: () => void }) {
  const { t } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "risk", "policy-versions", policy.id],
    queryFn: () => admin.listRiskPolicyVersions(policy.id),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("risk.policyVersions")}</DialogTitle>
          <DialogDescription>{policy.name}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {isLoading ? (
            <div className="h-48 animate-pulse rounded-lg bg-muted" />
          ) : (
            <div className="space-y-3">
              {(data?.versions || []).map((version: RiskPolicyVersion) => (
                <div key={version.id} className="rounded-lg border p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">v{version.version}</Badge>
                    <Badge
                      className={version.mode === "enforce" ? "bg-red-100 text-red-800" : "bg-slate-100 text-slate-700"}
                    >
                      {label(t, "mode", version.mode)}
                    </Badge>
                    <span className="text-xs text-muted-foreground">{formatDate(version.created_at)}</span>
                    {version.id === policy.active_version_id && <Badge>{t("risk.activeVersion")}</Badge>}
                  </div>
                  {version.note && <p className="mt-2 text-sm">{version.note}</p>}
                  <p className="mt-2 break-all font-mono text-[11px] text-muted-foreground">{version.checksum}</p>
                  <pre className="mt-3 max-h-56 overflow-auto rounded-md bg-muted p-3 text-xs">
                    {prettyJSON(version.rules)}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}

function defaultMetricsForPolicy(policy: RiskPolicy): Record<string, unknown> {
  const metrics: Record<string, unknown> = {}
  for (const rule of policy.active_version?.rules || []) {
    const nodes = rule.conditions?.all?.length
      ? rule.conditions.all
      : rule.conditions?.any?.length
        ? rule.conditions.any
        : [rule.conditions]
    for (const node of nodes) {
      if (!node?.field || node.value === undefined) continue
      if (Array.isArray(node.value)) metrics[node.field] = node.value[0]
      else metrics[node.field] = node.value
    }
  }
  return metrics
}

function SimulatePolicyDialog({ policy, onClose }: { policy: RiskPolicy; onClose: () => void }) {
  const { t } = useI18n()
  const [operation, setOperation] = useState("verify")
  const [licenseId, setLicenseId] = useState("")
  const [ip, setIP] = useState("")
  const [deviceRef, setDeviceRef] = useState("")
  const [clientVersion, setClientVersion] = useState("")
  const [metrics, setMetrics] = useState(prettyJSON(defaultMetricsForPolicy(policy)))
  const [result, setResult] = useState<RiskSimulateResult | null>(null)

  const mut = useMutation({
    mutationFn: () => {
      let parsed: Record<string, unknown>
      try {
        parsed = JSON.parse(metrics) as Record<string, unknown>
      } catch {
        throw new Error(t("risk.invalidJSON"))
      }
      return admin.simulateRiskPolicy({
        policy_id: policy.id,
        operation,
        license_id: licenseId.trim() || undefined,
        ip_address: ip.trim() || undefined,
        device_ref: deviceRef.trim() || undefined,
        client_version: clientVersion.trim() || undefined,
        metrics: parsed,
      })
    },
    meta: { ownErrors: true },
    onSuccess: setResult,
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("risk.simulatePolicy")}</DialogTitle>
          <DialogDescription>{policy.name}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label>{t("risk.operation")}</Label>
                <Select value={operation} onValueChange={setOperation}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {["activate", "seat_claim", "verify", "download", "usage", "entitlement"].map((value) => (
                      <SelectItem key={value} value={value}>
                        {value}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label>{t("risk.licenseIdOptional")}</Label>
                <Input value={licenseId} onChange={(e) => setLicenseId(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{t("risk.ipOptional")}</Label>
                <Input value={ip} onChange={(e) => setIP(e.target.value)} placeholder="203.0.113.10" />
              </div>
              <div className="space-y-1">
                <Label>{t("risk.deviceRefOptional")}</Label>
                <Input value={deviceRef} onChange={(e) => setDeviceRef(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{t("risk.clientVersionOptional")}</Label>
                <Input value={clientVersion} onChange={(e) => setClientVersion(e.target.value)} placeholder="2.4.1" />
              </div>
            </div>
            <div className="space-y-1">
              <Label>{t("risk.simulationMetrics")}</Label>
              <Textarea
                value={metrics}
                onChange={(e) => setMetrics(e.target.value)}
                className="min-h-40 font-mono text-xs"
                spellCheck={false}
              />
              <p className="text-xs text-muted-foreground">{t("risk.simulationMetricsHint")}</p>
            </div>
            {result && (
              <div className="space-y-3 rounded-lg border p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge className={decisionTone(result.evaluation.decision)}>
                    {label(t, "decision", result.evaluation.decision)}
                  </Badge>
                  <Badge variant="secondary">+{result.evaluation.score_delta} / 100</Badge>
                  <span className="text-xs text-muted-foreground">{result.evaluation.reason || "-"}</span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {result.evaluation.actions.map((action) => (
                    <Badge key={action} variant="outline">
                      {label(t, "action", action)}
                    </Badge>
                  ))}
                </div>
                <div className="space-y-2">
                  {result.evaluation.matches.map((match) => (
                    <div
                      key={`${match.rule.policy_id}:${match.rule.rule.rule_key}:${match.decision}:${match.score_delta}`}
                      className="rounded-md bg-muted p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <code>{match.rule.rule.rule_key}</code>
                        <Badge className={severityTone(match.rule.rule.severity || "info")}>
                          {label(t, "severity", match.rule.rule.severity || "info")}
                        </Badge>
                        <Badge className={decisionTone(match.decision)}>{label(t, "decision", match.decision)}</Badge>
                      </div>
                      <p className="mt-1 text-muted-foreground">{match.reason}</p>
                    </div>
                  ))}
                </div>
                <pre className="max-h-40 overflow-auto rounded-md bg-muted p-3 text-xs">
                  {prettyJSON(result.metrics)}
                </pre>
              </div>
            )}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
          <Button onClick={() => mut.mutate()} disabled={mut.isPending}>
            <Play className="h-4 w-4" /> {mut.isPending ? t("risk.running") : t("risk.runSimulation")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function DisablePolicyDialog({ policy, onClose }: { policy: RiskPolicy; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const mut = useMutation({
    mutationFn: () => admin.deleteRiskPolicy(policy.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.policyDisabled"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t("risk.disablePolicy")}</DialogTitle>
          <DialogDescription>{t("risk.disablePolicyDesc", { name: policy.name })}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" disabled={mut.isPending} onClick={() => mut.mutate()}>
            {mut.isPending ? t("risk.saving") : t("risk.disablePolicyAction")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RiskPoliciesTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [templatesOpen, setTemplatesOpen] = useState(false)
  const [usingTemplate, setUsingTemplate] = useState<RiskPolicyTemplate | null>(null)
  const [editing, setEditing] = useState<RiskPolicy | null>(null)
  const [viewingVersions, setViewingVersions] = useState<RiskPolicy | null>(null)
  const [simulating, setSimulating] = useState<RiskPolicy | null>(null)
  const [disabling, setDisabling] = useState<RiskPolicy | null>(null)
  const pg = useServerPagination(20, [productId])

  const catalogQuery = useQuery({
    queryKey: ["admin", "risk", "catalog"],
    queryFn: () => admin.getRiskCatalog(),
    staleTime: 5 * 60_000,
  })
  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "policies", productId, pg.page, pg.pageSize],
    queryFn: () => admin.listRiskPolicies({ product_id: productId || undefined, ...pg.params }),
  })
  const { items: policies, total, totalPages } = pg.from(data, data?.policies)

  const toggleEnabled = useMutation({
    mutationFn: (policy: RiskPolicy) => admin.updateRiskPolicy(policy.id, { enabled: !policy.enabled }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.policyUpdated"), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div>
            <h3 className="font-semibold">{t("risk.policiesTitle")}</h3>
            <p className="text-sm text-muted-foreground">{t("risk.policiesDesc")}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => setTemplatesOpen(true)}>
              <LayoutTemplate className="h-4 w-4" /> {t("risk.templates")}
            </Button>
            <Button onClick={() => setCreating(true)}>
              <Plus className="h-4 w-4" /> {t("risk.createPolicy")}
            </Button>
          </div>
        </CardContent>
      </Card>
      {error && <p className="text-sm text-destructive">{riskErrorText(error, t)}</p>}
      <Card>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="h-64 animate-pulse rounded-xl bg-muted" />
          ) : (
            <>
              <DataTable className="rounded-none border-0">
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("risk.policyName")}</DataTableHead>
                    <DataTableHead>{t("risk.scope")}</DataTableHead>
                    <DataTableHead>{t("risk.mode")}</DataTableHead>
                    <DataTableHead>{t("risk.status")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.priority")}</DataTableHead>
                    <DataTableHead>{t("risk.updated")}</DataTableHead>
                    <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {policies.length === 0 && <DataTableEmpty colSpan={7} message={t("risk.policiesEmpty")} />}
                  {policies.map((policy) => (
                    <DataTableRow key={policy.id}>
                      <DataTableCell>
                        <p className="font-medium">{policy.name}</p>
                        <p className="max-w-xs truncate text-xs text-muted-foreground">
                          {policy.description || policy.id}
                        </p>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge variant="outline">{label(t, "scope", policy.scope_type)}</Badge>
                        <p className="mt-1 max-w-40 truncate font-mono text-xs text-muted-foreground">
                          {policy.scope_id || "-"}
                        </p>
                      </DataTableCell>
                      <DataTableCell>
                        {policy.active_version ? (
                          <Badge
                            className={
                              policy.active_version.mode === "enforce"
                                ? "bg-red-100 text-red-800"
                                : "bg-slate-100 text-slate-700"
                            }
                          >
                            {label(t, "mode", policy.active_version.mode)}
                          </Badge>
                        ) : (
                          "-"
                        )}
                        {policy.active_version && (
                          <p className="mt-1 text-xs text-muted-foreground">
                            {t("risk.ruleCount", { count: policy.active_version.rules?.length ?? 0 })}
                          </p>
                        )}
                      </DataTableCell>
                      <DataTableCell>
                        <Badge
                          className={policy.enabled ? "bg-emerald-100 text-emerald-800" : "bg-slate-100 text-slate-700"}
                        >
                          {policy.enabled ? t("common.active") : t("common.inactive")}
                        </Badge>
                      </DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{policy.priority}</DataTableCell>
                      <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatDate(policy.updated_at)}
                      </DataTableCell>
                      <DataTableCell>
                        <div className="flex justify-end gap-0.5">
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("common.edit")}
                            onClick={() => setEditing(policy)}
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("risk.policyVersions")}
                            onClick={() => setViewingVersions(policy)}
                          >
                            <History className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("risk.simulatePolicy")}
                            onClick={() => setSimulating(policy)}
                          >
                            <Play className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            title={policy.enabled ? t("risk.disablePolicy") : t("risk.enablePolicy")}
                            disabled={toggleEnabled.isPending && toggleEnabled.variables?.id === policy.id}
                            onClick={() => (policy.enabled ? setDisabling(policy) : toggleEnabled.mutate(policy))}
                          >
                            {policy.enabled ? <Ban className="h-4 w-4" /> : <SlidersHorizontal className="h-4 w-4" />}
                          </Button>
                        </div>
                      </DataTableCell>
                    </DataTableRow>
                  ))}
                </DataTableBody>
              </DataTable>
              {total > 0 && (
                <DataTablePagination
                  page={pg.page}
                  totalPages={totalPages}
                  total={total}
                  pageSize={pg.pageSize}
                  onPageChange={pg.setPage}
                  onPageSizeChange={pg.setPageSize}
                />
              )}
            </>
          )}
        </CardContent>
      </Card>

      {templatesOpen && (
        <PolicyTemplatesDialog
          productId={productId}
          onClose={() => setTemplatesOpen(false)}
          onUse={(template) => {
            setTemplatesOpen(false)
            setUsingTemplate(template)
          }}
        />
      )}
      {usingTemplate && (
        <PolicyFromTemplateDialog
          template={usingTemplate}
          productId={productId}
          onClose={() => setUsingTemplate(null)}
        />
      )}
      {creating && (
        <PolicyEditorDialog
          policy={null}
          productId={productId}
          catalog={catalogQuery.data}
          onClose={() => setCreating(false)}
        />
      )}
      {editing && (
        <PolicyEditorDialog
          policy={editing}
          productId={productId}
          catalog={catalogQuery.data}
          onClose={() => setEditing(null)}
        />
      )}
      {viewingVersions && <PolicyVersionsDialog policy={viewingVersions} onClose={() => setViewingVersions(null)} />}
      {simulating && <SimulatePolicyDialog policy={simulating} onClose={() => setSimulating(null)} />}
      {disabling && <DisablePolicyDialog policy={disabling} onClose={() => setDisabling(null)} />}
    </div>
  )
}
