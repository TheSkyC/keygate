import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Plus, RotateCcw, Save, Trash2 } from "lucide-react"
import { useState } from "react"
import { showToast } from "@/components/toast"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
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
import { useAuth } from "@/hooks/use-auth"
import { type TranslationKeys, useI18n } from "@/i18n"
import {
  admin,
  type RiskEscalationState,
  type RiskGuardrail,
  type RiskGuardrailInput,
  type RiskScopeType,
} from "@/lib/api"
import { riskCapabilities } from "@/lib/risk-access"
import { formatDate } from "@/lib/utils"
import { RiskDeviceTransfersSection } from "./device-transfers"
import { decisionTone, label, riskErrorText } from "./shared"

const GUARDRAIL_SCOPES: RiskScopeType[] = ["system", "product", "plan", "license"]

type GuardrailDraft = {
  scope_type: RiskScopeType
  scope_id: string
  protect_inactive: boolean
  new_license_protection_minutes: number
  max_auto_duration_minutes: number
  allow_manual_override: boolean
}

function draftFrom(scopeType: RiskScopeType, scopeId: string, base: RiskGuardrail | undefined): GuardrailDraft {
  return {
    scope_type: scopeType,
    scope_id: scopeType === "system" ? "" : scopeId,
    protect_inactive: base?.protect_inactive ?? true,
    new_license_protection_minutes: base?.new_license_protection_minutes ?? 0,
    max_auto_duration_minutes: base?.max_auto_duration_minutes ?? 10080,
    allow_manual_override: base?.allow_manual_override ?? true,
  }
}

export function RiskGuardrailsTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const qc = useQueryClient()
  const [draft, setDraft] = useState<GuardrailDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RiskGuardrail | null>(null)
  const [resetTarget, setResetTarget] = useState<RiskEscalationState | null>(null)
  const [resetReason, setResetReason] = useState("")
  const [revokeRelated, setRevokeRelated] = useState(true)
  const escalationPager = useServerPagination(20, { productId })

  const guardrails = useQuery({
    queryKey: ["admin", "risk", "guardrails", productId],
    queryFn: () => admin.listRiskGuardrails({ product_id: productId || undefined }),
  })
  const escalations = useQuery({
    enabled: caps.canReadEvidence,
    queryKey: ["admin", "risk", "escalations", productId, escalationPager.params],
    queryFn: () =>
      admin.listRiskEscalations({
        product_id: productId || undefined,
        ...escalationPager.params,
      }),
  })

  const refreshRisk = () => {
    qc.invalidateQueries({ queryKey: ["admin", "risk"] })
    qc.invalidateQueries({ queryKey: ["admin", "license-risk"] })
    qc.invalidateQueries({ queryKey: ["admin", "license"] })
  }

  const saveMut = useMutation({
    mutationFn: (input: RiskGuardrailInput) => admin.upsertRiskGuardrail(input),
    meta: { ownErrors: true },
    onSuccess: () => {
      refreshRisk()
      showToast(t("risk.guardrailSaved"), "success")
      setDraft(null)
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const deleteMut = useMutation({
    mutationFn: (g: RiskGuardrail) => admin.deleteRiskGuardrail(g.scope_type, g.scope_id),
    meta: { ownErrors: true },
    onSuccess: () => {
      refreshRisk()
      showToast(t("risk.guardrailDeleted"), "success")
      setDeleteTarget(null)
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const resetMut = useMutation({
    mutationFn: (state: RiskEscalationState) =>
      admin.resetRiskEscalation({
        subject_type: state.subject_type,
        subject_id: state.subject_id,
        rule_key: state.rule_key,
        operation: state.operation,
        reason: resetReason.trim(),
        revoke_restriction: revokeRelated,
      }),
    meta: { ownErrors: true },
    onSuccess: () => {
      refreshRisk()
      showToast(t("risk.escalationReset"), "success")
      setResetTarget(null)
      setResetReason("")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const openCreate = () => {
    const scopeType: RiskScopeType = productId ? "product" : "system"
    setDraft(draftFrom(scopeType, productId, guardrails.data?.effective))
  }

  const submitGuardrail = () => {
    if (!draft) return
    const scopeId = draft.scope_type === "system" ? "" : draft.scope_id.trim()
    if (draft.scope_type !== "system" && !scopeId) {
      showToast(t("risk.scopeIdRequired"), "error")
      return
    }
    if (
      draft.new_license_protection_minutes < 0 ||
      draft.new_license_protection_minutes > 43200 ||
      draft.max_auto_duration_minutes < 1 ||
      draft.max_auto_duration_minutes > 129600
    ) {
      showToast(t("risk.guardrailRangeInvalid"), "error")
      return
    }
    saveMut.mutate({ ...draft, scope_id: scopeId })
  }

  const guardrailRows = guardrails.data?.guardrails ?? []
  const escalationResult = escalationPager.from(escalations.data, escalations.data?.escalations)

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>{t("risk.guardrailsTitle")}</CardTitle>
            <CardDescription>{t("risk.guardrailsDesc")}</CardDescription>
          </div>
          <Button onClick={openCreate}>
            <Plus className="h-4 w-4" />
            {t("risk.addGuardrail")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {guardrails.data && (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <EffectiveItem
                label={t("risk.protectInactive")}
                enabled={guardrails.data.effective.protect_inactive}
                t={t}
              />
              <EffectiveItem
                label={t("risk.newLicenseProtectionMinutes")}
                value={t("risk.minutesValue", {
                  count: guardrails.data.effective.new_license_protection_minutes,
                })}
              />
              <EffectiveItem
                label={t("risk.maxAutoDurationMinutes")}
                value={t("risk.minutesValue", {
                  count: guardrails.data.effective.max_auto_duration_minutes,
                })}
              />
              <EffectiveItem
                label={t("risk.allowManualOverride")}
                enabled={guardrails.data.effective.allow_manual_override}
                t={t}
              />
            </div>
          )}

          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.scopeType")}</DataTableHead>
                <DataTableHead>{t("risk.scopeId")}</DataTableHead>
                <DataTableHead>{t("risk.protectInactive")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.newLicenseProtectionMinutes")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.maxAutoDurationMinutes")}</DataTableHead>
                <DataTableHead>{t("risk.allowManualOverride")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.action")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {guardrails.isLoading && <DataTableEmpty colSpan={7} message={t("common.loading")} />}
              {!guardrails.isLoading && guardrailRows.length === 0 && (
                <DataTableEmpty colSpan={7} message={t("risk.guardrailsEmpty")} />
              )}
              {guardrailRows.map((row) => (
                <DataTableRow key={`${row.scope_type}:${row.scope_id}`}>
                  <DataTableCell>
                    <Badge className="bg-slate-100 text-slate-700">{label(t, "scope", row.scope_type)}</Badge>
                  </DataTableCell>
                  <DataTableCell>
                    <code className="text-xs">{row.scope_id || "—"}</code>
                  </DataTableCell>
                  <DataTableCell>{row.protect_inactive ? t("common.yes") : t("common.no")}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">
                    {row.new_license_protection_minutes}
                  </DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{row.max_auto_duration_minutes}</DataTableCell>
                  <DataTableCell>{row.allow_manual_override ? t("common.yes") : t("common.no")}</DataTableCell>
                  <DataTableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          setDraft({
                            scope_type: row.scope_type,
                            scope_id: row.scope_id,
                            protect_inactive: row.protect_inactive,
                            new_license_protection_minutes: row.new_license_protection_minutes,
                            max_auto_duration_minutes: row.max_auto_duration_minutes,
                            allow_manual_override: row.allow_manual_override,
                          })
                        }
                      >
                        {t("common.edit")}
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        aria-label={t("risk.deleteGuardrail")}
                        onClick={() => setDeleteTarget(row)}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </CardContent>
      </Card>

      {caps.canReadEvidence && (
        <Card>
          <CardHeader>
            <CardTitle>{t("risk.escalationsTitle")}</CardTitle>
            <CardDescription>{t("risk.escalationsDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.subjectType")}</DataTableHead>
                  <DataTableHead>{t("risk.rule")}</DataTableHead>
                  <DataTableHead>{t("risk.operation")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.tier")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.violations")}</DataTableHead>
                  <DataTableHead>{t("risk.lastAction")}</DataTableHead>
                  <DataTableHead>{t("risk.resetsAt")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.action")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {escalations.isLoading && <DataTableEmpty colSpan={8} message={t("common.loading")} />}
                {!escalations.isLoading && escalationResult.items.length === 0 && (
                  <DataTableEmpty colSpan={8} message={t("risk.escalationsEmpty")} />
                )}
                {escalationResult.items.map((row) => (
                  <DataTableRow key={`${row.subject_type}:${row.subject_id}:${row.rule_key}:${row.operation}`}>
                    <DataTableCell>
                      <Badge className="bg-slate-100 text-slate-700">{label(t, "subject", row.subject_type)}</Badge>
                      <p className="mt-1 max-w-56 break-all font-mono text-xs text-muted-foreground">
                        {row.subject_id}
                      </p>
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{row.rule_key}</code>
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{row.operation}</code>
                    </DataTableCell>
                    <DataTableCell className="text-right font-semibold tabular-nums">{row.tier}</DataTableCell>
                    <DataTableCell className="text-right tabular-nums">{row.violation_count}</DataTableCell>
                    <DataTableCell>
                      <Badge className={decisionTone(row.last_decision)}>
                        {label(t, "decision", row.last_decision)}
                      </Badge>
                      <p className="mt-1 text-xs text-muted-foreground">
                        {row.last_action ? label(t, "action", row.last_action) : "—"}
                      </p>
                    </DataTableCell>
                    <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(row.reset_at)}
                    </DataTableCell>
                    <DataTableCell className="text-right">
                      {caps.canDispose ? (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setResetTarget(row)
                            setResetReason("")
                            setRevokeRelated(!!row.active_restriction_id)
                          }}
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          {t("risk.resetEscalation")}
                        </Button>
                      ) : null}
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
            <DataTablePagination
              page={escalationPager.page}
              totalPages={escalationResult.totalPages}
              total={escalationResult.total}
              pageSize={escalationPager.pageSize}
              onPageChange={escalationPager.setPage}
              onPageSizeChange={escalationPager.setPageSize}
            />
          </CardContent>
        </Card>
      )}

      <RiskDeviceTransfersSection productId={productId} canViewTransfers={caps.canReadEvidence} />

      <Dialog open={!!draft} onOpenChange={(open) => !open && setDraft(null)}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("risk.editGuardrail")}</DialogTitle>
            <DialogDescription>{t("risk.guardrailsDesc")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {draft && (
              <div className="space-y-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label>{t("risk.scopeType")}</Label>
                    <Select
                      value={draft.scope_type}
                      onValueChange={(value) =>
                        setDraft({
                          ...draft,
                          scope_type: value as RiskScopeType,
                          scope_id: value === "system" ? "" : draft.scope_id,
                        })
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {GUARDRAIL_SCOPES.map((scope) => (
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
                      value={draft.scope_id}
                      disabled={draft.scope_type === "system"}
                      placeholder={t("risk.scopeIdPlaceholder")}
                      onChange={(e) => setDraft({ ...draft, scope_id: e.target.value })}
                    />
                  </div>
                </div>

                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={draft.protect_inactive}
                    onChange={(e) => setDraft({ ...draft, protect_inactive: e.target.checked })}
                    className="mt-0.5 h-4 w-4 rounded border-input"
                  />
                  <span>
                    <span className="font-medium">{t("risk.protectInactive")}</span>
                    <span className="block text-xs text-muted-foreground">{t("risk.protectInactiveHint")}</span>
                  </span>
                </label>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label>{t("risk.newLicenseProtectionMinutes")}</Label>
                    <Input
                      type="number"
                      min={0}
                      max={43200}
                      value={draft.new_license_protection_minutes}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          new_license_protection_minutes: Number(e.target.value) || 0,
                        })
                      }
                    />
                    <p className="text-xs text-muted-foreground">{t("risk.newLicenseProtectionHint")}</p>
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("risk.maxAutoDurationMinutes")}</Label>
                    <Input
                      type="number"
                      min={1}
                      max={129600}
                      value={draft.max_auto_duration_minutes}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          max_auto_duration_minutes: Number(e.target.value) || 1,
                        })
                      }
                    />
                    <p className="text-xs text-muted-foreground">{t("risk.maxAutoDurationHint")}</p>
                  </div>
                </div>

                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={draft.allow_manual_override}
                    onChange={(e) => setDraft({ ...draft, allow_manual_override: e.target.checked })}
                    className="mt-0.5 h-4 w-4 rounded border-input"
                  />
                  <span>
                    <span className="font-medium">{t("risk.allowManualOverride")}</span>
                    <span className="block text-xs text-muted-foreground">{t("risk.allowManualOverrideHint")}</span>
                  </span>
                </label>
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDraft(null)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={submitGuardrail} disabled={saveMut.isPending}>
              <Save className="h-4 w-4" />
              {saveMut.isPending ? t("risk.saving") : t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t("risk.deleteGuardrail")}</DialogTitle>
            <DialogDescription>
              {t("risk.deleteGuardrailDesc", {
                scope: deleteTarget ? label(t, "scope", deleteTarget.scope_type) : "",
                id: deleteTarget?.scope_id || "—",
              })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="destructive"
              onClick={() => deleteTarget && deleteMut.mutate(deleteTarget)}
              disabled={deleteMut.isPending}
            >
              {t("risk.delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!resetTarget} onOpenChange={(open) => !open && setResetTarget(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("risk.resetEscalation")}</DialogTitle>
            <DialogDescription>
              {t("risk.resetEscalationDesc", {
                rule: resetTarget?.rule_key || "",
                subject: resetTarget?.subject_id || "",
              })}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label>{t("risk.reason")}</Label>
                <Textarea
                  value={resetReason}
                  onChange={(e) => setResetReason(e.target.value)}
                  maxLength={500}
                  placeholder={t("risk.resetReasonPlaceholder")}
                />
              </div>
              {resetTarget?.active_restriction_id && (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={revokeRelated}
                    onChange={(e) => setRevokeRelated(e.target.checked)}
                    className="h-4 w-4 rounded border-input"
                  />
                  {t("risk.revokeRelatedRestriction")}
                </label>
              )}
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setResetTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={resetMut.isPending || !resetReason.trim()}
              onClick={() => resetTarget && resetMut.mutate(resetTarget)}
            >
              {resetMut.isPending ? t("risk.saving") : t("risk.resetEscalation")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function EffectiveItem({
  label: title,
  enabled,
  value,
  t,
}: {
  label: string
  enabled?: boolean
  value?: string
  t?: (key: TranslationKeys, params?: Record<string, string | number>) => string
}) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <p className="text-xs text-muted-foreground">{title}</p>
      <p className="mt-1 text-sm font-semibold">
        {value ?? (enabled === undefined ? "—" : t?.(enabled ? "risk.enabled" : "risk.disabled"))}
      </p>
    </div>
  )
}
