import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Plus, Save, Trash2 } from "lucide-react"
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
import { type TranslationKeys, useI18n } from "@/i18n"
import {
  admin,
  type DeviceTransferAction,
  type DeviceTransferDecision,
  type DeviceTransferPolicy,
  type DeviceTransferPolicyInput,
  type RiskScopeType,
} from "@/lib/api"
import { formatDate } from "@/lib/utils"
import { label, riskErrorText } from "./shared"

const SCOPES: RiskScopeType[] = ["system", "product", "plan", "license"]
const ACTIONS: DeviceTransferAction[] = ["deny", "review"]

type TransferDraft = DeviceTransferPolicyInput

function draftFrom(
  scopeType: RiskScopeType,
  scopeId: string,
  base: Pick<
    DeviceTransferPolicy,
    "allow_transfer" | "cooldown_seconds" | "quota_limit" | "quota_window_minutes" | "over_limit_action"
  >,
): TransferDraft {
  return {
    scope_type: scopeType,
    scope_id: scopeType === "system" ? "" : scopeId,
    allow_transfer: base.allow_transfer,
    cooldown_seconds: base.cooldown_seconds,
    quota_limit: base.quota_limit,
    quota_window_minutes: base.quota_window_minutes,
    over_limit_action: base.over_limit_action,
  }
}

function decisionTone(decision: DeviceTransferDecision): string {
  switch (decision) {
    case "allowed":
      return "bg-emerald-100 text-emerald-800"
    case "review_required":
      return "bg-orange-100 text-orange-800"
    default:
      return "bg-red-100 text-red-800"
  }
}

export function RiskDeviceTransfersSection({
  productId,
  canViewTransfers = false,
}: {
  productId: string
  canViewTransfers?: boolean
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [draft, setDraft] = useState<TransferDraft | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<DeviceTransferPolicy | null>(null)
  const eventsPager = useServerPagination(10, { productId })

  const policies = useQuery({
    queryKey: ["admin", "risk", "device-transfer-policies", productId],
    queryFn: () => admin.listDeviceTransferPolicies({ product_id: productId || undefined }),
  })
  const events = useQuery({
    enabled: canViewTransfers,
    queryKey: ["admin", "risk", "device-transfers", productId, eventsPager.params],
    queryFn: () =>
      admin.listDeviceTransfers({
        product_id: productId || undefined,
        ...eventsPager.params,
      }),
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["admin", "risk"] })
    qc.invalidateQueries({ queryKey: ["admin", "license"] })
  }

  const saveMut = useMutation({
    mutationFn: (input: DeviceTransferPolicyInput) => admin.upsertDeviceTransferPolicy(input),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("risk.deviceTransferPolicySaved"), "success")
      setDraft(null)
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const deleteMut = useMutation({
    mutationFn: (policy: DeviceTransferPolicy) => admin.deleteDeviceTransferPolicy(policy.scope_type, policy.scope_id),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("risk.deviceTransferPolicyDeleted"), "success")
      setDeleteTarget(null)
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const rows = policies.data?.policies ?? []
  const effective = policies.data?.effective
  const eventResult = eventsPager.from(events.data, events.data?.transfers)

  const openCreate = () => {
    const scopeType: RiskScopeType = productId ? "product" : "system"
    const base = policies.data?.effective ?? policies.data?.defaults
    if (!base) return
    setDraft(draftFrom(scopeType, productId, base))
  }

  const submit = () => {
    if (!draft) return
    const scopeId = draft.scope_type === "system" ? "" : draft.scope_id.trim()
    if (
      (draft.scope_type !== "system" && !scopeId) ||
      draft.cooldown_seconds < 0 ||
      draft.cooldown_seconds > 2592000 ||
      draft.quota_limit < 0 ||
      draft.quota_limit > 1000 ||
      draft.quota_window_minutes < 1 ||
      draft.quota_window_minutes > 43200
    ) {
      showToast(t("risk.deviceTransferRangeInvalid"), "error")
      return
    }
    saveMut.mutate({ ...draft, scope_id: scopeId })
  }

  const quotaText = (limit: number, window: number) =>
    limit === 0 ? t("risk.deviceTransferUnlimited") : t("risk.deviceTransferQuotaValue", { limit, minutes: window })

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>{t("risk.deviceTransfersTitle")}</CardTitle>
            <CardDescription>{t("risk.deviceTransfersDesc")}</CardDescription>
          </div>
          <Button onClick={openCreate}>
            <Plus className="h-4 w-4" />
            {t("risk.addDeviceTransferPolicy")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {effective && (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Summary
                title={t("risk.deviceTransferAllowed")}
                value={effective.allow_transfer ? t("risk.enabled") : t("risk.disabled")}
              />
              <Summary
                title={t("risk.deviceTransferCooldown")}
                value={t("risk.deviceTransferSeconds", { count: effective.cooldown_seconds })}
              />
              <Summary
                title={t("risk.deviceTransferQuota")}
                value={quotaText(effective.quota_limit, effective.quota_window_minutes)}
              />
              <Summary
                title={t("risk.deviceTransferOverLimit")}
                value={
                  effective.quota_limit > 0
                    ? t(`risk.deviceTransferAction.${effective.over_limit_action}` as TranslationKeys)
                    : "—"
                }
              />
            </div>
          )}

          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.scopeType")}</DataTableHead>
                <DataTableHead>{t("risk.scopeId")}</DataTableHead>
                <DataTableHead>{t("risk.deviceTransferAllowed")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.deviceTransferCooldown")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.deviceTransferQuota")}</DataTableHead>
                <DataTableHead>{t("risk.deviceTransferOverLimit")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.action")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {policies.isLoading && <DataTableEmpty colSpan={7} message={t("common.loading")} />}
              {!policies.isLoading && rows.length === 0 && (
                <DataTableEmpty colSpan={7} message={t("risk.deviceTransfersEmpty")} />
              )}
              {rows.map((row) => (
                <DataTableRow key={`${row.scope_type}:${row.scope_id}`}>
                  <DataTableCell>
                    <Badge className="bg-slate-100 text-slate-700">{label(t, "scope", row.scope_type)}</Badge>
                  </DataTableCell>
                  <DataTableCell>
                    <code className="text-xs">{row.scope_id || "—"}</code>
                  </DataTableCell>
                  <DataTableCell>{row.allow_transfer ? t("common.yes") : t("common.no")}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{row.cooldown_seconds}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">
                    {quotaText(row.quota_limit, row.quota_window_minutes)}
                  </DataTableCell>
                  <DataTableCell>
                    {row.quota_limit > 0
                      ? t(`risk.deviceTransferAction.${row.over_limit_action}` as TranslationKeys)
                      : "—"}
                  </DataTableCell>
                  <DataTableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setDraft(draftFrom(row.scope_type, row.scope_id, row))}
                      >
                        {t("common.edit")}
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        aria-label={t("risk.deleteDeviceTransferPolicy")}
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

      {canViewTransfers && (
        <Card>
          <CardHeader>
            <CardTitle>{t("risk.deviceTransferEventsTitle")}</CardTitle>
            <CardDescription>{t("risk.deviceTransferEventsDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.createdAt")}</DataTableHead>
                  <DataTableHead>{t("risk.license")}</DataTableHead>
                  <DataTableHead>{t("risk.deviceRef")}</DataTableHead>
                  <DataTableHead>{t("risk.ip")}</DataTableHead>
                  <DataTableHead>{t("risk.deviceTransferPolicy")}</DataTableHead>
                  <DataTableHead>{t("risk.decision")}</DataTableHead>
                  <DataTableHead>{t("risk.reason")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {events.isLoading && <DataTableEmpty colSpan={7} message={t("common.loading")} />}
                {!events.isLoading && eventResult.items.length === 0 && (
                  <DataTableEmpty colSpan={7} message={t("risk.deviceTransferEventsEmpty")} />
                )}
                {eventResult.items.map((row) => (
                  <DataTableRow key={row.id}>
                    <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(row.created_at)}
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{row.license_id}</code>
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{row.device_ref || "—"}</code>
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{row.ip_address || "—"}</code>
                    </DataTableCell>
                    <DataTableCell className="text-xs">
                      {row.policy_scope_type
                        ? `${label(t, "scope", row.policy_scope_type)}${row.policy_scope_id ? ` · ${row.policy_scope_id}` : ""}`
                        : "—"}
                    </DataTableCell>
                    <DataTableCell>
                      <Badge className={decisionTone(row.decision)}>
                        {t(`risk.deviceTransferDecision.${row.decision}` as TranslationKeys)}
                      </Badge>
                    </DataTableCell>
                    <DataTableCell className="text-xs">
                      {row.reason_code ? t(`risk.deviceTransferReason.${row.reason_code}` as TranslationKeys) : "—"}
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
            <DataTablePagination
              page={eventsPager.page}
              totalPages={eventResult.totalPages}
              total={eventResult.total}
              pageSize={eventsPager.pageSize}
              onPageChange={eventsPager.setPage}
              onPageSizeChange={eventsPager.setPageSize}
            />
          </CardContent>
        </Card>
      )}

      <Dialog open={!!draft} onOpenChange={(open) => !open && setDraft(null)}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("risk.editDeviceTransferPolicy")}</DialogTitle>
            <DialogDescription>{t("risk.deviceTransfersDesc")}</DialogDescription>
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
                        {SCOPES.map((scope) => (
                          <SelectItem key={scope} value={scope}>
                            {label(t, "scope", scope)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  {draft.scope_type !== "system" && (
                    <div className="space-y-1.5">
                      <Label>{t("risk.scopeId")}</Label>
                      <Input
                        value={draft.scope_id}
                        onChange={(e) => setDraft({ ...draft, scope_id: e.target.value })}
                        maxLength={120}
                      />
                    </div>
                  )}
                </div>

                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={draft.allow_transfer}
                    onChange={(e) => setDraft({ ...draft, allow_transfer: e.target.checked })}
                    className="h-4 w-4 rounded border-input"
                  />
                  {t("risk.deviceTransferAllowed")}
                </label>

                <div className="grid gap-4 sm:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label>{t("risk.deviceTransferCooldown")}</Label>
                    <Input
                      type="number"
                      min={0}
                      max={2592000}
                      value={draft.cooldown_seconds}
                      onChange={(e) =>
                        setDraft({ ...draft, cooldown_seconds: Number.parseInt(e.target.value || "0", 10) })
                      }
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("risk.deviceTransferQuota")}</Label>
                    <Input
                      type="number"
                      min={0}
                      max={1000}
                      value={draft.quota_limit}
                      onChange={(e) => setDraft({ ...draft, quota_limit: Number.parseInt(e.target.value || "0", 10) })}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("risk.deviceTransferQuotaWindow")}</Label>
                    <Input
                      type="number"
                      min={1}
                      max={43200}
                      value={draft.quota_window_minutes}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          quota_window_minutes: Number.parseInt(e.target.value || "1", 10),
                        })
                      }
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>{t("risk.deviceTransferOverLimit")}</Label>
                  <Select
                    value={draft.over_limit_action}
                    onValueChange={(value) => setDraft({ ...draft, over_limit_action: value as DeviceTransferAction })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {ACTIONS.map((action) => (
                        <SelectItem key={action} value={action}>
                          {t(`risk.deviceTransferAction.${action}` as TranslationKeys)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDraft(null)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={submit} disabled={saveMut.isPending}>
              <Save className="h-4 w-4" />
              {saveMut.isPending ? t("risk.saving") : t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t("risk.deleteDeviceTransferPolicy")}</DialogTitle>
            <DialogDescription>
              {t("risk.deleteDeviceTransferPolicyDesc", {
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
    </div>
  )
}

function Summary({ title, value }: { title: string; value: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <p className="text-xs text-muted-foreground">{title}</p>
      <p className="mt-1 text-sm font-semibold">{value}</p>
    </div>
  )
}
