import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Ban, Pencil, Plus, RotateCcw, Search, Trash2 } from "lucide-react"
import { useState } from "react"
import { showToast } from "@/components/toast"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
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
import { useI18n } from "@/i18n"
import { admin, type RiskIPLabel, type RiskRestriction, type RiskScopeType, type RiskSubjectType } from "@/lib/api"
import { riskCapabilities } from "@/lib/risk-access"
import { formatDate } from "@/lib/utils"
import { RevokeRestrictionDialog, RiskRestrictionDialog } from "./restriction-dialogs"
import { label, RISK_SCOPES, RISK_SUBJECTS, riskErrorText } from "./shared"

type LabelForm = {
  scope_type: RiskScopeType
  scope_id: string
  label: "trusted_egress" | "shared_nat" | "watch"
  cidr: string
  note: string
  expires_at: string
}

const EMPTY_LABEL: LabelForm = {
  scope_type: "system",
  scope_id: "",
  label: "trusted_egress",
  cidr: "",
  note: "",
  expires_at: "",
}

function LabelDialog({
  editing,
  productId,
  onClose,
}: {
  editing: RiskIPLabel | null
  productId: string
  onClose: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [form, setForm] = useState<LabelForm>(() =>
    editing
      ? {
          scope_type: editing.scope_type,
          scope_id: editing.scope_id,
          label: editing.label,
          cidr: editing.cidr,
          note: editing.note || "",
          expires_at: editing.expires_at ? editing.expires_at.slice(0, 16) : "",
        }
      : { ...EMPTY_LABEL, scope_type: productId ? "product" : "system", scope_id: productId },
  )

  const expiresISO = form.expires_at ? new Date(form.expires_at).toISOString() : ""

  const mut = useMutation({
    mutationFn: () => {
      if (!form.cidr.trim()) throw new Error(t("risk.cidrRequired"))
      if (editing) {
        return admin.updateRiskNetworkLabel(editing.id, {
          label: form.label,
          cidr: form.cidr.trim(),
          note: form.note.trim(),
          ...(expiresISO ? { expires_at: expiresISO } : { clear_expires_at: true }),
        })
      }
      return admin.createRiskNetworkLabel({
        scope_type: form.scope_type,
        scope_id: form.scope_type === "system" ? "" : form.scope_id.trim(),
        label: form.label,
        cidr: form.cidr.trim(),
        note: form.note.trim(),
        expires_at: expiresISO || undefined,
      })
    },
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(editing ? t("risk.labelUpdated") : t("risk.labelCreated"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{editing ? t("risk.editLabel") : t("risk.createLabel")}</DialogTitle>
          <DialogDescription>{t("risk.labelDesc")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{t("risk.scopeType")}</Label>
              <Select
                value={form.scope_type}
                disabled={!!editing}
                onValueChange={(v) =>
                  setForm((f) => ({
                    ...f,
                    scope_type: v as RiskScopeType,
                    scope_id: v === "system" ? "" : f.scope_id || productId,
                  }))
                }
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
                value={form.scope_id}
                disabled={!!editing || form.scope_type === "system"}
                onChange={(e) => setForm((f) => ({ ...f, scope_id: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.label")}</Label>
              <Select
                value={form.label}
                onValueChange={(v) => setForm((f) => ({ ...f, label: v as LabelForm["label"] }))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["trusted_egress", "shared_nat", "watch"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {t(`risk.labelType.${v}` as Parameters<typeof t>[0])}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.cidr")}</Label>
              <Input
                value={form.cidr}
                onChange={(e) => setForm((f) => ({ ...f, cidr: e.target.value }))}
                placeholder="203.0.113.0/24"
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.expiresAtOptional")}</Label>
              <Input
                type="datetime-local"
                value={form.expires_at}
                onChange={(e) => setForm((f) => ({ ...f, expires_at: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label>{t("risk.note")}</Label>
              <Textarea
                value={form.note}
                onChange={(e) => setForm((f) => ({ ...f, note: e.target.value }))}
                maxLength={500}
              />
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button disabled={mut.isPending} onClick={() => mut.mutate()}>
            {mut.isPending ? t("risk.saving") : t("common.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function DeleteLabelDialog({ item, onClose }: { item: RiskIPLabel; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const mut = useMutation({
    mutationFn: () => admin.deleteRiskNetworkLabel(item.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.labelDeleted"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })
  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t("risk.deleteLabel")}</DialogTitle>
          <DialogDescription>{t("risk.deleteLabelDesc", { cidr: item.cidr, label: item.label })}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" disabled={mut.isPending} onClick={() => mut.mutate()}>
            {mut.isPending ? t("risk.saving") : t("common.delete")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function CreateRestrictionTargetDialog({
  productId,
  onClose,
  onNext,
}: {
  productId: string
  onClose: () => void
  onNext: (subjectType: RiskSubjectType, subjectId: string) => void
}) {
  const { t } = useI18n()
  const [subjectType, setSubjectType] = useState<RiskSubjectType>("license")
  const [subjectId, setSubjectId] = useState("")
  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("risk.addRestriction")}</DialogTitle>
          <DialogDescription>{t("risk.chooseRestrictionTarget")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{t("risk.subjectType")}</Label>
              <Select value={subjectType} onValueChange={(v) => setSubjectType(v as RiskSubjectType)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {RISK_SUBJECTS.filter((s) => s !== "activation").map((s) => (
                    <SelectItem key={s} value={s}>
                      {label(t, "subject", s)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.subjectId")}</Label>
              <Input
                value={subjectId}
                onChange={(e) => setSubjectId(e.target.value)}
                placeholder={
                  subjectType === "ip"
                    ? "203.0.113.10"
                    : subjectType === "device"
                      ? "device-ref"
                      : t("risk.licenseIdPlaceholder")
                }
              />
            </div>
          </div>
          {subjectType === "device" && (
            <p className="mt-3 text-xs text-muted-foreground">{t("risk.deviceRestrictionProductHint")}</p>
          )}
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            disabled={!subjectId.trim() || (subjectType === "device" && !productId)}
            onClick={() => onNext(subjectType, subjectId.trim())}
          >
            {t("risk.next")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RiskNetworkTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const [editingLabel, setEditingLabel] = useState<RiskIPLabel | null>(null)
  const [creatingLabel, setCreatingLabel] = useState(false)
  const [deletingLabel, setDeletingLabel] = useState<RiskIPLabel | null>(null)
  const [target, setTarget] = useState<{ subjectType: RiskSubjectType; subjectId: string } | null>(null)
  const [choosingTarget, setChoosingTarget] = useState(false)
  const [revoking, setRevoking] = useState<RiskRestriction | null>(null)

  const labelPg = useServerPagination(20, [productId])
  const labelsQuery = useQuery({
    queryKey: ["admin", "risk", "labels", productId, labelPg.page, labelPg.pageSize],
    queryFn: () =>
      admin.listRiskNetworkLabels({
        product_id: productId || undefined,
        ...labelPg.params,
      }),
  })
  const {
    items: labels,
    total: labelTotal,
    totalPages: labelPages,
  } = labelPg.from(labelsQuery.data, labelsQuery.data?.labels)

  const [draft, setDraft] = useState({ status: "active", subject_type: "" })
  const [filters, setFilters] = useState(draft)
  const restrictionPg = useServerPagination(20, [productId, filters])
  const restrictionsQuery = useQuery({
    enabled: caps.canReadEvidence,
    queryKey: ["admin", "risk", "restrictions", productId, filters, restrictionPg.page, restrictionPg.pageSize],
    queryFn: () =>
      admin.listRiskRestrictions({
        product_id: productId || undefined,
        status: filters.status as "all" | "active" | "expired" | "revoked",
        subject_type: (filters.subject_type || undefined) as RiskSubjectType | undefined,
        ...restrictionPg.params,
      }),
  })
  const {
    items: restrictions,
    total: restrictionTotal,
    totalPages: restrictionPages,
  } = restrictionPg.from(restrictionsQuery.data, restrictionsQuery.data?.restrictions)

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div>
            <CardTitle>{t("risk.labelsTitle")}</CardTitle>
            <p className="mt-1 text-sm text-muted-foreground">{t("risk.labelsDesc")}</p>
          </div>
          <Button onClick={() => setCreatingLabel(true)}>
            <Plus className="h-4 w-4" /> {t("risk.createLabel")}
          </Button>
        </CardHeader>
        <CardContent className="p-0">
          {labelsQuery.isLoading ? (
            <div className="h-48 animate-pulse bg-muted" />
          ) : (
            <>
              <DataTable className="rounded-none border-0">
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("risk.cidr")}</DataTableHead>
                    <DataTableHead>{t("risk.label")}</DataTableHead>
                    <DataTableHead>{t("risk.scope")}</DataTableHead>
                    <DataTableHead>{t("risk.note")}</DataTableHead>
                    <DataTableHead>{t("risk.expiresAt")}</DataTableHead>
                    <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {labels.length === 0 && <DataTableEmpty colSpan={6} message={t("risk.labelsEmpty")} />}
                  {labels.map((item) => (
                    <DataTableRow key={item.id}>
                      <DataTableCell>
                        <code className="text-xs">{item.cidr}</code>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge variant={item.label === "trusted_egress" ? "default" : "secondary"}>
                          {t(`risk.labelType.${item.label}` as Parameters<typeof t>[0])}
                        </Badge>
                      </DataTableCell>
                      <DataTableCell>
                        {label(t, "scope", item.scope_type)}
                        <p className="max-w-40 truncate font-mono text-xs text-muted-foreground">
                          {item.scope_id || "-"}
                        </p>
                      </DataTableCell>
                      <DataTableCell className="max-w-xs truncate text-muted-foreground">
                        {item.note || "-"}
                      </DataTableCell>
                      <DataTableCell className="text-xs text-muted-foreground">
                        {item.expires_at ? formatDate(item.expires_at) : t("risk.never")}
                      </DataTableCell>
                      <DataTableCell>
                        <div className="flex justify-end gap-0.5">
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => setEditingLabel(item)}
                            title={t("common.edit")}
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => setDeletingLabel(item)}
                            title={t("common.delete")}
                          >
                            <Trash2 className="h-4 w-4 text-destructive" />
                          </Button>
                        </div>
                      </DataTableCell>
                    </DataTableRow>
                  ))}
                </DataTableBody>
              </DataTable>
              {labelTotal > 0 && (
                <DataTablePagination
                  page={labelPg.page}
                  totalPages={labelPages}
                  total={labelTotal}
                  pageSize={labelPg.pageSize}
                  onPageChange={labelPg.setPage}
                  onPageSizeChange={labelPg.setPageSize}
                />
              )}
            </>
          )}
        </CardContent>
      </Card>
      {caps.canReadEvidence && (
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle>{t("risk.restrictionsTitle")}</CardTitle>
              <p className="mt-1 text-sm text-muted-foreground">{t("risk.restrictionsDesc")}</p>
            </div>
            {caps.canDispose && (
              <Button onClick={() => setChoosingTarget(true)}>
                <Ban className="h-4 w-4" /> {t("risk.addRestriction")}
              </Button>
            )}
          </CardHeader>
          <CardContent className="space-y-4 p-4">
            <div className="flex flex-wrap items-end gap-3">
              <div className="w-40 space-y-1">
                <Label>{t("risk.status")}</Label>
                <Select value={draft.status} onValueChange={(v) => setDraft((f) => ({ ...f, status: v }))}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {["active", "all", "expired", "revoked"].map((v) => (
                      <SelectItem key={v} value={v}>
                        {v === "all" ? t("common.all") : t(`risk.restrictionStatus.${v}` as Parameters<typeof t>[0])}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="w-40 space-y-1">
                <Label>{t("risk.subjectType")}</Label>
                <Select
                  value={draft.subject_type || "all"}
                  onValueChange={(v) => setDraft((f) => ({ ...f, subject_type: v === "all" ? "" : v }))}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">{t("common.all")}</SelectItem>
                    {RISK_SUBJECTS.map((s) => (
                      <SelectItem key={s} value={s}>
                        {label(t, "subject", s)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <Button onClick={() => setFilters(draft)}>
                <Search className="h-4 w-4" /> {t("common.filter")}
              </Button>
              <Button
                variant="outline"
                onClick={() => {
                  const empty = { status: "active", subject_type: "" }
                  setDraft(empty)
                  setFilters(empty)
                }}
              >
                <RotateCcw className="h-4 w-4" /> {t("risk.clear")}
              </Button>
            </div>
            {restrictionsQuery.error && (
              <p className="text-sm text-destructive">{riskErrorText(restrictionsQuery.error, t)}</p>
            )}
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.subject")}</DataTableHead>
                  <DataTableHead>{t("risk.action")}</DataTableHead>
                  <DataTableHead>{t("risk.reason")}</DataTableHead>
                  <DataTableHead>{t("risk.source")}</DataTableHead>
                  <DataTableHead>{t("risk.status")}</DataTableHead>
                  <DataTableHead>{t("risk.expiresAt")}</DataTableHead>
                  <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {restrictions.length === 0 && <DataTableEmpty colSpan={7} message={t("risk.restrictionsEmpty")} />}
                {restrictions.map((item) => (
                  <DataTableRow key={item.id}>
                    <DataTableCell>
                      <Badge variant="outline">{label(t, "subject", item.subject_type)}</Badge>
                      <p className="mt-1 max-w-52 truncate font-mono text-xs">{item.subject_id}</p>
                    </DataTableCell>
                    <DataTableCell>{label(t, "action", item.action)}</DataTableCell>
                    <DataTableCell className="max-w-xs truncate" title={item.reason}>
                      {item.reason}
                    </DataTableCell>
                    <DataTableCell>{item.source}</DataTableCell>
                    <DataTableCell>{item.status}</DataTableCell>
                    <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(item.expires_at)}
                    </DataTableCell>
                    <DataTableCell>
                      <div className="flex justify-end">
                        {caps.canDispose && item.status === "active" && (
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("risk.revokeRestriction")}
                            onClick={() => setRevoking(item)}
                          >
                            <Ban className="h-4 w-4 text-destructive" />
                          </Button>
                        )}
                      </div>
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
            {restrictionTotal > 0 && (
              <DataTablePagination
                page={restrictionPg.page}
                totalPages={restrictionPages}
                total={restrictionTotal}
                pageSize={restrictionPg.pageSize}
                onPageChange={restrictionPg.setPage}
                onPageSizeChange={restrictionPg.setPageSize}
              />
            )}
          </CardContent>
        </Card>
      )}
      {creatingLabel && <LabelDialog editing={null} productId={productId} onClose={() => setCreatingLabel(false)} />}
      {editingLabel && (
        <LabelDialog editing={editingLabel} productId={productId} onClose={() => setEditingLabel(null)} />
      )}
      {deletingLabel && <DeleteLabelDialog item={deletingLabel} onClose={() => setDeletingLabel(null)} />}
      {choosingTarget && (
        <CreateRestrictionTargetDialog
          productId={productId}
          onClose={() => setChoosingTarget(false)}
          onNext={(subjectType, subjectId) => {
            setChoosingTarget(false)
            setTarget({ subjectType, subjectId })
          }}
        />
      )}
      {target && (
        <RiskRestrictionDialog
          open
          onClose={() => setTarget(null)}
          subjectType={target.subjectType}
          subjectId={target.subjectId}
          productId={productId || undefined}
        />
      )}
      {revoking && <RevokeRestrictionDialog restriction={revoking} onClose={() => setRevoking(null)} />}
    </div>
  )
}
