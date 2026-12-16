import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Eye, Plus, RotateCcw, Search } from "lucide-react"
import { useEffect, useState } from "react"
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
import { admin, type RiskCaseDetail, type RiskSeverity, type RiskSubjectType } from "@/lib/api"
import { formatDate } from "@/lib/utils"
import { label, RISK_SEVERITIES, riskErrorText, severityTone } from "./shared"

const CASE_STATUSES = ["open", "investigating", "closed"] as const

function createCaseBody(
  values: {
    subjectType: RiskSubjectType
    subjectId: string
    title: string
    severity: RiskSeverity
    summary: string
    eventIds: string
  },
  productId: string,
) {
  const subjectId = values.subjectId.trim()
  return {
    product_id: productId || undefined,
    subject_type: values.subjectType,
    subject_id:
      values.subjectType === "device" && productId && !subjectId.includes(":")
        ? `${productId}:${subjectId}`
        : subjectId,
    title: values.title.trim(),
    severity: values.severity,
    summary: values.summary.trim(),
    event_ids: values.eventIds
      .split(/[\s,]+/)
      .map((id) => id.trim())
      .filter(Boolean),
  }
}

function CreateCaseDialog({ productId, onClose }: { productId: string; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [subjectType, setSubjectType] = useState<RiskSubjectType>("license")
  const [subjectId, setSubjectId] = useState("")
  const [title, setTitle] = useState("")
  const [severity, setSeverity] = useState<RiskSeverity>("medium")
  const [summary, setSummary] = useState("")
  const [eventIds, setEventIds] = useState("")

  const mut = useMutation({
    mutationFn: () =>
      admin.createRiskCase(createCaseBody({ subjectType, subjectId, title, severity, summary, eventIds }, productId)),
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.caseCreated"), "success")
      onClose()
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("risk.createCase")}</DialogTitle>
          <DialogDescription>{t("risk.createCaseDesc")}</DialogDescription>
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
                  {["license", "ip", "device"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {label(t, "subject", v)}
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
                  subjectType === "license"
                    ? t("risk.licenseIdPlaceholder")
                    : subjectType === "ip"
                      ? "203.0.113.10"
                      : t("risk.deviceIdPlaceholder")
                }
              />
              {subjectType === "device" && !productId && (
                <p className="text-xs text-muted-foreground">{t("risk.deviceSubjectRequiresProduct")}</p>
              )}
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label>{t("risk.caseTitle")}</Label>
              <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.severity")}</Label>
              <Select value={severity} onValueChange={(v) => setSeverity(v as RiskSeverity)}>
                <SelectTrigger>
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
            <div className="space-y-1.5">
              <Label>{t("risk.caseEventsOptional")}</Label>
              <Input
                value={eventIds}
                onChange={(e) => setEventIds(e.target.value)}
                placeholder={t("risk.caseEventsPlaceholder")}
              />
            </div>
            <div className="space-y-1.5 sm:col-span-2">
              <Label>{t("risk.summary")}</Label>
              <Textarea value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={4000} />
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button disabled={mut.isPending || !subjectId.trim() || !title.trim()} onClick={() => mut.mutate()}>
            {mut.isPending ? t("risk.saving") : t("common.create")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function CaseDetailDialog({ caseId, onClose }: { caseId: string; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "case", caseId],
    queryFn: () => admin.getRiskCase(caseId),
  })
  const [status, setStatus] = useState<"open" | "investigating" | "closed">("open")
  const [severity, setSeverity] = useState<RiskSeverity>("medium")
  const [assignee, setAssignee] = useState("")
  const [summary, setSummary] = useState("")
  const [resolution, setResolution] = useState("")
  const [note, setNote] = useState("")
  const [initialized, setInitialized] = useState(false)

  useEffect(() => {
    if (!data || initialized) return
    setStatus(data.case.status)
    setSeverity(data.case.severity)
    setAssignee(data.case.assignee_user_id || "")
    setSummary(data.case.summary || "")
    setResolution(data.case.resolution || "")
    setInitialized(true)
  }, [data, initialized])

  const refresh = () => qc.invalidateQueries({ queryKey: ["admin", "risk"] })
  const updateMut = useMutation({
    mutationFn: () =>
      admin.updateRiskCase(caseId, {
        status,
        severity,
        assignee_user_id: assignee.trim(),
        summary: summary.trim(),
        resolution: resolution.trim(),
      }),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      qc.invalidateQueries({ queryKey: ["admin", "risk", "case", caseId] })
      showToast(t("risk.caseUpdated"), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })
  const noteMut = useMutation({
    mutationFn: () => admin.addRiskCaseNote(caseId, note.trim()),
    meta: { ownErrors: true },
    onSuccess: () => {
      setNote("")
      qc.invalidateQueries({ queryKey: ["admin", "risk", "case", caseId] })
      showToast(t("risk.noteAdded"), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-4xl">
        <DialogHeader>
          <DialogTitle>{t("risk.caseDetail")}</DialogTitle>
          <DialogDescription>{data?.case.title || t("common.loading")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {isLoading || !data ? (
            <div className="h-64 animate-pulse rounded-lg bg-muted" />
          ) : (
            <CaseDetailBody
              detail={data}
              status={status}
              severity={severity}
              assignee={assignee}
              summary={summary}
              resolution={resolution}
              note={note}
              onStatus={setStatus}
              onSeverity={setSeverity}
              onAssignee={setAssignee}
              onSummary={setSummary}
              onResolution={setResolution}
              onNote={setNote}
              updating={updateMut.isPending}
              addingNote={noteMut.isPending}
              onSave={() => updateMut.mutate()}
              onAddNote={() => noteMut.mutate()}
            />
          )}
          {error && <p className="text-sm text-destructive">{riskErrorText(error, t)}</p>}
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}

function CaseDetailBody({
  detail,
  status,
  severity,
  assignee,
  summary,
  resolution,
  note,
  onStatus,
  onSeverity,
  onAssignee,
  onSummary,
  onResolution,
  onNote,
  updating,
  addingNote,
  onSave,
  onAddNote,
}: {
  detail: RiskCaseDetail
  status: "open" | "investigating" | "closed"
  severity: RiskSeverity
  assignee: string
  summary: string
  resolution: string
  note: string
  onStatus: (v: "open" | "investigating" | "closed") => void
  onSeverity: (v: RiskSeverity) => void
  onAssignee: (v: string) => void
  onSummary: (v: string) => void
  onResolution: (v: string) => void
  onNote: (v: string) => void
  updating: boolean
  addingNote: boolean
  onSave: () => void
  onAddNote: () => void
}) {
  const { t } = useI18n()
  const c = detail.case
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{label(t, "subject", c.subject_type)}</Badge>
        <code className="text-xs">{c.subject_id}</code>
        <Badge className={severityTone(c.severity)}>{label(t, "severity", c.severity)}</Badge>
        <Badge variant="secondary">{label(t, "caseStatus", c.status)}</Badge>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label>{t("risk.status")}</Label>
          <Select value={status} onValueChange={(v) => onStatus(v as "open" | "investigating" | "closed")}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {CASE_STATUSES.map((v) => (
                <SelectItem key={v} value={v}>
                  {label(t, "caseStatus", v)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1.5">
          <Label>{t("risk.severity")}</Label>
          <Select value={severity} onValueChange={(v) => onSeverity(v as RiskSeverity)}>
            <SelectTrigger>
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
        <div className="space-y-1.5">
          <Label>{t("risk.assigneeUserId")}</Label>
          <Input value={assignee} onChange={(e) => onAssignee(e.target.value)} maxLength={128} />
        </div>
        <div className="space-y-1.5">
          <Label>{t("risk.eventCount")}</Label>
          <div className="flex h-9 items-center rounded-md border px-3 text-sm">{detail.events.length}</div>
        </div>
        <div className="space-y-1.5 sm:col-span-2">
          <Label>{t("risk.summary")}</Label>
          <Textarea value={summary} onChange={(e) => onSummary(e.target.value)} maxLength={4000} />
        </div>
        <div className="space-y-1.5 sm:col-span-2">
          <Label>{t("risk.resolution")}</Label>
          <Textarea
            value={resolution}
            onChange={(e) => onResolution(e.target.value)}
            maxLength={4000}
            placeholder={t("risk.resolutionPlaceholder")}
          />
        </div>
      </div>
      <div className="flex justify-end">
        <Button onClick={onSave} disabled={updating || (status === "closed" && !resolution.trim())}>
          {updating ? t("risk.saving") : t("common.save")}
        </Button>
      </div>

      <div>
        <h3 className="mb-2 text-sm font-semibold">{t("risk.linkedEvents")}</h3>
        <DataTable>
          <DataTableHeader>
            <DataTableRow>
              <DataTableHead>{t("risk.severity")}</DataTableHead>
              <DataTableHead>{t("risk.rule")}</DataTableHead>
              <DataTableHead>{t("risk.decision")}</DataTableHead>
              <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
            </DataTableRow>
          </DataTableHeader>
          <DataTableBody>
            {detail.events.length === 0 && <DataTableEmpty colSpan={4} message={t("risk.noLinkedEvents")} />}
            {detail.events.map((event) => (
              <DataTableRow key={event.id}>
                <DataTableCell>
                  <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                </DataTableCell>
                <DataTableCell>
                  <code className="text-xs">{event.rule_key}</code>
                </DataTableCell>
                <DataTableCell>{label(t, "decision", event.decision)}</DataTableCell>
                <DataTableCell className="text-xs text-muted-foreground">
                  {formatDate(event.last_seen_at)}
                </DataTableCell>
              </DataTableRow>
            ))}
          </DataTableBody>
        </DataTable>
      </div>

      <div>
        <h3 className="mb-2 text-sm font-semibold">{t("risk.notes")}</h3>
        <div className="space-y-2">
          {detail.notes.length === 0 && <p className="text-sm text-muted-foreground">{t("risk.noNotes")}</p>}
          {detail.notes.map((item) => (
            <div key={item.id} className="rounded-md border p-3 text-sm">
              <p className="whitespace-pre-wrap">{item.body}</p>
              <p className="mt-2 text-xs text-muted-foreground">
                {item.author_id || t("risk.administrator")} · {formatDate(item.created_at)}
              </p>
            </div>
          ))}
        </div>
        <div className="mt-3 space-y-2">
          <Textarea
            value={note}
            onChange={(e) => onNote(e.target.value)}
            maxLength={4000}
            placeholder={t("risk.addNote")}
          />
          <div className="flex justify-end">
            <Button variant="outline" onClick={onAddNote} disabled={addingNote || !note.trim()}>
              {addingNote ? t("risk.saving") : t("risk.addNoteAction")}
            </Button>
          </div>
        </div>
      </div>
    </div>
  )
}

export function RiskCasesTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const [draft, setDraft] = useState({ status: "all", severity: "", subject_type: "" })
  const [filters, setFilters] = useState(draft)
  const [creating, setCreating] = useState(false)
  const [viewing, setViewing] = useState<string | null>(null)
  const pg = useServerPagination(20, [productId, filters])

  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "cases", productId, filters, pg.page, pg.pageSize],
    queryFn: () =>
      admin.listRiskCases({
        product_id: productId || undefined,
        status: filters.status,
        severity: filters.severity || undefined,
        subject_type: filters.subject_type || undefined,
        ...pg.params,
      }),
  })
  const { items: cases, total, totalPages } = pg.from(data, data?.cases)

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="flex flex-wrap items-end gap-3 p-4">
          <div className="w-40 space-y-1">
            <Label>{t("risk.status")}</Label>
            <Select value={draft.status} onValueChange={(v) => setDraft((f) => ({ ...f, status: v }))}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("common.all")}</SelectItem>
                {CASE_STATUSES.map((v) => (
                  <SelectItem key={v} value={v}>
                    {label(t, "caseStatus", v)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="w-40 space-y-1">
            <Label>{t("risk.severity")}</Label>
            <Select
              value={draft.severity || "all"}
              onValueChange={(v) => setDraft((f) => ({ ...f, severity: v === "all" ? "" : v }))}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("common.all")}</SelectItem>
                {RISK_SEVERITIES.map((v) => (
                  <SelectItem key={v} value={v}>
                    {label(t, "severity", v)}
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
                {["license", "ip", "device"].map((v) => (
                  <SelectItem key={v} value={v}>
                    {label(t, "subject", v)}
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
              const empty = { status: "all", severity: "", subject_type: "" }
              setDraft(empty)
              setFilters(empty)
            }}
          >
            <RotateCcw className="h-4 w-4" /> {t("risk.clear")}
          </Button>
          <Button className="ml-auto" onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" /> {t("risk.createCase")}
          </Button>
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
                    <DataTableHead>{t("risk.caseTitle")}</DataTableHead>
                    <DataTableHead>{t("risk.subject")}</DataTableHead>
                    <DataTableHead>{t("risk.severity")}</DataTableHead>
                    <DataTableHead>{t("risk.status")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.eventCount")}</DataTableHead>
                    <DataTableHead>{t("risk.updated")}</DataTableHead>
                    <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {cases.length === 0 && <DataTableEmpty colSpan={7} message={t("risk.casesEmpty")} />}
                  {cases.map((row) => (
                    <DataTableRow key={row.id}>
                      <DataTableCell className="max-w-sm">
                        <p className="truncate font-medium">{row.title}</p>
                        <p className="text-xs text-muted-foreground">{row.id.slice(0, 12)}</p>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge variant="outline">{label(t, "subject", row.subject_type)}</Badge>
                        <p className="mt-1 max-w-48 truncate font-mono text-xs">{row.subject_id}</p>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge className={severityTone(row.severity)}>{label(t, "severity", row.severity)}</Badge>
                      </DataTableCell>
                      <DataTableCell>{label(t, "caseStatus", row.status)}</DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{row.event_count || 0}</DataTableCell>
                      <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatDate(row.updated_at)}
                      </DataTableCell>
                      <DataTableCell>
                        <div className="flex justify-end">
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("risk.viewCase")}
                            onClick={() => setViewing(row.id)}
                          >
                            <Eye className="h-4 w-4" />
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
      {creating && <CreateCaseDialog productId={productId} onClose={() => setCreating(false)} />}
      {viewing && <CaseDetailDialog caseId={viewing} onClose={() => setViewing(null)} />}
    </div>
  )
}
