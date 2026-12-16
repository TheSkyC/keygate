import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckCheck, CheckCircle2, Download, Eye, RotateCcw, Search, XCircle } from "lucide-react"
import { useState } from "react"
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
import { useAuth } from "@/hooks/use-auth"
import { useI18n } from "@/i18n"
import { admin, type RiskEvent } from "@/lib/api"
import { riskCapabilities } from "@/lib/risk-access"
import { formatDate } from "@/lib/utils"
import { decisionTone, label, prettyJSON, RISK_DECISIONS, RISK_SEVERITIES, riskErrorText, severityTone } from "./shared"

type EventFilters = {
  status: string
  severity: string
  decision: string
  rule_key: string
  ip: string
  device_ref: string
  license_id: string
  from: string
  to: string
}

const EMPTY_FILTERS: EventFilters = {
  status: "all",
  severity: "",
  decision: "",
  rule_key: "",
  ip: "",
  device_ref: "",
  license_id: "",
  from: "",
  to: "",
}

function localToISO(value: string): string {
  if (!value) return ""
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toISOString()
}

function EventDetailDialog({
  eventId,
  canReadEvidence,
  canTriage,
  onClose,
  onAck,
  onAction,
}: {
  eventId: string
  canReadEvidence: boolean
  canTriage: boolean
  onClose: () => void
  onAck: (event: RiskEvent) => void
  onAction: (event: RiskEvent, action: "resolve" | "dismiss") => void
}) {
  const { t } = useI18n()
  const { data: event, isLoading } = useQuery({
    queryKey: ["admin", "risk", "event", eventId],
    queryFn: () => admin.getRiskEvent(eventId),
  })

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("risk.eventDetail")}</DialogTitle>
          <DialogDescription>{event ? event.rule_key : t("common.loading")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {isLoading || !event ? (
            <div className="h-48 animate-pulse rounded-lg bg-muted" />
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap gap-2">
                <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                <Badge className={decisionTone(event.decision)}>{label(t, "decision", event.decision)}</Badge>
                <Badge variant="outline">{label(t, "status", event.status)}</Badge>
                <Badge variant="secondary">+{event.score_delta} / 100</Badge>
              </div>
              <div className="grid gap-3 text-sm sm:grid-cols-2">
                <div>
                  <p className="text-muted-foreground">{t("risk.eventId")}</p>
                  <code className="text-xs break-all">{event.id}</code>
                </div>
                <div>
                  <p className="text-muted-foreground">{t("risk.reasonCode")}</p>
                  <code className="text-xs">{event.reason_code || "-"}</code>
                </div>
                {canReadEvidence && (
                  <>
                    <div>
                      <p className="text-muted-foreground">{t("risk.license")}</p>
                      <code className="text-xs break-all">{event.license_id || "-"}</code>
                    </div>
                    <div>
                      <p className="text-muted-foreground">{t("risk.ip")}</p>
                      <code className="text-xs break-all">{event.ip_address || "-"}</code>
                    </div>
                    <div>
                      <p className="text-muted-foreground">{t("risk.deviceRef")}</p>
                      <code className="text-xs break-all">{event.device_ref || "-"}</code>
                    </div>
                  </>
                )}
                <div>
                  <p className="text-muted-foreground">{t("risk.occurrences")}</p>
                  <p>{event.occurrences}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">{t("risk.firstSeen")}</p>
                  <p>{formatDate(event.first_seen_at)}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">{t("risk.lastSeen")}</p>
                  <p>{formatDate(event.last_seen_at)}</p>
                </div>
              </div>
              {canReadEvidence && event.internal_reason && (
                <div>
                  <p className="mb-1 text-sm font-medium">{t("risk.internalReason")}</p>
                  <p className="rounded-md bg-muted p-3 text-sm">{event.internal_reason}</p>
                </div>
              )}
              {canReadEvidence && (
                <div>
                  <p className="mb-1 text-sm font-medium">{t("risk.context")}</p>
                  <pre className="max-h-64 overflow-auto rounded-md bg-muted p-3 text-xs">
                    {prettyJSON(event.context || {})}
                  </pre>
                </div>
              )}
              {canReadEvidence && (event.resolved_at || event.resolution_note) && (
                <div className="rounded-md border p-3 text-sm">
                  <p className="font-medium">{t("risk.disposition")}</p>
                  <p className="mt-1 text-muted-foreground">
                    {event.resolved_by || "-"}
                    {event.resolved_at ? ` · ${formatDate(event.resolved_at)}` : ""}
                  </p>
                  {event.resolution_note && <p className="mt-2">{event.resolution_note}</p>}
                </div>
              )}
            </div>
          )}
        </DialogBody>
        {canTriage && event && event.status !== "resolved" && event.status !== "dismissed" && (
          <DialogFooter>
            {event.status === "open" && (
              <Button variant="outline" onClick={() => onAck(event)}>
                <CheckCheck className="h-4 w-4" /> {t("risk.acknowledge")}
              </Button>
            )}
            <Button variant="outline" onClick={() => onAction(event, "dismiss")}>
              <XCircle className="h-4 w-4" /> {t("risk.dismiss")}
            </Button>
            <Button variant="destructive" onClick={() => onAction(event, "resolve")}>
              <CheckCircle2 className="h-4 w-4" /> {t("risk.resolve")}
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  )
}

function EventActionDialog({
  event,
  action,
  pending,
  onClose,
  onSubmit,
}: {
  event: RiskEvent
  action: "resolve" | "dismiss"
  pending: boolean
  onClose: () => void
  onSubmit: (reason: string, note: string) => void
}) {
  const { t } = useI18n()
  const [reason, setReason] = useState("")
  const [note, setNote] = useState("")

  return (
    <Dialog open onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{action === "resolve" ? t("risk.resolveEvent") : t("risk.dismissEvent")}</DialogTitle>
          <DialogDescription>{event.rule_key}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label>{t("risk.reason")}</Label>
              <Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("risk.note")}</Label>
              <Textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} />
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            variant={action === "resolve" ? "destructive" : "default"}
            disabled={pending || !reason.trim()}
            onClick={() => onSubmit(reason.trim(), note.trim())}
          >
            {pending ? t("risk.saving") : action === "resolve" ? t("risk.resolve") : t("risk.dismiss")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RiskEventsTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const qc = useQueryClient()
  const [draft, setDraft] = useState<EventFilters>(EMPTY_FILTERS)
  const [filters, setFilters] = useState<EventFilters>(EMPTY_FILTERS)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [actionTarget, setActionTarget] = useState<{ event: RiskEvent; action: "resolve" | "dismiss" } | null>(null)
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null)
  const pg = useServerPagination(20, [productId, filters])

  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "events", productId, filters, pg.page, pg.pageSize],
    queryFn: () =>
      admin.listRiskEvents({
        product_id: productId || undefined,
        status: filters.status,
        severity: filters.severity || undefined,
        decision: filters.decision || undefined,
        rule_key: filters.rule_key.trim() || undefined,
        ip: (caps.canReadEvidence && filters.ip.trim()) || undefined,
        device_ref: (caps.canReadEvidence && filters.device_ref.trim()) || undefined,
        license_id: (caps.canReadEvidence && filters.license_id.trim()) || undefined,
        from: filters.from || undefined,
        to: filters.to || undefined,
        ...pg.params,
      }),
  })
  const { items: events, total, totalPages } = pg.from(data, data?.events)

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["admin", "risk"] })
    qc.invalidateQueries({ queryKey: ["admin", "license-risk"] })
  }

  const ackMut = useMutation({
    mutationFn: (event: RiskEvent) => admin.ackRiskEvent(event.id),
    onSuccess: () => {
      refresh()
      showToast(t("risk.eventAcknowledged"), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const actionMut = useMutation({
    mutationFn: ({
      event,
      action,
      reason,
      note,
    }: {
      event: RiskEvent
      action: "resolve" | "dismiss"
      reason: string
      note: string
    }) =>
      action === "resolve"
        ? admin.resolveRiskEvent(event.id, { reason, note: note || undefined })
        : admin.dismissRiskEvent(event.id, { reason, note: note || undefined }),
    onSuccess: (_result, vars) => {
      refresh()
      setActionTarget(null)
      showToast(vars.action === "resolve" ? t("risk.eventResolved") : t("risk.eventDismissed"), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const applyFilters = () => {
    setFilters({
      ...draft,
      rule_key: draft.rule_key.trim(),
      ip: draft.ip.trim(),
      device_ref: draft.device_ref.trim(),
      license_id: draft.license_id.trim(),
      from: localToISO(draft.from),
      to: localToISO(draft.to),
    })
  }

  const clearFilters = () => {
    setDraft(EMPTY_FILTERS)
    setFilters(EMPTY_FILTERS)
  }

  const exportEvents = async (format: "csv" | "json") => {
    setExporting(format)
    try {
      await admin.exportRiskEvents({
        product_id: productId || undefined,
        status: filters.status,
        severity: filters.severity || undefined,
        decision: filters.decision || undefined,
        rule_key: filters.rule_key.trim() || undefined,
        ip: (caps.canReadEvidence && filters.ip.trim()) || undefined,
        device_ref: (caps.canReadEvidence && filters.device_ref.trim()) || undefined,
        license_id: (caps.canReadEvidence && filters.license_id.trim()) || undefined,
        from: filters.from || undefined,
        to: filters.to || undefined,
        format,
      })
      showToast(t("risk.exported"), "success")
    } catch (err) {
      showToast(riskErrorText(err, t), "error")
    } finally {
      setExporting(null)
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="p-4">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <div className="space-y-1">
              <Label>{t("risk.status")}</Label>
              <Select value={draft.status} onValueChange={(v) => setDraft((f) => ({ ...f, status: v }))}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("common.all")}</SelectItem>
                  {["open", "acknowledged", "resolved", "dismissed"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {label(t, "status", v)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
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
            <div className="space-y-1">
              <Label>{t("risk.decision")}</Label>
              <Select
                value={draft.decision || "all"}
                onValueChange={(v) => setDraft((f) => ({ ...f, decision: v === "all" ? "" : v }))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("common.all")}</SelectItem>
                  {RISK_DECISIONS.map((v) => (
                    <SelectItem key={v} value={v}>
                      {label(t, "decision", v)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{t("risk.ruleKey")}</Label>
              <Input
                value={draft.rule_key}
                onChange={(e) => setDraft((f) => ({ ...f, rule_key: e.target.value }))}
                placeholder="license.distinct_ips"
              />
            </div>
            <div className="space-y-1">
              <Label>{t("risk.ip")}</Label>
              <Input
                value={draft.ip}
                onChange={(e) => setDraft((f) => ({ ...f, ip: e.target.value }))}
                placeholder="203.0.113.10"
              />
            </div>
            <div className="space-y-1">
              <Label>{t("risk.deviceRef")}</Label>
              <Input
                value={draft.device_ref}
                onChange={(e) => setDraft((f) => ({ ...f, device_ref: e.target.value }))}
              />
            </div>
            <div className="space-y-1">
              <Label>{t("risk.licenseId")}</Label>
              <Input
                value={draft.license_id}
                onChange={(e) => setDraft((f) => ({ ...f, license_id: e.target.value }))}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label>{t("risk.from")}</Label>
                <Input
                  type="datetime-local"
                  value={draft.from}
                  onChange={(e) => setDraft((f) => ({ ...f, from: e.target.value }))}
                />
              </div>
              <div className="space-y-1">
                <Label>{t("risk.to")}</Label>
                <Input
                  type="datetime-local"
                  value={draft.to}
                  onChange={(e) => setDraft((f) => ({ ...f, to: e.target.value }))}
                />
              </div>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <Button onClick={applyFilters}>
                <Search className="h-4 w-4" /> {t("common.filter")}
              </Button>
              <Button variant="outline" onClick={clearFilters}>
                <RotateCcw className="h-4 w-4" /> {t("risk.clear")}
              </Button>
            </div>
            {caps.canExport && (
              <div className="flex gap-2">
                <Button variant="outline" disabled={!!exporting} onClick={() => exportEvents("csv")}>
                  <Download className="h-4 w-4" /> {exporting === "csv" ? t("risk.exporting") : "CSV"}
                </Button>
                <Button variant="outline" disabled={!!exporting} onClick={() => exportEvents("json")}>
                  <Download className="h-4 w-4" /> {exporting === "json" ? t("risk.exporting") : "JSON"}
                </Button>
              </div>
            )}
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
                    <DataTableHead>{t("risk.severity")}</DataTableHead>
                    <DataTableHead>{t("risk.rule")}</DataTableHead>
                    {caps.canReadEvidence && <DataTableHead>{t("risk.subject")}</DataTableHead>}
                    <DataTableHead>{t("risk.decision")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.score")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.occurrences")}</DataTableHead>
                    <DataTableHead>{t("risk.status")}</DataTableHead>
                    <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
                    <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {events.length === 0 && (
                    <DataTableEmpty colSpan={caps.canReadEvidence ? 9 : 8} message={t("risk.eventsEmpty")} />
                  )}
                  {events.map((event) => (
                    <DataTableRow key={event.id}>
                      <DataTableCell>
                        <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                      </DataTableCell>
                      <DataTableCell>
                        <code className="text-xs">{event.rule_key}</code>
                        {event.internal_reason && (
                          <p className="mt-0.5 max-w-xs truncate text-xs text-muted-foreground">
                            {event.internal_reason}
                          </p>
                        )}
                      </DataTableCell>
                      {caps.canReadEvidence && (
                        <DataTableCell>
                          {event.license_id && (
                            <p className="max-w-40 truncate font-mono text-xs">{event.license_id}</p>
                          )}
                          {event.ip_address && <p className="font-mono text-xs">{event.ip_address}</p>}
                          {event.device_ref && (
                            <p className="max-w-40 truncate font-mono text-xs text-muted-foreground">
                              {event.device_ref}
                            </p>
                          )}
                          {!event.license_id && !event.ip_address && !event.device_ref && "-"}
                        </DataTableCell>
                      )}
                      <DataTableCell>
                        <Badge className={decisionTone(event.decision)}>{label(t, "decision", event.decision)}</Badge>
                      </DataTableCell>
                      <DataTableCell className="text-right tabular-nums">+{event.score_delta}</DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{event.occurrences}</DataTableCell>
                      <DataTableCell>{label(t, "status", event.status)}</DataTableCell>
                      <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatDate(event.last_seen_at)}
                      </DataTableCell>
                      <DataTableCell>
                        <div className="flex justify-end gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("risk.viewEvent")}
                            onClick={() => setSelectedId(event.id)}
                          >
                            <Eye className="h-4 w-4" />
                          </Button>
                          {caps.canTriage && event.status === "open" && (
                            <Button
                              variant="ghost"
                              size="icon"
                              title={t("risk.acknowledge")}
                              disabled={ackMut.isPending && ackMut.variables?.id === event.id}
                              onClick={() => ackMut.mutate(event)}
                            >
                              <CheckCheck className="h-4 w-4" />
                            </Button>
                          )}
                          {caps.canTriage && event.status !== "resolved" && event.status !== "dismissed" && (
                            <Button
                              variant="ghost"
                              size="icon"
                              title={t("risk.resolve")}
                              onClick={() => setActionTarget({ event, action: "resolve" })}
                            >
                              <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                            </Button>
                          )}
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

      {selectedId && (
        <EventDetailDialog
          eventId={selectedId}
          canReadEvidence={caps.canReadEvidence}
          canTriage={caps.canTriage}
          onClose={() => setSelectedId(null)}
          onAck={(event) => ackMut.mutate(event)}
          onAction={(event, action) => setActionTarget({ event, action })}
        />
      )}
      {actionTarget && (
        <EventActionDialog
          event={actionTarget.event}
          action={actionTarget.action}
          pending={actionMut.isPending}
          onClose={() => setActionTarget(null)}
          onSubmit={(reason, note) =>
            actionMut.mutate({ event: actionTarget.event, action: actionTarget.action, reason, note })
          }
        />
      )}
    </div>
  )
}
