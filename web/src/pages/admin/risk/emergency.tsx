import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Plus, Power } from "lucide-react"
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
import { type TranslationKeys, useI18n } from "@/i18n"
import { admin, type EmergencySwitch } from "@/lib/api"
import { formatDate } from "@/lib/utils"
import { riskErrorText } from "./shared"

const FALLBACK_OPERATIONS = [
  "activate",
  "verify",
  "seat_claim",
  "usage",
  "entitlement",
  "floating_checkout",
  "floating_heartbeat",
  "download",
  "feed",
  "signup",
]

function operationLabel(t: (key: TranslationKeys) => string, operation: string): string {
  const key = `risk.emergencyOperation.${operation}` as TranslationKeys
  return t(key)
}

function statusTone(status: EmergencySwitch["status"]): string {
  switch (status) {
    case "active":
      return "bg-red-100 text-red-800"
    case "scheduled":
      return "bg-amber-100 text-amber-800"
    default:
      return "bg-slate-100 text-slate-700"
  }
}

export function RiskEmergencyTab() {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [operation, setOperation] = useState("all")
  const [activeOnly, setActiveOnly] = useState(true)
  const [creating, setCreating] = useState(false)
  const [formOperation, setFormOperation] = useState("activate")
  const [duration, setDuration] = useState("60")
  const [reason, setReason] = useState("")
  const [confirmed, setConfirmed] = useState(false)
  const [revoking, setRevoking] = useState<EmergencySwitch | null>(null)
  const [revokeReason, setRevokeReason] = useState("")
  const pager = useServerPagination(20, { operation, activeOnly })

  const switches = useQuery({
    queryKey: ["admin", "risk", "emergency-switches", operation, activeOnly, pager.params],
    queryFn: () =>
      admin.listEmergencySwitches({
        operation: operation === "all" ? undefined : operation,
        active_only: activeOnly ? "true" : "false",
        ...pager.params,
      }),
  })

  const operations = switches.data?.operations?.length ? switches.data.operations : FALLBACK_OPERATIONS
  const result = pager.from(switches.data, switches.data?.switches)

  const activateMut = useMutation({
    mutationFn: () =>
      admin.activateEmergencySwitch({
        operation: formOperation,
        reason: reason.trim(),
        duration_minutes: Number(duration),
        confirm: true,
      }),
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.emergencyActivated"), "success")
      setCreating(false)
      setReason("")
      setConfirmed(false)
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const revokeMut = useMutation({
    mutationFn: (sw: EmergencySwitch) => admin.revokeEmergencySwitch(sw.id, revokeReason.trim()),
    meta: { ownErrors: true },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "risk"] })
      showToast(t("risk.emergencyRevoked"), "success")
      setRevoking(null)
      setRevokeReason("")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  const durationNumber = Number(duration)
  const canActivate =
    !!formOperation && reason.trim().length > 0 && durationNumber >= 1 && durationNumber <= 1440 && confirmed

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>{t("risk.emergencyTitle")}</CardTitle>
            <CardDescription>{t("risk.emergencyDesc")}</CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Select value={operation} onValueChange={setOperation}>
              <SelectTrigger className="w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("risk.emergencyAllOperations")}</SelectItem>
                {operations.map((op) => (
                  <SelectItem key={op} value={op}>
                    {operationLabel(t, op)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <label className="flex h-9 items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={activeOnly}
                onChange={(e) => setActiveOnly(e.target.checked)}
                className="h-4 w-4"
              />
              {t("risk.emergencyActiveOnly")}
            </label>
            <Button
              onClick={() => {
                setFormOperation(operations[0] || "activate")
                setDuration("60")
                setReason("")
                setConfirmed(false)
                setCreating(true)
              }}
            >
              <Plus className="h-4 w-4" />
              {t("risk.emergencyPause")}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.operation")}</DataTableHead>
                <DataTableHead>{t("risk.status")}</DataTableHead>
                <DataTableHead>{t("risk.reason")}</DataTableHead>
                <DataTableHead>{t("risk.emergencyStarted")}</DataTableHead>
                <DataTableHead>{t("risk.emergencyExpires")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.action")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {switches.isLoading && <DataTableEmpty colSpan={6} message={t("common.loading")} />}
              {!switches.isLoading && result.items.length === 0 && (
                <DataTableEmpty colSpan={6} message={t("risk.emergencyEmpty")} />
              )}
              {result.items.map((row) => (
                <DataTableRow key={row.id}>
                  <DataTableCell>
                    <span className="font-medium">{operationLabel(t, row.operation)}</span>
                    <code className="mt-0.5 block text-xs text-muted-foreground">{row.operation}</code>
                  </DataTableCell>
                  <DataTableCell>
                    <Badge className={statusTone(row.status)}>
                      {t(`risk.emergencyStatus.${row.status}` as TranslationKeys)}
                    </Badge>
                  </DataTableCell>
                  <DataTableCell>
                    <p className="max-w-72 whitespace-pre-wrap text-sm">{row.reason}</p>
                    {row.revoked_reason && (
                      <p className="mt-1 text-xs text-muted-foreground">
                        {t("risk.emergencyRevokedReason")}: {row.revoked_reason}
                      </p>
                    )}
                  </DataTableCell>
                  <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                    {formatDate(row.starts_at)}
                  </DataTableCell>
                  <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                    {formatDate(row.expires_at)}
                  </DataTableCell>
                  <DataTableCell className="text-right">
                    {(row.status === "active" || row.status === "scheduled") && (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setRevoking(row)
                          setRevokeReason("")
                        }}
                      >
                        <Power className="h-3.5 w-3.5" />
                        {t("risk.emergencyResume")}
                      </Button>
                    )}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
          <DataTablePagination
            page={pager.page}
            totalPages={result.totalPages}
            total={result.total}
            pageSize={pager.pageSize}
            onPageChange={pager.setPage}
            onPageSizeChange={pager.setPageSize}
          />
        </CardContent>
      </Card>

      <Dialog open={creating} onOpenChange={(open) => !open && setCreating(false)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("risk.emergencyPause")}</DialogTitle>
            <DialogDescription>{t("risk.emergencyPauseDesc")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label>{t("risk.operation")}</Label>
                <Select value={formOperation} onValueChange={setFormOperation}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {operations.map((op) => (
                      <SelectItem key={op} value={op}>
                        {operationLabel(t, op)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.emergencyDuration")}</Label>
                <Input
                  type="number"
                  min={1}
                  max={1440}
                  value={duration}
                  onChange={(e) => setDuration(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t("risk.emergencyDurationHint")}</p>
              </div>
              <div className="space-y-1.5">
                <Label>{t("risk.reason")}</Label>
                <Textarea
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  maxLength={500}
                  placeholder={t("risk.emergencyReasonPlaceholder")}
                />
              </div>
              <label className="flex items-start gap-2 rounded-md border bg-muted/20 p-3 text-sm">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                  className="mt-0.5 h-4 w-4"
                />
                <span>{t("risk.emergencyConfirm")}</span>
              </label>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreating(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={!canActivate || activateMut.isPending}
              onClick={() => activateMut.mutate()}
            >
              {activateMut.isPending ? t("risk.saving") : t("risk.emergencyPause")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!revoking} onOpenChange={(open) => !open && setRevoking(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("risk.emergencyResume")}</DialogTitle>
            <DialogDescription>
              {t("risk.emergencyResumeDesc", {
                operation: revoking ? operationLabel(t, revoking.operation) : "",
              })}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-1.5">
              <Label>{t("risk.reason")}</Label>
              <Textarea
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                maxLength={500}
                placeholder={t("risk.emergencyResumeReasonPlaceholder")}
              />
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRevoking(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={!revokeReason.trim() || revokeMut.isPending}
              onClick={() => revoking && revokeMut.mutate(revoking)}
            >
              {revokeMut.isPending ? t("risk.saving") : t("risk.emergencyResume")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
