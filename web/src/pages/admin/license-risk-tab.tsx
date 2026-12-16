import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Ban, RefreshCw, ShieldAlert } from "lucide-react"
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
  DataTableRow,
} from "@/components/ui/data-table"
import { useI18n } from "@/i18n"
import { admin, type RiskRestriction } from "@/lib/api"
import { formatDate } from "@/lib/utils"
import { RevokeRestrictionDialog, RiskRestrictionDialog } from "./risk/restriction-dialogs"
import { decisionTone, label, riskErrorText, severityTone, stateTone } from "./risk/shared"

export function LicenseRiskTab({ licenseId }: { licenseId: string }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [adding, setAdding] = useState(false)
  const [revoking, setRevoking] = useState<RiskRestriction | null>(null)

  const summaryQuery = useQuery({
    queryKey: ["admin", "license-risk", licenseId, "summary"],
    queryFn: () => admin.getLicenseRisk(licenseId),
  })
  const timelineQuery = useQuery({
    queryKey: ["admin", "license-risk", licenseId, "timeline"],
    queryFn: () => admin.getLicenseRiskTimeline(licenseId, 100),
  })

  const recheckMut = useMutation({
    mutationFn: () => admin.recheckLicenseRisk(licenseId),
    meta: { ownErrors: true },
    onSuccess: (state) => {
      qc.invalidateQueries({ queryKey: ["admin", "license-risk", licenseId] })
      showToast(t("risk.rechecked", { score: state.risk_score, state: label(t, "state", state.risk_state) }), "success")
    },
    onError: (err: Error) => showToast(riskErrorText(err, t), "error"),
  })

  if (summaryQuery.isLoading) return <div className="h-64 animate-pulse rounded-lg bg-muted" />
  if (summaryQuery.error || !summaryQuery.data) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-destructive">
          {summaryQuery.error ? riskErrorText(summaryQuery.error, t) : t("risk.error.generic")}
        </CardContent>
      </Card>
    )
  }

  const summary = summaryQuery.data
  const state = summary.state
  const timeline = timelineQuery.data

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-red-600" />
          <h3 className="font-semibold">{t("risk.licenseRiskTitle")}</h3>
          <Badge className={stateTone(state.risk_state)}>{label(t, "state", state.risk_state)}</Badge>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => recheckMut.mutate()} disabled={recheckMut.isPending}>
            <RefreshCw className={`h-4 w-4 ${recheckMut.isPending ? "animate-spin" : ""}`} />
            {t("risk.recheck")}
          </Button>
          <Button size="sm" onClick={() => setAdding(true)}>
            <Ban className="h-4 w-4" /> {t("risk.addRestriction")}
          </Button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">{t("risk.score")}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{state.risk_score} / 100</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">{t("risk.state")}</p>
            <p className="mt-2">
              <Badge className={stateTone(state.risk_state)}>{label(t, "state", state.risk_state)}</Badge>
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">{t("risk.openEvents")}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{state.open_events}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground">{t("risk.openCases")}</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{state.open_cases}</p>
          </CardContent>
        </Card>
      </div>
      <p className="text-xs text-muted-foreground">
        {t("risk.lastRiskAt")}: {state.last_risk_at ? formatDate(state.last_risk_at) : "-"} · {t("risk.scoreUpdatedAt")}
        : {formatDate(state.score_updated_at)}
      </p>

      <div>
        <h4 className="mb-2 text-sm font-semibold">{t("risk.activeRestrictions")}</h4>
        <DataTable>
          <DataTableHeader>
            <DataTableRow>
              <DataTableHead>{t("risk.action")}</DataTableHead>
              <DataTableHead>{t("risk.reason")}</DataTableHead>
              <DataTableHead>{t("risk.source")}</DataTableHead>
              <DataTableHead>{t("risk.expiresAt")}</DataTableHead>
              <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
            </DataTableRow>
          </DataTableHeader>
          <DataTableBody>
            {summary.restrictions.length === 0 && (
              <DataTableEmpty colSpan={5} message={t("risk.noActiveRestrictions")} />
            )}
            {summary.restrictions.map((item) => (
              <DataTableRow key={item.id}>
                <DataTableCell>{label(t, "action", item.action)}</DataTableCell>
                <DataTableCell className="max-w-sm">{item.reason}</DataTableCell>
                <DataTableCell>{item.source}</DataTableCell>
                <DataTableCell className="text-xs text-muted-foreground">{formatDate(item.expires_at)}</DataTableCell>
                <DataTableCell>
                  <div className="flex justify-end">
                    <Button
                      variant="ghost"
                      size="icon"
                      title={t("risk.revokeRestriction")}
                      onClick={() => setRevoking(item)}
                    >
                      <Ban className="h-4 w-4 text-destructive" />
                    </Button>
                  </div>
                </DataTableCell>
              </DataTableRow>
            ))}
          </DataTableBody>
        </DataTable>
      </div>

      <div>
        <h4 className="mb-2 text-sm font-semibold">{t("risk.recentEvents")}</h4>
        <DataTable>
          <DataTableHeader>
            <DataTableRow>
              <DataTableHead>{t("risk.severity")}</DataTableHead>
              <DataTableHead>{t("risk.rule")}</DataTableHead>
              <DataTableHead>{t("risk.decision")}</DataTableHead>
              <DataTableHead className="text-right">{t("risk.score")}</DataTableHead>
              <DataTableHead>{t("risk.status")}</DataTableHead>
              <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
            </DataTableRow>
          </DataTableHeader>
          <DataTableBody>
            {summary.events.length === 0 && <DataTableEmpty colSpan={6} message={t("risk.noEvents")} />}
            {summary.events.map((event) => (
              <DataTableRow key={event.id}>
                <DataTableCell>
                  <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                </DataTableCell>
                <DataTableCell>
                  <code className="text-xs">{event.rule_key}</code>
                </DataTableCell>
                <DataTableCell>
                  <Badge className={decisionTone(event.decision)}>{label(t, "decision", event.decision)}</Badge>
                </DataTableCell>
                <DataTableCell className="text-right tabular-nums">+{event.score_delta}</DataTableCell>
                <DataTableCell>{label(t, "status", event.status)}</DataTableCell>
                <DataTableCell className="text-xs text-muted-foreground">
                  {formatDate(event.last_seen_at)}
                </DataTableCell>
              </DataTableRow>
            ))}
          </DataTableBody>
        </DataTable>
      </div>

      {timeline && timeline.signals.length > 0 && (
        <div>
          <h4 className="mb-2 text-sm font-semibold">{t("risk.signals")}</h4>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.signalType")}</DataTableHead>
                <DataTableHead>{t("risk.severity")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.value")}</DataTableHead>
                <DataTableHead>{t("risk.occurredAt")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {timeline.signals.slice(0, 20).map((signal) => (
                <DataTableRow key={signal.id}>
                  <DataTableCell>
                    <code className="text-xs">{signal.signal_type}</code>
                  </DataTableCell>
                  <DataTableCell>
                    <Badge className={severityTone(signal.severity)}>{label(t, "severity", signal.severity)}</Badge>
                  </DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{signal.value ?? "-"}</DataTableCell>
                  <DataTableCell className="text-xs text-muted-foreground">
                    {formatDate(signal.occurred_at)}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>
      )}

      {adding && (
        <RiskRestrictionDialog open onClose={() => setAdding(false)} subjectType="license" subjectId={licenseId} />
      )}
      {revoking && (
        <RevokeRestrictionDialog restriction={revoking} onClose={() => setRevoking(null)} licenseId={licenseId} />
      )}
    </div>
  )
}
