import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { HelpTip } from "@/components/help-tip"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import {
  DataTable,
  DataTableBody,
  DataTableCell,
  DataTableEmpty,
  DataTableHead,
  DataTableHeader,
  DataTableRow,
} from "@/components/ui/data-table"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/i18n"
import { admin } from "@/lib/api"
import { riskErrorText } from "./shared"

function reportDate(offsetDays = 0) {
  const date = new Date()
  date.setUTCDate(date.getUTCDate() + offsetDays)
  return date.toISOString().slice(0, 10)
}

function reportPercent(rate: number) {
  return `${Math.round(rate * 100)}%`
}

function reportRatio(rate: number, numerator: number, denominator: number) {
  return `${reportPercent(rate)} (${numerator.toLocaleString()}/${denominator.toLocaleString()})`
}

function ReportStat({ title, value, hint }: { title: string; value: string; hint: string }) {
  return (
    <div className="rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">{title}</p>
      <p className="mt-1 text-lg font-semibold tabular-nums">{value}</p>
      <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>
    </div>
  )
}

export function RiskOperationsReportSection({ productId }: { productId: string }) {
  const { t } = useI18n()
  const [from, setFrom] = useState(() => reportDate(-29))
  const [to, setTo] = useState(() => reportDate())
  const validRange = Boolean(from && to && from <= to)
  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "reports", "operations", productId, from, to],
    queryFn: () => admin.getRiskOperationsReport({ product_id: productId || undefined, from, to }),
    enabled: validRange,
  })

  return (
    <Card>
      <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-1.5">
            {t("risk.report.title")}
            <HelpTip text={t("risk.report.help")} />
          </CardTitle>
          <CardDescription>{t("risk.report.desc")}</CardDescription>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div className="space-y-1">
            <Label htmlFor="risk-report-from">{t("risk.report.from")}</Label>
            <Input
              id="risk-report-from"
              type="date"
              value={from}
              max={to || undefined}
              onChange={(event) => setFrom(event.target.value)}
              className="w-[10.5rem]"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="risk-report-to">{t("risk.report.to")}</Label>
            <Input
              id="risk-report-to"
              type="date"
              value={to}
              min={from || undefined}
              onChange={(event) => setTo(event.target.value)}
              className="w-[10.5rem]"
            />
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {!validRange ? (
          <p className="text-sm text-muted-foreground">{t("risk.report.invalidRange")}</p>
        ) : isLoading ? (
          <div className="h-40 animate-pulse rounded-lg bg-muted" />
        ) : error || !data ? (
          <p className="text-sm text-destructive">{error ? riskErrorText(error, t) : t("risk.error.generic")}</p>
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
              <ReportStat
                title={t("risk.report.eventCoverage")}
                value={reportRatio(
                  data.summary.event_triage_rate,
                  data.summary.events_triaged,
                  data.summary.events_created,
                )}
                hint={t("risk.report.eventCoverageHint")}
              />
              <ReportStat
                title={t("risk.report.dismissalRate")}
                value={reportRatio(
                  data.summary.event_dismissal_rate,
                  data.summary.events_dismissed,
                  data.summary.events_closed,
                )}
                hint={t("risk.report.dismissalHint")}
              />
              <ReportStat
                title={t("risk.report.recoveryRate")}
                value={reportRatio(
                  data.summary.auto_restriction_recovery_rate,
                  data.summary.auto_restrictions_recovered,
                  data.summary.auto_restrictions_created,
                )}
                hint={t("risk.report.recoveryHint")}
              />
              <ReportStat
                title={t("risk.report.caseAssignment")}
                value={reportRatio(
                  data.summary.case_assignment_rate,
                  data.summary.cases_assigned,
                  data.summary.cases_opened,
                )}
                hint={t("risk.report.caseAssignmentHint")}
              />
              <ReportStat
                title={t("risk.report.guardrailDowngrade")}
                value={reportRatio(
                  data.summary.escalation_guardrail_downgrade_rate,
                  data.summary.escalation_guardrail_downgrades,
                  data.summary.escalation_transitions,
                )}
                hint={t("risk.report.guardrailDowngradeHint")}
              />
            </div>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.report.tier")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.report.transitions")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.report.guardrailDowngrade")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {(data.tiers ?? []).length === 0 && <DataTableEmpty colSpan={3} message={t("risk.report.noTiers")} />}
                {(data.tiers ?? []).map((tier) => (
                  <DataTableRow key={tier.tier}>
                    <DataTableCell>{t("risk.report.tierValue", { tier: tier.tier })}</DataTableCell>
                    <DataTableCell className="text-right tabular-nums">
                      {tier.transitions.toLocaleString()}
                    </DataTableCell>
                    <DataTableCell className="text-right tabular-nums">
                      {tier.guardrail_downgrades.toLocaleString()}
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
          </>
        )}
      </CardContent>
    </Card>
  )
}
