import { useQuery } from "@tanstack/react-query"
import { Activity, AlertTriangle, Ban, Clock3, FileSearch, ShieldAlert } from "lucide-react"
import type { ComponentType } from "react"
import { Link } from "react-router-dom"
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { Badge } from "@/components/ui/badge"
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
import { useAuth } from "@/hooks/use-auth"
import { useI18n } from "@/i18n"
import { admin } from "@/lib/api"
import { riskCapabilities } from "@/lib/risk-access"
import { dateLocale, formatDate } from "@/lib/utils"
import { RiskOperationsReportSection } from "./operations-report"
import { label, riskErrorText, severityTone, stateTone } from "./shared"

function MetricCard({
  title,
  value,
  hint,
  icon: Icon,
  tone,
}: {
  title: string
  value: number
  hint: string
  icon: ComponentType<{ className?: string }>
  tone: string
}) {
  return (
    <Card>
      <CardContent className="flex items-start justify-between gap-3 p-4">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{title}</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums">{value.toLocaleString()}</p>
          <p className="mt-1 text-xs text-muted-foreground">{hint}</p>
        </div>
        <div className={`rounded-lg p-2 ${tone}`}>
          <Icon className="h-4 w-4" />
        </div>
      </CardContent>
    </Card>
  )
}

export function RiskOverviewTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const { data, isLoading, error } = useQuery({
    queryKey: ["admin", "risk", "overview", productId],
    queryFn: () => admin.getRiskOverview({ product_id: productId || undefined }),
  })

  if (isLoading) return <div className="h-72 animate-pulse rounded-xl bg-muted" />
  if (error || !data) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-destructive">
          {error ? riskErrorText(error, t) : t("risk.error.generic")}
        </CardContent>
      </Card>
    )
  }

  // Older API builds could serialize an empty nested list as null. Keep the
  // dashboard renderable during a rolling deploy or if a proxy strips a field.
  const trendPoints = data.trend ?? []
  const topLicenses = data.top_licenses ?? []
  const topRules = data.top_rules ?? []
  const topIPs = data.top_ips ?? []
  const recentEvents = data.recent_events ?? []
  const trend = trendPoints.map((point) => ({
    ...point,
    day: new Date(point.date).toLocaleDateString(dateLocale(), {
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    }),
  }))

  return (
    <div className="space-y-6">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        <MetricCard
          title={t("risk.metric.highRiskLicenses")}
          value={data.high_risk_licenses}
          hint={t("risk.metric.highRiskLicensesHint")}
          icon={ShieldAlert}
          tone="bg-red-100 text-red-700"
        />
        <MetricCard
          title={t("risk.metric.openEvents")}
          value={data.open_events}
          hint={t("risk.metric.openEventsHint")}
          icon={AlertTriangle}
          tone="bg-amber-100 text-amber-700"
        />
        <MetricCard
          title={t("risk.metric.openCases")}
          value={data.open_cases}
          hint={t("risk.metric.openCasesHint")}
          icon={FileSearch}
          tone="bg-orange-100 text-orange-700"
        />
        <MetricCard
          title={t("risk.metric.activeRestrictions")}
          value={data.active_restrictions}
          hint={t("risk.metric.activeRestrictionsHint")}
          icon={Ban}
          tone="bg-rose-100 text-rose-700"
        />
        <MetricCard
          title={t("risk.metric.blocked24h")}
          value={data.blocked_24h}
          hint={t("risk.metric.blocked24hHint")}
          icon={Activity}
          tone="bg-slate-200 text-slate-700"
        />
        <MetricCard
          title={t("risk.metric.throttled24h")}
          value={data.throttled_24h}
          hint={t("risk.metric.throttled24hHint")}
          icon={Clock3}
          tone="bg-sky-100 text-sky-700"
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("risk.overview.trend")}</CardTitle>
          <CardDescription>{t("risk.overview.trendDesc")}</CardDescription>
        </CardHeader>
        <CardContent>
          {trend.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">{t("risk.overview.noTrend")}</p>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="riskTotal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#f59e0b" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="riskHigh" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#dc2626" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#dc2626" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} className="stroke-muted" />
                  <XAxis dataKey="day" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{ borderRadius: 8, fontSize: 12 }}
                    labelFormatter={(_value, payload) => payload?.[0]?.payload?.day || ""}
                    formatter={(value, name) => [
                      Number(value).toLocaleString(),
                      name === "high" ? t("risk.overview.highEvents") : t("risk.overview.allEvents"),
                    ]}
                  />
                  <Area type="monotone" dataKey="total" stroke="#f59e0b" fill="url(#riskTotal)" strokeWidth={2} />
                  <Area type="monotone" dataKey="high" stroke="#dc2626" fill="url(#riskHigh)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-6 xl:grid-cols-2">
        {caps.canReadEvidence && (
          <Card>
            <CardHeader>
              <CardTitle>{t("risk.overview.topLicenses")}</CardTitle>
              <CardDescription>{t("risk.overview.topLicensesDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <DataTable className="rounded-none border-0">
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("risk.license")}</DataTableHead>
                    <DataTableHead>{t("risk.state")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.score")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.openEventsShort")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {topLicenses.length === 0 && (
                    <DataTableEmpty colSpan={4} message={t("risk.overview.noTopLicenses")} />
                  )}
                  {topLicenses.map((row) => (
                    <DataTableRow key={row.license_id}>
                      <DataTableCell>
                        <Link
                          to={`/admin/licenses?id=${encodeURIComponent(row.license_id)}`}
                          className="font-mono text-xs text-primary hover:underline"
                        >
                          {row.license_id.slice(0, 12)}
                        </Link>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          {row.product_name || "-"}
                          {row.plan_name ? ` / ${row.plan_name}` : ""}
                        </p>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge className={stateTone(row.risk_state)}>{label(t, "state", row.risk_state)}</Badge>
                      </DataTableCell>
                      <DataTableCell className="text-right font-semibold tabular-nums">{row.risk_score}</DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{row.open_events}</DataTableCell>
                    </DataTableRow>
                  ))}
                </DataTableBody>
              </DataTable>
            </CardContent>
          </Card>
        )}

        <Card>
          <CardHeader>
            <CardTitle>{t("risk.overview.topRules")}</CardTitle>
            <CardDescription>{t("risk.overview.topRulesDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            <DataTable className="rounded-none border-0">
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.rule")}</DataTableHead>
                  <DataTableHead className="text-right">{t("risk.hits")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {topRules.length === 0 && <DataTableEmpty colSpan={2} message={t("risk.overview.noTopRules")} />}
                {topRules.map((row) => (
                  <DataTableRow key={row.rule_key}>
                    <DataTableCell>
                      <code className="text-xs">{row.rule_key}</code>
                    </DataTableCell>
                    <DataTableCell className="text-right font-semibold tabular-nums">{row.count}</DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 xl:grid-cols-2">
        {caps.canReadEvidence && (
          <Card>
            <CardHeader>
              <CardTitle>{t("risk.overview.topIPs")}</CardTitle>
              <CardDescription>{t("risk.overview.topIPsDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <DataTable className="rounded-none border-0">
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("risk.ip")}</DataTableHead>
                    <DataTableHead>{t("risk.state")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.licenses")}</DataTableHead>
                    <DataTableHead className="text-right">{t("risk.blocked")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {topIPs.length === 0 && <DataTableEmpty colSpan={4} message={t("risk.overview.noTopIPs")} />}
                  {topIPs.map((row) => (
                    <DataTableRow key={row.ip_address}>
                      <DataTableCell>
                        <code className="text-xs">{row.ip_address}</code>
                      </DataTableCell>
                      <DataTableCell>
                        <Badge className={stateTone(row.risk_state)}>{label(t, "state", row.risk_state)}</Badge>
                      </DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{row.license_count}</DataTableCell>
                      <DataTableCell className="text-right tabular-nums">{row.blocked_count}</DataTableCell>
                    </DataTableRow>
                  ))}
                </DataTableBody>
              </DataTable>
            </CardContent>
          </Card>
        )}

        <Card>
          <CardHeader>
            <CardTitle>{t("risk.overview.recentEvents")}</CardTitle>
            <CardDescription>{t("risk.overview.recentEventsDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            <DataTable className="rounded-none border-0">
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("risk.severity")}</DataTableHead>
                  <DataTableHead>{t("risk.rule")}</DataTableHead>
                  <DataTableHead>{t("risk.status")}</DataTableHead>
                  <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {recentEvents.length === 0 && (
                  <DataTableEmpty colSpan={4} message={t("risk.overview.noRecentEvents")} />
                )}
                {recentEvents.map((event) => (
                  <DataTableRow key={event.id}>
                    <DataTableCell>
                      <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                    </DataTableCell>
                    <DataTableCell>
                      <code className="text-xs">{event.rule_key}</code>
                      {event.ip_address && (
                        <p className="mt-0.5 font-mono text-xs text-muted-foreground">{event.ip_address}</p>
                      )}
                    </DataTableCell>
                    <DataTableCell>{label(t, "status", event.status)}</DataTableCell>
                    <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(event.last_seen_at)}
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
          </CardContent>
        </Card>
      </div>

      <RiskOperationsReportSection productId={productId} />
    </div>
  )
}
