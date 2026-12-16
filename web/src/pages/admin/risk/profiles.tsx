import { useQuery } from "@tanstack/react-query"
import { Ban, Globe2, Laptop, Search } from "lucide-react"
import { type ReactNode, useState } from "react"
import { Link } from "react-router-dom"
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
  DataTableRow,
} from "@/components/ui/data-table"
import { Input } from "@/components/ui/input"
import { useAuth } from "@/hooks/use-auth"
import { useI18n } from "@/i18n"
import { admin, type RiskDeviceProfileDetail, type RiskIPProfileDetail, type RiskSignal } from "@/lib/api"
import { riskCapabilities } from "@/lib/risk-access"
import { formatDate } from "@/lib/utils"
import { RevokeRestrictionDialog, RiskRestrictionDialog } from "./restriction-dialogs"
import { decisionTone, label, riskErrorText, severityTone, stateTone } from "./shared"

function Flag({ active, children }: { active: boolean; children: ReactNode }) {
  return <Badge className={active ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-500"}>{children}</Badge>
}

function SignalsTable({ signals }: { signals: RiskSignal[] }) {
  const { t } = useI18n()
  return (
    <DataTable>
      <DataTableHeader>
        <DataTableRow>
          <DataTableHead>{t("risk.signalType")}</DataTableHead>
          <DataTableHead>{t("risk.severity")}</DataTableHead>
          <DataTableHead className="text-right">{t("risk.value")}</DataTableHead>
          <DataTableHead>{t("risk.source")}</DataTableHead>
          <DataTableHead>{t("risk.occurredAt")}</DataTableHead>
        </DataTableRow>
      </DataTableHeader>
      <DataTableBody>
        {signals.length === 0 && <DataTableEmpty colSpan={5} message={t("risk.noSignals")} />}
        {signals.map((signal) => (
          <DataTableRow key={signal.id}>
            <DataTableCell>
              <code className="text-xs">{signal.signal_type}</code>
            </DataTableCell>
            <DataTableCell>
              <Badge className={severityTone(signal.severity)}>{label(t, "severity", signal.severity)}</Badge>
            </DataTableCell>
            <DataTableCell className="text-right tabular-nums">{signal.value ?? "-"}</DataTableCell>
            <DataTableCell>{signal.category || "-"}</DataTableCell>
            <DataTableCell className="text-xs text-muted-foreground">{formatDate(signal.occurred_at)}</DataTableCell>
          </DataTableRow>
        ))}
      </DataTableBody>
    </DataTable>
  )
}

function ProfileRestrictions({
  detail,
  canDispose,
  onAdd,
}: {
  detail: RiskIPProfileDetail
  canDispose: boolean
  onAdd: () => void
}) {
  const { t } = useI18n()
  const [revoking, setRevoking] = useState<RiskIPProfileDetail["restrictions"][number] | null>(null)
  return (
    <>
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-sm font-semibold">{t("risk.restrictionsTitle")}</h3>
        {canDispose && (
          <Button variant="outline" size="sm" onClick={onAdd}>
            <Ban className="h-4 w-4" /> {t("risk.addRestriction")}
          </Button>
        )}
      </div>
      <DataTable>
        <DataTableHeader>
          <DataTableRow>
            <DataTableHead>{t("risk.action")}</DataTableHead>
            <DataTableHead>{t("risk.reason")}</DataTableHead>
            <DataTableHead>{t("risk.status")}</DataTableHead>
            <DataTableHead>{t("risk.expiresAt")}</DataTableHead>
            <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
          </DataTableRow>
        </DataTableHeader>
        <DataTableBody>
          {detail.restrictions.length === 0 && <DataTableEmpty colSpan={5} message={t("risk.restrictionsEmpty")} />}
          {detail.restrictions.map((item) => (
            <DataTableRow key={item.id}>
              <DataTableCell>{label(t, "action", item.action)}</DataTableCell>
              <DataTableCell className="max-w-xs truncate">{item.reason}</DataTableCell>
              <DataTableCell>{item.status}</DataTableCell>
              <DataTableCell className="text-xs text-muted-foreground">{formatDate(item.expires_at)}</DataTableCell>
              <DataTableCell>
                <div className="flex justify-end">
                  {canDispose && item.status === "active" && (
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => setRevoking(item)}
                      title={t("risk.revokeRestriction")}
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
      {revoking && <RevokeRestrictionDialog restriction={revoking} onClose={() => setRevoking(null)} />}
    </>
  )
}

export function RiskProfilesTab({ productId }: { productId: string }) {
  const { t } = useI18n()
  const { user } = useAuth()
  const caps = riskCapabilities(user)
  const [ipInput, setIPInput] = useState("")
  const [ipQuery, setIPQuery] = useState("")
  const [deviceInput, setDeviceInput] = useState("")
  const [deviceQuery, setDeviceQuery] = useState("")
  const [restrictionTarget, setRestrictionTarget] = useState<{ type: "ip" | "device"; id: string } | null>(null)

  const ipResult = useQuery({
    queryKey: ["admin", "risk", "ip", ipQuery, productId],
    queryFn: () => admin.getRiskIPProfile(ipQuery, productId || undefined),
    enabled: !!ipQuery,
  })
  const deviceResult = useQuery({
    queryKey: ["admin", "risk", "device", deviceQuery, productId],
    queryFn: () => admin.getRiskDeviceProfile(deviceQuery, productId),
    enabled: !!deviceQuery && !!productId,
  })

  return (
    <div className="space-y-6">
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Globe2 className="h-5 w-5" /> {t("risk.ipLookup")}
            </CardTitle>
            <CardDescription>{t("risk.ipLookupDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                setIPQuery(ipInput.trim())
              }}
            >
              <Input
                value={ipInput}
                onChange={(e) => setIPInput(e.target.value)}
                placeholder="203.0.113.10"
                className="font-mono"
              />
              <Button type="submit" disabled={!ipInput.trim()}>
                <Search className="h-4 w-4" /> {t("risk.lookup")}
              </Button>
            </form>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Laptop className="h-5 w-5" /> {t("risk.deviceLookup")}
            </CardTitle>
            <CardDescription>
              {productId ? t("risk.deviceLookupDesc") : t("risk.selectProductForDevice")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                if (productId) setDeviceQuery(deviceInput.trim())
              }}
            >
              <Input
                value={deviceInput}
                onChange={(e) => setDeviceInput(e.target.value)}
                placeholder={t("risk.deviceIdPlaceholder")}
                className="font-mono"
                disabled={!productId}
              />
              <Button type="submit" disabled={!deviceInput.trim() || !productId}>
                <Search className="h-4 w-4" /> {t("risk.lookup")}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {ipQuery && (
        <IPProfileResult
          query={ipQuery}
          isLoading={ipResult.isLoading}
          error={ipResult.error}
          detail={ipResult.data}
          canDispose={caps.canDispose}
          onAddRestriction={() => setRestrictionTarget({ type: "ip", id: ipQuery })}
        />
      )}

      {deviceQuery && productId && (
        <DeviceProfileResult
          isLoading={deviceResult.isLoading}
          error={deviceResult.error}
          detail={deviceResult.data}
          canDispose={caps.canDispose}
          onAddRestriction={() => setRestrictionTarget({ type: "device", id: `${productId}:${deviceQuery}` })}
        />
      )}

      {restrictionTarget && (
        <RiskRestrictionDialog
          open
          onClose={() => setRestrictionTarget(null)}
          subjectType={restrictionTarget.type}
          subjectId={restrictionTarget.id}
          productId={productId || undefined}
        />
      )}
    </div>
  )
}

function IPProfileResult({
  query,
  isLoading,
  error,
  detail,
  canDispose,
  onAddRestriction,
}: {
  query: string
  isLoading: boolean
  error: unknown
  detail?: RiskIPProfileDetail
  canDispose: boolean
  onAddRestriction: () => void
}) {
  const { t } = useI18n()
  if (isLoading) return <div className="h-64 animate-pulse rounded-xl bg-muted" />
  if (error || !detail) {
    return <p className="text-sm text-destructive">{error ? riskErrorText(error, t) : t("risk.error.generic")}</p>
  }
  const profile = detail.profile
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="font-mono text-lg">{query}</CardTitle>
          <Badge className={stateTone(profile.risk_state)}>{label(t, "state", profile.risk_state)}</Badge>
          <Badge variant="secondary">
            {t("risk.score")}: {profile.risk_score}
          </Badge>
        </div>
        <CardDescription>
          {t("risk.firstSeen")}: {formatDate(profile.first_seen_at)} · {t("risk.lastSeen")}:{" "}
          {formatDate(profile.last_seen_at)}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.licenses")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.license_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.devices")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.device_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.requests")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.request_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.blocked")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.blocked_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.classification")}</p>
            <p className="mt-1 text-sm">
              {profile.country_code || "-"} {profile.asn ? `AS${profile.asn}` : ""}
            </p>
            <p className="truncate text-xs text-muted-foreground">
              {profile.organization || profile.classification_source || "-"}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Flag active={profile.is_trusted_egress}>{t("risk.labelType.trusted_egress")}</Flag>
          <Flag active={profile.is_shared_network}>{t("risk.labelType.shared_nat")}</Flag>
          <Flag active={profile.is_hosting}>{t("risk.flag.hosting")}</Flag>
          <Flag active={profile.is_proxy}>{t("risk.flag.proxy")}</Flag>
          <Flag active={profile.is_vpn}>{t("risk.flag.vpn")}</Flag>
          <Flag active={profile.is_tor}>{t("risk.flag.tor")}</Flag>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.linkedLicenses")}</h3>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.license")}</DataTableHead>
                <DataTableHead>{t("risk.status")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.useCount")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.blocked")}</DataTableHead>
                <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {detail.licenses.length === 0 && <DataTableEmpty colSpan={5} message={t("risk.noLicenses")} />}
              {detail.licenses.map((item) => (
                <DataTableRow key={item.license_id}>
                  <DataTableCell>
                    <Link
                      to={`/admin/licenses?id=${encodeURIComponent(item.license_id)}`}
                      className="font-mono text-xs text-primary hover:underline"
                    >
                      {item.license_id}
                    </Link>
                    <p className="text-xs text-muted-foreground">
                      {item.product_name || "-"} / {item.plan_name || "-"}
                    </p>
                  </DataTableCell>
                  <DataTableCell>{item.status}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{item.use_count}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{item.blocked_count}</DataTableCell>
                  <DataTableCell className="text-xs text-muted-foreground">
                    {formatDate(item.last_seen_at)}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>

        <ProfileRestrictions detail={detail} canDispose={canDispose} onAdd={onAddRestriction} />

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.recentEvents")}</h3>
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
              {detail.events.length === 0 && <DataTableEmpty colSpan={4} message={t("risk.noEvents")} />}
              {detail.events.map((event) => (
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
                  <DataTableCell className="text-xs text-muted-foreground">
                    {formatDate(event.last_seen_at)}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.signals")}</h3>
          <SignalsTable signals={detail.signals} />
        </div>
      </CardContent>
    </Card>
  )
}

function DeviceProfileResult({
  isLoading,
  error,
  detail,
  canDispose,
  onAddRestriction,
}: {
  isLoading: boolean
  error: unknown
  detail?: RiskDeviceProfileDetail
  canDispose: boolean
  onAddRestriction: () => void
}) {
  const { t } = useI18n()
  if (isLoading) return <div className="h-64 animate-pulse rounded-xl bg-muted" />
  if (error || !detail) {
    return <p className="text-sm text-destructive">{error ? riskErrorText(error, t) : t("risk.error.generic")}</p>
  }
  const profile = detail.profile
  const synthetic: RiskIPProfileDetail = {
    profile: {
      ip_address: profile.device_ref,
      first_seen_at: profile.first_seen_at,
      last_seen_at: profile.last_seen_at,
      license_count: profile.license_count,
      device_count: profile.seat_count,
      request_count: 0,
      blocked_count: 0,
      risk_score: profile.risk_score,
      risk_state: profile.risk_state,
      is_hosting: false,
      is_proxy: false,
      is_vpn: false,
      is_tor: false,
      is_shared_network: false,
      is_trusted_egress: false,
      updated_at: profile.updated_at,
    },
    licenses: detail.licenses.map((item) => ({
      ...item,
      use_count: 0,
      blocked_count: 0,
    })),
    events: detail.events,
    restrictions: detail.restrictions,
    signals: detail.signals,
  }
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="font-mono text-lg">{profile.device_ref}</CardTitle>
          <Badge className={stateTone(profile.risk_state)}>{label(t, "state", profile.risk_state)}</Badge>
          <Badge variant="secondary">
            {t("risk.score")}: {profile.risk_score}
          </Badge>
        </div>
        <CardDescription>
          {t("risk.product")}: {profile.product_id} · {t("risk.firstSeen")}: {formatDate(profile.first_seen_at)} ·{" "}
          {t("risk.lastSeen")}: {formatDate(profile.last_seen_at)}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="grid gap-3 sm:grid-cols-4">
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.licenses")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.license_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.seats")}</p>
            <p className="text-xl font-semibold tabular-nums">{profile.seat_count}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.firstIP")}</p>
            <p className="mt-1 font-mono text-xs">{profile.first_ip || "-"}</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-xs text-muted-foreground">{t("risk.lastIP")}</p>
            <p className="mt-1 font-mono text-xs">{profile.last_ip || "-"}</p>
          </div>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.linkedLicenses")}</h3>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.license")}</DataTableHead>
                <DataTableHead>{t("risk.status")}</DataTableHead>
                <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {detail.licenses.length === 0 && <DataTableEmpty colSpan={3} message={t("risk.noLicenses")} />}
              {detail.licenses.map((item) => (
                <DataTableRow key={item.license_id}>
                  <DataTableCell>
                    <Link
                      to={`/admin/licenses?id=${encodeURIComponent(item.license_id)}`}
                      className="font-mono text-xs text-primary hover:underline"
                    >
                      {item.license_id}
                    </Link>
                    <p className="text-xs text-muted-foreground">
                      {item.product_name || "-"} / {item.plan_name || "-"}
                    </p>
                  </DataTableCell>
                  <DataTableCell>{item.status}</DataTableCell>
                  <DataTableCell className="text-xs text-muted-foreground">
                    {formatDate(item.last_seen_at)}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.observedIPs")}</h3>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.ip")}</DataTableHead>
                <DataTableHead>{t("risk.state")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.licenses")}</DataTableHead>
                <DataTableHead className="text-right">{t("risk.blocked")}</DataTableHead>
                <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {detail.ips.length === 0 && <DataTableEmpty colSpan={5} message={t("risk.noIPs")} />}
              {detail.ips.map((ip) => (
                <DataTableRow key={ip.ip_address}>
                  <DataTableCell>
                    <code className="text-xs">{ip.ip_address}</code>
                  </DataTableCell>
                  <DataTableCell>
                    <Badge className={stateTone(ip.risk_state)}>{label(t, "state", ip.risk_state)}</Badge>
                  </DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{ip.license_count}</DataTableCell>
                  <DataTableCell className="text-right tabular-nums">{ip.blocked_count}</DataTableCell>
                  <DataTableCell className="text-xs text-muted-foreground">{formatDate(ip.last_seen_at)}</DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>

        <ProfileRestrictions detail={synthetic} canDispose={canDispose} onAdd={onAddRestriction} />

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.recentEvents")}</h3>
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("risk.severity")}</DataTableHead>
                <DataTableHead>{t("risk.rule")}</DataTableHead>
                <DataTableHead>{t("risk.lastSeen")}</DataTableHead>
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {detail.events.length === 0 && <DataTableEmpty colSpan={3} message={t("risk.noEvents")} />}
              {detail.events.map((event) => (
                <DataTableRow key={event.id}>
                  <DataTableCell>
                    <Badge className={severityTone(event.severity)}>{label(t, "severity", event.severity)}</Badge>
                  </DataTableCell>
                  <DataTableCell>
                    <code className="text-xs">{event.rule_key}</code>
                  </DataTableCell>
                  <DataTableCell className="text-xs text-muted-foreground">
                    {formatDate(event.last_seen_at)}
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-semibold">{t("risk.signals")}</h3>
          <SignalsTable signals={detail.signals} />
        </div>
      </CardContent>
    </Card>
  )
}
