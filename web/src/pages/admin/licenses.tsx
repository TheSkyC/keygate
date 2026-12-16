import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  AlertTriangle,
  Ban,
  Check,
  Copy,
  Download,
  Eye,
  FileText,
  Mail,
  Package,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Trash2,
  Unlink,
} from "lucide-react"
import { useRef, useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import { CopyableId } from "@/components/copyable-id"
import { HelpTip } from "@/components/help-tip"
import { PlanSelect } from "@/components/plan-select"
import { ProductSelect } from "@/components/product-select"
import { showToast } from "@/components/toast"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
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
  DataTableSortHead,
  useServerPagination,
  useServerSort,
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
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { type TranslationKeys, useI18n } from "@/i18n"
import {
  type AdminLicenseDetail,
  type AdminSeat,
  admin,
  type DeviceSeat,
  type DeviceSeatStatus,
  errorCode,
  errorDetails,
  type License,
  type LicenseBatchCreateRequest,
  type LicenseBatchResult,
  type LicenseIPAction,
  type LicenseIPEvent,
  type LicenseIPOutcome,
  type LicenseIPPolicy,
  type Plan,
  type UsageCounter,
} from "@/lib/api"
import { cn, formatDate, formatLicenseExpiry, maskKey, statusColor } from "@/lib/utils"
import { LicenseCleanupDialog } from "./license-cleanup-dialog"
import { cleanupReasonLabel } from "./license-cleanup-utils"
import { DeleteLicenseDialog, type LicenseDeleteTarget } from "./license-delete-dialog"
import { LicenseRiskTab } from "./license-risk-tab"

type LicenseKeyMode = "random" | "exact" | "template"
type DeviceSeatFilter = DeviceSeatStatus | "all"

const DEVICE_SEAT_FILTERS: DeviceSeatFilter[] = ["all", "active", "expired", "revoked"]

type CreateLicenseSubmission =
  | {
      kind: "single"
      data: {
        product_id: string
        plan_id: string
        email: string
        notes?: string
        external_customer_id?: string
        external_workspace_id?: string
        valid_until?: string
        key_mode: LicenseKeyMode
        key_value?: string
        key_template?: string
      }
    }
  | {
      kind: "batch"
      data: LicenseBatchCreateRequest
      idempotencyKey: string
    }

function normalizeLicenseKey(value: string): string {
  return value.trim().toUpperCase()
}

function validLicenseKey(value: string): boolean {
  const key = normalizeLicenseKey(value)
  return key.length > 0 && key.length <= 128 && /^[A-Z0-9_-]+$/.test(key)
}

function normalizeEmailDomain(value: string): string {
  return value.trim().replace(/^@+/, "").toLowerCase()
}

function validEmailDomain(value: string): boolean {
  const domain = normalizeEmailDomain(value)
  return (
    domain.length > 0 &&
    domain.length <= 253 &&
    domain.includes(".") &&
    !domain.includes("..") &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(domain)
  )
}

function validEmailAddress(value: string): boolean {
  const email = value.trim()
  if (email.length === 0 || email.length > 254 || /\s/.test(email)) return false
  const parts = email.split("@")
  if (parts.length !== 2 || parts[0] === "" || parts[1] === "") return false
  const domain = parts[1]
  return !domain.startsWith(".") && !domain.endsWith(".") && !domain.includes("..")
}

function templateProblem(template: string, count: number): "empty" | "format" | "unique" | null {
  const normalized = normalizeLicenseKey(template)
  if (!normalized) return "empty"
  if (normalized.length > 128) return "format"
  const skeleton = normalized.replace(/\{(RANDOM|SEQ|BATCH|DATE)\}/g, "X")
  if (/[{}]/.test(skeleton) || !/^[A-Z0-9_-]+$/.test(skeleton)) return "format"
  if (count > 1 && !/\{(RANDOM|SEQ|BATCH)\}/.test(normalized)) return "unique"
  return null
}

function previewKeyTemplate(template: string, count: number): { id: string; key: string }[] {
  const normalized = normalizeLicenseKey(template)
  if (!normalized) return []
  const now = new Date()
  const date = `${now.getUTCFullYear()}${String(now.getUTCMonth() + 1).padStart(2, "0")}${String(
    now.getUTCDate(),
  ).padStart(2, "0")}`
  const width = Math.max(4, String(count).length)
  return Array.from({ length: Math.min(count, 5) }, (_, i) => ({
    id: String(i + 1),
    key: normalized
      .replaceAll("{RANDOM}", "XXXXXXXX")
      .replaceAll("{SEQ}", String(i + 1).padStart(width, "0"))
      .replaceAll("{BATCH}", "A1B2C3D4")
      .replaceAll("{DATE}", date),
  }))
}

function csvCell(value: unknown): string {
  return `"${String(value ?? "").replaceAll('"', '""')}"`
}

function downloadText(filename: string, contents: string, type: string): void {
  const url = URL.createObjectURL(new Blob([contents], { type }))
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function newIdempotencyKey(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID()
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

// A date picked in the expiry field means "valid through that whole
// day" in the admin's local timezone, so the license dies at local
// 23:59:59 rather than end-of-day UTC (which renders as an odd
// mid-evening time for anyone west of Greenwich).
function endOfDayISO(date: string): string {
  const [y, m, d] = date.split("-").map(Number)
  return new Date(y, m - 1, d, 23, 59, 59).toISOString()
}

// Inverse of endOfDayISO for prefilling the date input: the stored
// instant rendered as a local YYYY-MM-DD (slicing the UTC string
// would land on the next day for anyone west of Greenwich).
function localDateValue(iso: string): string {
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

function localDateTimeValue(iso: string): string {
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function formatDeviceSeatNo(seatNo: number): string {
  return `#${String(seatNo).padStart(3, "0")}`
}

function formatRemainingTime(seconds: number, locale: string): string {
  if (seconds <= 0) return "-"
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: "always", style: "short" })
  if (seconds >= 86400) return rtf.format(-Math.floor(seconds / 86400), "day")
  if (seconds >= 3600) return rtf.format(-Math.floor(seconds / 3600), "hour")
  return rtf.format(-Math.max(1, Math.ceil(seconds / 60)), "minute")
}

const IP_ACTIONS: LicenseIPAction[] = [
  "activate",
  "verify",
  "deactivate",
  "usage",
  "usage_status",
  "entitlement",
  "floating_checkout",
  "floating_heartbeat",
  "floating_checkin",
  "download",
  "feed",
]

const IP_OUTCOMES: LicenseIPOutcome[] = ["allowed", "blocked", "failed"]

type Translate = (key: TranslationKeys, params?: Record<string, string | number>) => string

function ipActionLabel(action: string, t: Translate): string {
  if ((IP_ACTIONS as string[]).includes(action)) {
    return t(`licenses.ipAction.${action}` as TranslationKeys)
  }
  return action || "-"
}

function ipOutcomeLabel(outcome: string, t: Translate): string {
  if ((IP_OUTCOMES as string[]).includes(outcome)) {
    return t(`licenses.ipOutcome.${outcome}` as TranslationKeys)
  }
  return outcome || "-"
}

function ipOutcomeColor(outcome: string): string {
  if (outcome === "allowed") return "bg-emerald-100 text-emerald-800"
  if (outcome === "blocked") return "bg-red-100 text-red-800"
  if (outcome === "failed") return "bg-orange-100 text-orange-800"
  return "bg-muted text-muted-foreground"
}

function ipPolicyErrorMessage(error: Error, t: Translate): string {
  switch (errorCode(error)) {
    case "IP_ALLOWLIST_INVALID_CIDR":
      return t("licenses.ipAllowlistInvalid")
    case "IP_ALLOWLIST_CONFLICT":
      return t("licenses.ipAllowlistConflict")
    case "IP_ALLOWLIST_EMPTY":
      return t("licenses.ipAllowlistEmptyError")
    default:
      return error.message
  }
}

function ipActivityErrorMessage(error: Error, t: Translate): string {
  switch (errorCode(error)) {
    case "INVALID_IP":
      return t("licenses.ipActivityInvalidIp")
    case "INVALID_TIME":
      return t("licenses.ipActivityInvalidTime")
    case "INVALID_TIME_RANGE":
      return t("licenses.ipActivityInvalidRange")
    default:
      return error.message
  }
}

function PolicySwitch({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean
  onChange: (checked: boolean) => void
  disabled?: boolean
  label: string
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50",
        checked ? "bg-primary" : "bg-muted-foreground/30",
      )}
    >
      <span
        className={cn(
          "inline-block h-5 w-5 rounded-full bg-background shadow transition-transform",
          checked ? "translate-x-5" : "translate-x-0.5",
        )}
      />
    </button>
  )
}

export default function LicensesPage() {
  const { t, locale } = useI18n()
  const qc = useQueryClient()
  const [productFilter, setProductFilter] = useState<string>("")
  // Ended licenses (expired, canceled, revoked) stay on record but out
  // of the way: the list opens on the current ones. "" = every status.
  const [statusFilter, setStatusFilter] = useState<string>("current")
  const [search, setSearch] = useState("")
  // Reordering reshuffles every page, so the sort state joins the
  // filters that send the pager back to page one.
  const srt = useServerSort("created_at", "desc")
  const pg = useServerPagination(20, [productFilter, statusFilter, search, srt.sort, srt.order])

  const { data: productsData } = useQuery({
    // One row is all this page needs from the catalogue: whether the
    // install has any product at all, and which one a new form starts
    // on. The pickers fetch their own candidates, with search.
    queryKey: ["admin", "products", "newest"],
    queryFn: () => admin.listProducts({ limit: 1 }),
  })
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "licenses", productFilter, statusFilter, search, srt.sort, srt.order, pg.page, pg.pageSize],
    queryFn: () =>
      admin.listLicenses({
        product_id: productFilter || undefined,
        status: statusFilter || undefined,
        search: search || undefined,
        ...srt.params,
        ...pg.params,
      }),
  })

  const [creating, setCreating] = useState(false)
  const [batchResult, setBatchResult] = useState<LicenseBatchResult | null>(null)
  // The open license lives in the URL (?id=), so the dashboard's links
  // to a license, a reload and the back button all land on it.
  const [params, setParams] = useSearchParams()
  const viewing = params.get("id")
  const setViewing = (id: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (id) next.set("id", id)
        else next.delete("id")
        return next
      },
      { replace: !id },
    )

  const products = productsData?.products || []
  const { items: licenses, total, totalPages } = pg.from(data, data?.licenses)
  const [deleteTarget, setDeleteTarget] = useState<LicenseDeleteTarget | null>(null)
  const [cleanupOpen, setCleanupOpen] = useState(false)

  // Set as the form is submitted, before the mutation is pending, so a
  // double click issues one license, not two.
  const issuing = useRef(false)
  const createMut = useMutation({
    mutationFn: (data: Extract<CreateLicenseSubmission, { kind: "single" }>["data"]) => admin.createLicense(data),
    onSuccess: () => {
      // The dashboard's totals and the product's counts change too.
      qc.invalidateQueries({ queryKey: ["admin"] })
      setCreating(false)
      showToast(t("toast.licenseCreated"), "success")
    },
    onError: (e: Error) => showToast(e.message, "error"),
    onSettled: () => {
      issuing.current = false
    },
  })
  const batchMut = useMutation({
    mutationFn: ({ data, idempotencyKey }: Extract<CreateLicenseSubmission, { kind: "batch" }>) =>
      admin.createLicenseBatch(data, idempotencyKey),
    onSuccess: (result) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      setCreating(false)
      setBatchResult(result)
    },
    onError: (e: Error) => showToast(e.message, "error"),
    onSettled: () => {
      issuing.current = false
    },
  })

  if (!isLoading && products.length === 0) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight sr-only md:not-sr-only">{t("licenses.title")}</h1>
          <p className="text-muted-foreground">Manage software licenses.</p>
        </div>
        <Card>
          <CardContent className="py-12 text-center">
            <Package className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
            <p className="text-lg font-medium">{t("licenses.noProducts")}</p>
            <p className="text-muted-foreground mt-1 mb-4">{t("licenses.noProductsDesc")}</p>
            <Button asChild>
              <Link to="/admin/products">
                <Plus className="h-4 w-4 mr-2" /> Create Product
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight sr-only md:not-sr-only">{t("licenses.title")}</h1>
          <p className="text-muted-foreground">
            {t(total === 1 ? "licenses.totalOne" : "licenses.totalMany", { count: total.toLocaleString(locale) })}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={() => setCleanupOpen(true)}>
            <Trash2 className="h-4 w-4 mr-2" /> {t("licenses.cleanupToolbar")}
          </Button>
          <Button onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4 mr-2" /> {t("licenses.issue")}
          </Button>
        </div>
      </div>

      {/* Three controls do not fit side by side on a phone, so they
        wrap, and the search box takes the whole first row rather than
        being squeezed to a few characters. */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-auto sm:flex-1 sm:max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder={t("licenses.searchPlaceholder")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
        {/* The two dropdowns share one row on a phone rather than
          taking one each: they fit side by side, and the search box
          above them is the control that needs the full width. */}
        <div className="flex w-full gap-3 sm:w-auto">
          <ProductSelect
            value={productFilter}
            onChange={setProductFilter}
            allLabel={t("filter.allProducts")}
            className="flex-1 sm:w-48 sm:flex-none"
          />
          <Select value={statusFilter || "all"} onValueChange={(v) => setStatusFilter(v === "all" ? "" : v)}>
            <SelectTrigger className="flex-1 sm:w-40 sm:flex-none">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="current">{t("filter.currentLicenses")}</SelectItem>
              <SelectItem value="all">{t("filter.allStatuses")}</SelectItem>
              <SelectSeparator />
              {["active", "trialing", "past_due", "canceled", "expired", "suspended", "revoked"].map((s) => (
                <SelectItem key={s} value={s}>
                  {t(`status.${s}` as TranslationKeys)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <Card>
        <CardContent className="pt-6">
          {isLoading ? (
            <div className="h-64 animate-pulse bg-muted rounded-lg" />
          ) : (
            <>
              <DataTable>
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("licenses.licenseKey")}</DataTableHead>
                    <DataTableSortHead sort={srt} column="email">
                      {t("common.email")}
                    </DataTableSortHead>
                    <DataTableSortHead sort={srt} column="product">
                      {t("common.product")}
                    </DataTableSortHead>
                    <DataTableSortHead sort={srt} column="plan">
                      {t("common.plan")}
                    </DataTableSortHead>
                    <DataTableHead>{t("licenses.activations")}</DataTableHead>
                    <DataTableSortHead sort={srt} column="status">
                      {t("common.status")}
                    </DataTableSortHead>
                    <DataTableSortHead sort={srt} column="valid_until" firstOrder="asc">
                      {t("licenses.validUntil")}
                    </DataTableSortHead>
                    <DataTableSortHead sort={srt} column="created_at" firstOrder="desc">
                      {t("common.created")}
                    </DataTableSortHead>
                    <DataTableHead className="w-24 text-right">{t("common.actions")}</DataTableHead>
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {licenses.length === 0 && (
                    <DataTableEmpty
                      colSpan={9}
                      message={t("licenses.empty")}
                      action={
                        // A license that is not in the filtered list may
                        // still exist: one step to look everywhere.
                        statusFilter && (
                          <Button variant="outline" size="sm" onClick={() => setStatusFilter("")}>
                            {t("filter.showAllStatuses")}
                          </Button>
                        )
                      }
                    />
                  )}
                  {licenses.map((lic) => (
                    <DataTableRow key={lic.id}>
                      <DataTableCell>
                        <code className="text-xs bg-muted px-1.5 py-0.5 rounded whitespace-nowrap">
                          {maskKey(data?.license_key_hints?.[lic.id], data?.license_key_prefixes?.[lic.id])}
                        </code>
                      </DataTableCell>
                      <DataTableCell className="font-medium">
                        {lic.email || <span className="text-muted-foreground">{t("licenses.noEmail")}</span>}
                      </DataTableCell>
                      <DataTableCell className="text-muted-foreground">{lic.product?.name || "-"}</DataTableCell>
                      <DataTableCell className="text-muted-foreground">{lic.plan?.name || "-"}</DataTableCell>
                      {/* What "in use" counts depends on the plan. A
                        floating plan holds its seats in its own table,
                        so reading activations there reports an empty
                        licence however full it is. SaaS is seat-based
                        and has neither, so it gets nothing rather than
                        a number that never moves. */}
                      <DataTableCell className="text-muted-foreground text-xs whitespace-nowrap">
                        {lic.product?.type === "saas"
                          ? "-"
                          : `${
                              lic.plan?.license_model === "floating"
                                ? (lic.active_session_count ?? 0)
                                : (lic.activation_count ?? 0)
                            } / ${(lic.activation_limit ?? lic.plan?.max_activations) || "-"}`}
                      </DataTableCell>
                      <DataTableCell>
                        <Badge className={statusColor(lic.status)}>
                          {t(`status.${lic.status}` as TranslationKeys)}
                        </Badge>
                      </DataTableCell>
                      <DataTableCell className="text-muted-foreground text-xs">
                        {formatLicenseExpiry(lic.valid_until, t)}
                      </DataTableCell>
                      <DataTableCell className="text-muted-foreground text-xs">
                        {formatDate(lic.created_at)}
                      </DataTableCell>
                      <DataTableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          {data?.license_cleanup?.[lic.id]?.deletable && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="text-destructive hover:text-destructive"
                              title={t("licenses.deletePermanently")}
                              aria-label={t("licenses.deletePermanently")}
                              onClick={() =>
                                setDeleteTarget({
                                  ...lic,
                                  license_key_hint: data.license_key_hints?.[lic.id],
                                  license_key_prefix: data.license_key_prefixes?.[lic.id],
                                  cleanup: data.license_cleanup[lic.id],
                                })
                              }
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            title={t("licenses.detail")}
                            aria-label={t("licenses.detail")}
                            onClick={() => setViewing(lic.id)}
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

      {/* Create */}
      {creating && (
        <CreateLicenseDialog
          open
          onClose={() => setCreating(false)}
          products={products}
          onSubmit={(submission) => {
            if (issuing.current) return
            issuing.current = true
            if (submission.kind === "single") createMut.mutate(submission.data)
            else batchMut.mutate(submission)
          }}
          loading={createMut.isPending || batchMut.isPending}
        />
      )}

      {/* Detail */}
      {viewing && <LicenseDetail key={viewing} id={viewing} onClose={() => setViewing(null)} />}

      {cleanupOpen && <LicenseCleanupDialog initialProductId={productFilter} onClose={() => setCleanupOpen(false)} />}

      {deleteTarget && (
        <DeleteLicenseDialog
          license={deleteTarget}
          onClose={() => setDeleteTarget(null)}
          onDeleted={() => setDeleteTarget(null)}
        />
      )}

      {batchResult && <BatchResultDialog result={batchResult} onClose={() => setBatchResult(null)} />}
    </div>
  )
}

function CreateLicenseDialog({
  open,
  onClose,
  products,
  onSubmit,
  loading,
}: {
  open: boolean
  onClose: () => void
  products: { id: string; name: string; type?: string }[]
  onSubmit: (submission: CreateLicenseSubmission) => void
  loading: boolean
}) {
  const { t } = useI18n()
  const [productId, setProductId] = useState(products[0]?.id || "")
  const [email, setEmail] = useState("")
  const [emailDomain, setEmailDomain] = useState("")
  const [countText, setCountText] = useState("1")
  const [notes, setNotes] = useState("")
  const [planId, setPlanId] = useState("")
  const [externalCustomerID, setExternalCustomerID] = useState("")
  const [externalWorkspaceID, setExternalWorkspaceID] = useState("")
  const [validUntil, setValidUntil] = useState("")
  const [keyMode, setKeyMode] = useState<LicenseKeyMode>("random")
  const [fixedKey, setFixedKey] = useState("")
  const [keyTemplate, setKeyTemplate] = useState("")
  const idempotencyKey = useRef<string | null>(null)
  const idempotencyBody = useRef<string | null>(null)

  const count = Number(countText)
  const countValid = Number.isInteger(count) && count >= 1 && count <= 500
  const isBatch = countValid && count > 1
  const normalizedTemplate = normalizeLicenseKey(keyTemplate)
  const normalizedEmailDomain = normalizeEmailDomain(emailDomain)
  const templateIssue = keyMode === "template" ? templateProblem(keyTemplate, countValid ? count : 1) : null
  const fixedKeyValid = keyMode !== "exact" || validLicenseKey(fixedKey)
  const templateValid = keyMode !== "template" || templateIssue === null
  const emailValid = isBatch
    ? normalizedEmailDomain === "" || validEmailDomain(normalizedEmailDomain)
    : email.trim() === "" || validEmailAddress(email)
  const fixedBatchBlocked = isBatch && keyMode === "exact"
  const lowEntropyKey = keyMode === "exact" && validLicenseKey(fixedKey) && normalizeLicenseKey(fixedKey).length < 16
  const preview = keyMode === "template" ? previewKeyTemplate(normalizedTemplate, countValid ? count : 1) : []

  // Show a hint right under the product dropdown so admin knows what
  // they're committing to — saas licenses don't get device activation,
  // desktop licenses don't get seats, etc. Mirrors the backend
  // capability gate so admins can predict downstream behavior.
  // Same reason as the plan form: the picked product may be outside
  // the page the picker loaded, and the hint below (and the capability
  // it implies) has to describe the product actually chosen.
  const { data: selectedProduct } = useQuery({
    queryKey: ["admin", "product", productId],
    queryFn: () => admin.getProduct(productId),
    enabled: !!productId,
  })
  const productType = selectedProduct?.type
  const typeHintKey =
    productType === "desktop"
      ? "products.desktopDesc"
      : productType === "saas"
        ? "products.saasDesc"
        : productType === "hybrid"
          ? "products.hybridDesc"
          : null

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="h-[min(680px,85vh)]">
        <DialogHeader>
          <DialogTitle>{t("licenses.issue")}</DialogTitle>
          <DialogDescription>{t("licenses.issueDesc")}</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (loading || !countValid || !emailValid || !fixedKeyValid || !templateValid || fixedBatchBlocked) {
              return
            }
            const common = {
              product_id: productId,
              plan_id: planId,
              notes: notes.trim() || undefined,
              external_customer_id: externalCustomerID.trim() || undefined,
              external_workspace_id: externalWorkspaceID.trim() || undefined,
              valid_until: validUntil ? endOfDayISO(validUntil) : undefined,
            }
            if (isBatch) {
              const data: LicenseBatchCreateRequest = {
                ...common,
                count,
                key_mode: keyMode,
                email_mode: normalizedEmailDomain ? "random" : "none",
                email_domain: normalizedEmailDomain || undefined,
                send_email: false,
              }
              if (keyMode === "exact") data.key_value = normalizeLicenseKey(fixedKey)
              if (keyMode === "template") data.key_template = normalizedTemplate
              const body = JSON.stringify(data)
              if (idempotencyKey.current === null || idempotencyBody.current !== body) {
                idempotencyKey.current = newIdempotencyKey()
                idempotencyBody.current = body
              }
              onSubmit({ kind: "batch", data, idempotencyKey: idempotencyKey.current })
              return
            }
            onSubmit({
              kind: "single",
              data: {
                ...common,
                email: email.trim(),
                key_mode: keyMode,
                key_value: keyMode === "exact" ? normalizeLicenseKey(fixedKey) : undefined,
                key_template: keyMode === "template" ? normalizedTemplate : undefined,
              },
            })
          }}
          className="flex min-h-0 flex-1 flex-col gap-4"
        >
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label>{t("common.product")}</Label>
              <ProductSelect
                value={productId}
                onChange={(v) => {
                  setProductId(v)
                  setPlanId("")
                }}
                className="w-full"
                withType
              />
              {typeHintKey && <p className="text-xs text-muted-foreground">{t(typeHintKey)}</p>}
            </div>
            <div className="space-y-2">
              <Label>{t("common.plan")}</Label>
              <PlanSelect
                productId={productId}
                value={planId}
                onChange={setPlanId}
                placeholder={t("licenses.selectPlan")}
                className="w-full"
                withType
              />
            </div>
            <div className="space-y-2">
              <Label>{t("licenses.quantity")}</Label>
              <Input
                type="number"
                min={1}
                max={500}
                value={countText}
                onChange={(e) => setCountText(e.target.value)}
                required
              />
              <p className="text-xs text-muted-foreground">{t("licenses.quantityHint")}</p>
            </div>
            <div className="space-y-2">
              <Label>{t("licenses.keyMode")}</Label>
              <Select value={keyMode} onValueChange={(value) => setKeyMode(value as LicenseKeyMode)}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="random">{t("licenses.keyModeRandom")}</SelectItem>
                  <SelectItem value="exact">{t("licenses.keyModeExact")}</SelectItem>
                  <SelectItem value="template">{t("licenses.keyModeTemplate")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {keyMode === "exact" && (
              <div className="space-y-2">
                <Label>{t("licenses.fixedKey")}</Label>
                <Input
                  value={fixedKey}
                  onChange={(e) => setFixedKey(e.target.value.toUpperCase())}
                  placeholder="ABCD"
                  maxLength={128}
                  required
                />
                <p className="text-xs text-muted-foreground">{t("licenses.fixedKeyHint")}</p>
                {!fixedKeyValid && <p className="text-xs text-destructive">{t("licenses.invalidKey")}</p>}
                {fixedBatchBlocked && <p className="text-xs text-destructive">{t("licenses.fixedKeyBatch")}</p>}
                {fixedBatchBlocked && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setKeyMode("template")
                      setKeyTemplate(`${normalizeLicenseKey(fixedKey) || "ABCD"}-{batch}-{seq}`)
                    }}
                  >
                    <RefreshCw className="mr-2 h-3.5 w-3.5" />
                    {t("licenses.convertToTemplate")}
                  </Button>
                )}
                {lowEntropyKey && (
                  <div className="flex items-start gap-2 rounded-md border border-amber-300/60 bg-amber-50 p-3 text-xs text-amber-800 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-300">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{t("licenses.fixedKeyRisk")}</span>
                  </div>
                )}
              </div>
            )}
            {keyMode === "template" && (
              <div className="space-y-2">
                <Label>{t("licenses.keyTemplate")}</Label>
                <Input
                  value={keyTemplate}
                  onChange={(e) => setKeyTemplate(e.target.value.toUpperCase())}
                  placeholder="ABCD-{batch}-{seq}"
                  maxLength={128}
                  required
                />
                <p className="text-xs text-muted-foreground">{t("licenses.keyTemplateHint")}</p>
                {templateIssue === "format" && (
                  <p className="text-xs text-destructive">{t("licenses.invalidTemplate")}</p>
                )}
                {templateIssue === "unique" && (
                  <p className="text-xs text-destructive">{t("licenses.templateNeedsVariation")}</p>
                )}
                {preview.length > 0 && templateIssue === null && (
                  <div className="rounded-md border bg-muted/40 p-3">
                    <p className="mb-2 text-xs font-medium">{t("licenses.keyTemplatePreview")}</p>
                    <div className="flex flex-wrap gap-1.5">
                      {preview.map((item) => (
                        <code key={item.id} className="rounded bg-background px-1.5 py-0.5 text-xs">
                          {item.key}
                        </code>
                      ))}
                    </div>
                    <p className="mt-2 text-xs text-muted-foreground">{t("licenses.keyTemplatePreviewHint")}</p>
                  </div>
                )}
              </div>
            )}
            <div className="space-y-2">
              <Label>{isBatch ? t("licenses.emailDomain") : t("licenses.emailOptional")}</Label>
              {isBatch ? (
                <>
                  <Input
                    value={emailDomain}
                    onChange={(e) => setEmailDomain(e.target.value)}
                    placeholder="example.com"
                  />
                  <p className="text-xs text-muted-foreground">{t("licenses.emailDomainHint")}</p>
                  {normalizedEmailDomain !== "" && !emailValid && (
                    <p className="text-xs text-destructive">{t("licenses.invalidEmailDomain")}</p>
                  )}
                </>
              ) : (
                <>
                  <Input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="customer@example.com"
                  />
                  <p className="text-xs text-muted-foreground">{t("licenses.emailOptionalHint")}</p>
                  {email.trim() !== "" && !emailValid && (
                    <p className="text-xs text-destructive">{t("licenses.invalidEmail")}</p>
                  )}
                </>
              )}
            </div>
            <div className="space-y-2">
              <Label>{t("licenses.notesOptional")}</Label>
              <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label>{t("licenses.validUntilOptional")}</Label>
              <Input
                type="date"
                value={validUntil}
                min={localDateValue(new Date().toISOString())}
                onChange={(e) => setValidUntil(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">{t("licenses.validUntilHint")}</p>
            </div>
            {/* External identifiers — opaque strings the merchant uses
              to map their own user/workspace model to this license.
              Both optional; leave blank if not integrating with an
              external system. */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-2">
                <Label>{t("licenses.externalCustomerID")}</Label>
                <Input
                  value={externalCustomerID}
                  onChange={(e) => setExternalCustomerID(e.target.value)}
                  placeholder={t("licenses.externalIDPlaceholder")}
                  maxLength={256}
                />
              </div>
              <div className="space-y-2">
                <Label>{t("licenses.externalWorkspaceID")}</Label>
                <Input
                  value={externalWorkspaceID}
                  onChange={(e) => setExternalWorkspaceID(e.target.value)}
                  placeholder={t("licenses.externalIDPlaceholder")}
                  maxLength={256}
                />
              </div>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              disabled={
                loading ||
                !planId ||
                !countValid ||
                !emailValid ||
                !fixedKeyValid ||
                !templateValid ||
                fixedBatchBlocked
              }
            >
              {loading ? t("common.loading") : isBatch ? t("licenses.batchIssue") : t("licenses.issue")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function BatchResultDialog({ result, onClose }: { result: LicenseBatchResult; onClose: () => void }) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)
  const safeBatch = result.batch_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 12) || "batch"
  const keys = result.licenses.map((license) => license.license_key)

  const copyAll = () => {
    navigator.clipboard.writeText(keys.join("\n"))
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const exportCSV = () => {
    const fields = [
      "batch_id",
      "license_key",
      "product",
      "plan",
      "email",
      "status",
      "notes",
      "activation_term_minutes",
      "created_at",
    ]
    const rows = result.licenses.map((license) =>
      [
        result.batch_id,
        license.license_key,
        license.product?.name || license.product_id,
        license.plan?.name || license.plan_id,
        license.email,
        license.status,
        license.notes || "",
        license.activation_term_minutes,
        license.created_at,
      ]
        .map(csvCell)
        .join(","),
    )
    downloadText(
      `keygate-${safeBatch}.csv`,
      `\uFEFF${[fields.join(","), ...rows].join("\r\n")}`,
      "text/csv;charset=utf-8",
    )
  }

  const exportTXT = () => {
    downloadText(`keygate-${safeBatch}.txt`, `${keys.join("\r\n")}\r\n`, "text/plain;charset=utf-8")
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="flex h-[min(760px,88vh)] max-w-3xl flex-col overflow-hidden">
        <DialogHeader>
          <DialogTitle>{t("licenses.batchCreated")}</DialogTitle>
          <DialogDescription>
            {t("licenses.batchCreatedDesc", { count: result.created_count, batch: result.batch_id })}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span>{t("licenses.batchId")}:</span>
          <code className="rounded bg-muted px-1.5 py-0.5 text-foreground">{result.batch_id}</code>
          <span>·</span>
          <span>
            {result.created_count}/{result.requested_count}
          </span>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto rounded-md border">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-muted/95 backdrop-blur">
              <tr>
                <th className="w-12 px-3 py-2 font-medium">#</th>
                <th className="px-3 py-2 font-medium">{t("licenses.licenseKey")}</th>
                <th className="px-3 py-2 font-medium">{t("common.email")}</th>
              </tr>
            </thead>
            <tbody>
              {result.licenses.map((license, index) => (
                <tr key={license.id} className="border-t">
                  <td className="px-3 py-2 text-muted-foreground">{index + 1}</td>
                  <td className="px-3 py-2">
                    <code className="whitespace-nowrap rounded bg-muted px-1.5 py-0.5">{license.license_key}</code>
                  </td>
                  <td className="px-3 py-2 text-muted-foreground">{license.email || t("licenses.noEmail")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="text-xs text-muted-foreground">{t("licenses.batchResultHint")}</p>
        <DialogFooter className="flex-wrap sm:justify-between">
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={copyAll}>
              {copied ? <Check className="mr-2 h-4 w-4" /> : <Copy className="mr-2 h-4 w-4" />}
              {copied ? t("licenses.copyAllDone") : t("licenses.copyAll")}
            </Button>
            <Button variant="outline" onClick={exportCSV}>
              <Download className="mr-2 h-4 w-4" />
              {t("licenses.exportCsv")}
            </Button>
            <Button variant="outline" onClick={exportTXT}>
              <FileText className="mr-2 h-4 w-4" />
              {t("licenses.exportTxt")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function LicenseDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const {
    data: lic,
    isLoading,
    error,
  } = useQuery({
    queryKey: ["admin", "license", id],
    queryFn: () => admin.getLicense(id),
  })
  const [copied, setCopied] = useState(false)
  const [changingPlan, setChangingPlan] = useState(false)
  const [fillingEmail, setFillingEmail] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  // null = not editing; "" = editing with empty value (perpetual)
  const [editingValidUntil, setEditingValidUntil] = useState<string | null>(null)

  const revokeMut = useMutation({
    mutationFn: () => admin.revokeLicense(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const resendMut = useMutation({
    mutationFn: () => admin.resendLicenseEmail(id),
    // Queued, not delivered: the mail goes into the retry queue and
    // leaves over SMTP a moment later, so the toast says it is on its
    // way rather than claiming it has arrived.
    onSuccess: (r) => showToast(t("toast.licenseEmailQueued", { email: r.email }), "success"),
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const fillEmailMut = useMutation({
    mutationFn: (email: string) => admin.setLicenseEmail(id, email),
    onSuccess: (updated) => {
      // The PATCH returns the refreshed detail. Put it straight in the
      // cache, then revalidate so other tabs and list rows agree.
      qc.setQueryData<AdminLicenseDetail>(["admin", "license", id], updated)
      qc.invalidateQueries({ queryKey: ["admin", "license", id] })
      qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
      setFillingEmail(false)
      showToast(t("licenses.emailFilled"), "success")
    },
    onError: (e: Error) => {
      if (errorCode(e) === "EMAIL_ALREADY_SET") {
        // Another request or tab filled it first. Show the refreshed
        // address rather than leaving the stale empty form open.
        qc.invalidateQueries({ queryKey: ["admin", "license", id] })
        qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
        setFillingEmail(false)
        showToast(t("licenses.emailAlreadySet"), "error")
        return
      }
      showToast(e.message, "error")
    },
  })
  const suspendMut = useMutation({
    mutationFn: () => admin.suspendLicense(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  // Unlinking is a deliberate act with Stripe's answer behind it: the
  // server asks Stripe whether the subscription is really over and
  // refuses while it is not, so this button cannot quietly detach a
  // licence that is still being billed.
  const [confirmUnlink, setConfirmUnlink] = useState(false)
  const unlinkMut = useMutation({
    mutationFn: () => admin.unlinkStripeSubscription(id),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      setConfirmUnlink(false)
      showToast(r.status === "unlinked" ? t("licenses.unlinkDone") : t("licenses.unlinkNotLinked"), "success")
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const reinstateMut = useMutation({
    mutationFn: () => admin.reinstateLicense(id),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      // Reinstated, but not usable: its expiry ran out while it was
      // suspended, or its Stripe subscription, which it now follows, is
      // paused, ended or unpaid.
      if (res && res.usable === false) {
        if (!lic?.stripe_subscription_id) showToast(t("licenses.reinstatedLapsed"))
        else if (res.status === "suspended") showToast(t("licenses.reinstatedStripePaused"))
        else if (res.status === "canceled") showToast(t("licenses.reinstatedStripeEnded"))
        else showToast(t("licenses.reinstatedStripeUnpaid"))
      }
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const refundMut = useMutation({
    mutationFn: () => admin.refundLicense(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const validUntilMut = useMutation({
    mutationFn: (validUntil: string) => admin.setLicenseValidUntil(id, validUntil),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      setEditingValidUntil(null)
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const [editingUpdatesUntil, setEditingUpdatesUntil] = useState<string | null>(null)
  const updatesUntilMut = useMutation({
    mutationFn: (updatesUntil: string) => admin.setLicenseUpdatesUntil(id, updatesUntil),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      setEditingUpdatesUntil(null)
    },
    onError: (e: Error) =>
      showToast(
        errorCode(e) === "MAINTENANCE_FEATURES_DISABLED" ? t("licenses.maintenanceDisabled") : e.message,
        "error",
      ),
  })
  // Activation deletion is destructive — wrap in a confirmation
  // state so a stray ghost-click on the trash icon (icons sit
  // close together in the row) doesn't immediately revoke a device.
  const [confirmDeactivation, setConfirmDeactivation] = useState<{ id: string; label: string } | null>(null)
  const deleteActMut = useMutation({
    mutationFn: admin.deleteActivation,
    onSuccess: () => {
      // The list behind the dialog counts devices too.
      qc.invalidateQueries({ queryKey: ["admin"] })
      setConfirmDeactivation(null)
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })

  // The key is not in the detail payload — it is fetched per click and
  // the server audits each reveal. Keep it in component state only, so
  // it lives no longer than the open dialog.
  const [revealed, setRevealedKey] = useState<string | null>(null)
  // A key whose hint is no longer the licence's (reissued meanwhile) is
  // not shown or copied.
  const revealedKey = revealed && (!lic?.license_key_hint || revealed.endsWith(lic.license_key_hint)) ? revealed : null
  const revealMut = useMutation({
    mutationFn: () => admin.revealLicenseKey(id),
    onSuccess: (r) => setRevealedKey(r.license_key),
    onError: (e: Error) => showToast(e.message, "error"),
  })
  // A new key for the licence: the old one and the devices it activated
  // stop; members keep their own keys. The new key is shown at once, as
  // a reveal would.
  const [confirmRotate, setConfirmRotate] = useState(false)
  // Set as the confirmation is pressed, before the mutation is pending,
  // so a double click cannot reissue twice.
  const rotating = useRef(false)
  const rotateMut = useMutation({
    mutationFn: () => admin.rotateLicenseKey(id),
    meta: { ownErrors: true },
    onSuccess: (r) => {
      setRevealedKey(r.license_key)
      showToast(t("licenses.rotateKeyDone"), "success")
      qc.invalidateQueries({ queryKey: ["admin", "license", id] })
      qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
    },
    onError: (e: Error) => showToast(e.message, "error"),
    onSettled: () => {
      rotating.current = false
      setConfirmRotate(false)
    },
  })
  const [editingKey, setEditingKey] = useState(false)
  const keyChangeMut = useMutation({
    mutationFn: (key: string) => admin.setLicenseKey(id, key),
    onSuccess: (result) => {
      setRevealedKey(result.license_key)
      qc.invalidateQueries({ queryKey: ["admin", "license", id] })
      qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
      setEditingKey(false)
      showToast(
        result.changed ? t("licenses.keyChangedDesc", { count: result.devices_removed }) : t("licenses.keyUnchanged"),
        "success",
      )
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })
  const copyKey = () => {
    const write = (key: string) => {
      navigator.clipboard.writeText(key)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
    if (revealedKey) {
      write(revealedKey)
      return
    }
    revealMut.mutate(undefined, { onSuccess: (r) => write(r.license_key) })
  }

  return (
    <Dialog open onOpenChange={onClose}>
      {/* One frame for every tab. Sizing to the open tab made the
          overlay jump between long and short content, and put the
          scrollbar on the whole dialog including its header. */}
      <DialogContent className="flex h-[85vh] max-w-4xl flex-col overflow-hidden">
        <DialogHeader>
          <DialogTitle>{t("licenses.detail")}</DialogTitle>
          <DialogDescription>{lic ? lic.email || t("licenses.emailNotSet") : ""}</DialogDescription>
          {lic && <CopyableId id={lic.id} />}
        </DialogHeader>
        {error && !lic ? (
          // Opened from a link (?id=) to a license that is gone, or the
          // read failed: say so rather than load forever.
          <div role="alert" className="space-y-3 py-4">
            <p className="text-sm text-destructive">
              {errorCode(error) === "NOT_FOUND" ? t("licenses.notFound") : error.message}
            </p>
            <Button variant="outline" onClick={onClose}>
              {t("common.close")}
            </Button>
          </div>
        ) : isLoading || !lic ? (
          <div className="h-48 animate-pulse bg-muted rounded-lg" />
        ) : (
          <Tabs defaultValue="info" className="flex min-h-0 flex-1 flex-col">
            <TabsList className="shrink-0">
              <TabsTrigger value="info">{t("licenses.info")}</TabsTrigger>
              <TabsTrigger value="usage">{t("licenses.usage")}</TabsTrigger>
              {lic.activation_term_scope === "device" && (
                <TabsTrigger value="device-seats">{t("licenses.deviceSeats")}</TabsTrigger>
              )}
              <TabsTrigger value="ip-policy">{t("licenses.ipPolicy")}</TabsTrigger>
              <TabsTrigger value="ip-activity">{t("licenses.ipActivity")}</TabsTrigger>
              <TabsTrigger value="risk">{t("licenses.risk")}</TabsTrigger>
              <TabsTrigger value="seats">{t("licenses.seats")}</TabsTrigger>
            </TabsList>

            <TabsContent value="info" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <div className="space-y-6">
                {/* Info */}
                <div className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
                  <div>
                    <p className="text-muted-foreground">{t("licenses.licenseKey")}</p>
                    <div className="flex items-center gap-2 mt-1">
                      <code className="bg-muted px-2 py-1 rounded text-xs">
                        {revealedKey ?? maskKey(lic.license_key_hint, lic.license_key_prefix)}
                      </code>
                      {!revealedKey && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-6 w-6"
                          title={t("licenses.revealKey")}
                          disabled={revealMut.isPending}
                          onClick={() => revealMut.mutate()}
                        >
                          <Eye className="h-3 w-3" />
                        </Button>
                      )}
                      <Button variant="ghost" size="icon" className="h-6 w-6" onClick={copyKey}>
                        {copied ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6"
                        title={t("licenses.rotateKey")}
                        aria-label={t("licenses.rotateKey")}
                        disabled={rotateMut.isPending}
                        onClick={() => setConfirmRotate(true)}
                      >
                        <RotateCw className="h-3 w-3" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6"
                        title={t("licenses.customKey")}
                        aria-label={t("licenses.customKey")}
                        onClick={() => setEditingKey(true)}
                      >
                        <Pencil className="h-3 w-3" />
                      </Button>
                    </div>
                  </div>
                  <div>
                    <p className="text-muted-foreground">{t("common.status")}</p>
                    <Badge className={`mt-1 ${statusColor(lic.status)}`}>
                      {t(`status.${lic.status}` as TranslationKeys)}
                    </Badge>
                  </div>
                  <div>
                    <p className="text-muted-foreground">{t("common.email")}</p>
                    {lic.email ? (
                      <p className="mt-1 font-medium break-all">{lic.email}</p>
                    ) : (
                      <div className="mt-1 flex items-center gap-2">
                        <span className="text-muted-foreground">{t("licenses.emailNotSet")}</span>
                        <Button
                          variant="outline"
                          size="sm"
                          className="h-6 px-2 text-xs"
                          onClick={() => setFillingEmail(true)}
                        >
                          {t("licenses.fillEmail")}
                        </Button>
                      </div>
                    )}
                  </div>
                  <div>
                    <p className="text-muted-foreground">{t("common.product")}</p>
                    <p className="mt-1 font-medium">{lic.product?.name || "-"}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground">{t("common.plan")}</p>
                    <p className="mt-1 font-medium">{lic.plan?.name || "-"}</p>
                  </div>
                  {lic.plan?.per_seat && <QuantityField license={lic} />}
                  <div>
                    <p className="text-muted-foreground">{t("licenses.validFrom")}</p>
                    <p className="mt-1">{formatDate(lic.valid_from)}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground">{t("licenses.validUntil")}</p>
                    {editingValidUntil === null ? (
                      <div className="flex items-center gap-1 mt-1">
                        <p>{formatLicenseExpiry(lic.valid_until, t)}</p>
                        {/* A subscription owns the expiry of the licence it
                          bills: editing it here would be overwritten on the
                          next renewal. A one-time purchase renews nothing,
                          and a licence unlinked from a finished subscription
                          has nobody left to own it. */}
                        {!lic.stripe_subscription_id && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-6 w-6"
                            title={t("licenses.validUntilEdit")}
                            onClick={() => setEditingValidUntil(lic.valid_until ? localDateValue(lic.valid_until) : "")}
                          >
                            <Pencil className="h-3 w-3" />
                          </Button>
                        )}
                      </div>
                    ) : (
                      <div className="mt-1 space-y-1">
                        <div className="flex items-center gap-1">
                          <Input
                            type="date"
                            className="h-7 w-40 text-xs"
                            value={editingValidUntil}
                            onChange={(e) => setEditingValidUntil(e.target.value)}
                          />
                          <Button
                            size="sm"
                            className="h-7"
                            disabled={validUntilMut.isPending}
                            onClick={() =>
                              validUntilMut.mutate(editingValidUntil ? endOfDayISO(editingValidUntil) : "")
                            }
                          >
                            {t("common.save")}
                          </Button>
                          <Button size="sm" variant="ghost" className="h-7" onClick={() => setEditingValidUntil(null)}>
                            {t("common.cancel")}
                          </Button>
                        </div>
                        <p className="text-xs text-muted-foreground">{t("licenses.validUntilClear")}</p>
                        {/* Saving a future date (or none) on an expired
                          license reactivates it — say so before the admin
                          saves, so the status change is not a surprise. */}
                        {lic.status === "expired" && (
                          <p className="text-xs text-amber-600">{t("licenses.validUntilExpiredHint")}</p>
                        )}
                      </div>
                    )}
                  </div>
                  {/* Maintenance period, perpetual plans only. Not owned by
                    Stripe: a paid renewal extends from whatever is set here. */}
                  {lic.plan?.license_type === "perpetual" && (
                    <div>
                      <p className="text-muted-foreground">{t("licenses.updatesUntil")}</p>
                      {editingUpdatesUntil === null ? (
                        <div className="flex items-center gap-1 mt-1">
                          <p>{lic.updates_until ? formatDate(lic.updates_until) : t("portal.updatesForLife")}</p>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-6 w-6"
                            title={t("licenses.updatesUntilEdit")}
                            onClick={() =>
                              setEditingUpdatesUntil(lic.updates_until ? localDateValue(lic.updates_until) : "")
                            }
                          >
                            <Pencil className="h-3 w-3" />
                          </Button>
                        </div>
                      ) : (
                        <div className="mt-1 space-y-1">
                          <div className="flex items-center gap-1">
                            <Input
                              type="date"
                              className="h-7 w-40 text-xs"
                              value={editingUpdatesUntil}
                              onChange={(e) => setEditingUpdatesUntil(e.target.value)}
                            />
                            <Button
                              size="sm"
                              className="h-7"
                              disabled={updatesUntilMut.isPending}
                              onClick={() =>
                                updatesUntilMut.mutate(editingUpdatesUntil ? endOfDayISO(editingUpdatesUntil) : "")
                              }
                            >
                              {t("common.save")}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7"
                              onClick={() => setEditingUpdatesUntil(null)}
                            >
                              {t("common.cancel")}
                            </Button>
                          </div>
                          <p className="text-xs text-muted-foreground">{t("licenses.updatesUntilClear")}</p>
                        </div>
                      )}
                    </div>
                  )}
                  {lic.payment_provider && (
                    <div>
                      <p className="text-muted-foreground">{t("licenses.payment")}</p>
                      <Badge variant="secondary" className="mt-1">
                        {lic.payment_provider}
                      </Badge>
                    </div>
                  )}
                  {/* The link, not the provider, is what decides: a
                      licence can carry a subscription id with no
                      payment_provider recorded, and it is the link that
                      holds the plan and the expiry hostage. */}
                  {lic.stripe_subscription_id && (
                    <div>
                      <p className="text-muted-foreground">{t("licenses.subscription")}</p>
                      <div className="mt-1 flex items-center gap-2">
                        <code className="max-w-[18ch] truncate text-xs" title={lic.stripe_subscription_id}>
                          {lic.stripe_subscription_id}
                        </code>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-6 px-2 text-xs"
                          onClick={() => setConfirmUnlink(true)}
                        >
                          <Unlink className="mr-1 h-3 w-3" />
                          {t("licenses.unlink")}
                        </Button>
                      </div>
                    </div>
                  )}
                  <div>
                    <p className="text-muted-foreground">{t("common.created")}</p>
                    <p className="mt-1">{formatDate(lic.created_at)}</p>
                  </div>
                </div>
                {lic.notes && (
                  <div className="text-sm">
                    <p className="text-muted-foreground">{t("licenses.notes")}</p>
                    <p className="mt-1">{lic.notes}</p>
                  </div>
                )}
                {lic.signup_source === "keyless_trial" && (
                  <div className="text-sm">
                    <p className="text-muted-foreground">{t("licenses.source")}</p>
                    <p className="mt-1">{t("licenses.sourceKeylessTrial")}</p>
                  </div>
                )}
                {lic.signup_source === "self_signup" && (
                  <div className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
                    <div>
                      <p className="text-muted-foreground">{t("licenses.source")}</p>
                      <p className="mt-1">{t("licenses.sourceSelfSignup")}</p>
                    </div>
                    <div>
                      <p className="text-muted-foreground">{t("licenses.marketingConsent")}</p>
                      <p className="mt-1">
                        {lic.marketing_consent && lic.marketing_consent_at
                          ? t("licenses.marketingConsentYes", { date: formatDate(lic.marketing_consent_at) })
                          : t("common.no")}
                      </p>
                    </div>
                  </div>
                )}
                {(lic.external_customer_id || lic.external_workspace_id) && (
                  <div className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
                    {lic.external_customer_id && (
                      <div>
                        <p className="text-muted-foreground">{t("licenses.externalCustomerID")}</p>
                        <p className="mt-1 font-mono text-xs break-all">{lic.external_customer_id}</p>
                      </div>
                    )}
                    {lic.external_workspace_id && (
                      <div>
                        <p className="text-muted-foreground">{t("licenses.externalWorkspaceID")}</p>
                        <p className="mt-1 font-mono text-xs break-all">{lic.external_workspace_id}</p>
                      </div>
                    )}
                  </div>
                )}

                {/* Actions */}
                <div className="flex gap-2 flex-wrap">
                  {/* Sends the key to the address on the licence again,
                    for a first send that never arrived. Behind a confirm
                    because it mails a credential, and disabled while
                    in flight so a second click cannot post a second
                    copy. */}
                  {lic.email && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        {/* Only a key that works is mailed; the server
                          refuses the rest. */}
                        <Button variant="outline" size="sm" disabled={resendMut.isPending || !lic.key_usable}>
                          <Mail className="h-4 w-4 mr-1" /> {t("licenses.resendEmail")}
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>{t("licenses.resendEmail")}</AlertDialogTitle>
                          <AlertDialogDescription>
                            {t("licenses.resendEmailConfirm", { email: lic.email })}
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <div className="flex justify-end gap-2 mt-4">
                          <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
                          <AlertDialogAction onClick={() => resendMut.mutate()}>
                            {t("licenses.resendEmailAction")}
                          </AlertDialogAction>
                        </div>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                  {/* Same states the server suspends: a licence in use. */}
                  {(lic.status === "active" || lic.status === "trialing" || lic.status === "past_due") && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button variant="outline" size="sm" disabled={suspendMut.isPending}>
                          <Pause className="h-4 w-4 mr-1" /> {t("licenses.suspend")}
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>{t("licenses.suspend")}</AlertDialogTitle>
                          <AlertDialogDescription>{t("licenses.suspendConfirm")}</AlertDialogDescription>
                        </AlertDialogHeader>
                        <div className="flex justify-end gap-2 mt-4">
                          <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
                          <AlertDialogAction onClick={() => suspendMut.mutate()}>
                            {t("licenses.suspend")}
                          </AlertDialogAction>
                        </div>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                  {/* Mirrors store.ReinstateLicense. An expired or canceled
                    license whose expiry date has passed would stay unusable
                    after a reinstate; setting a new expiry date (which
                    reactivates it) is the way back for those. */}
                  {(lic.status === "suspended" ||
                    ((lic.status === "expired" || lic.status === "canceled") &&
                      (!lic.valid_until || new Date(lic.valid_until) > new Date()))) && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => reinstateMut.mutate()}
                      disabled={reinstateMut.isPending}
                    >
                      <Play className="h-4 w-4 mr-1" /> {t("licenses.reinstate")}
                    </Button>
                  )}
                  {lic.status !== "revoked" && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button variant="destructive" size="sm" disabled={revokeMut.isPending}>
                          <Ban className="h-4 w-4 mr-1" /> {t("licenses.revoke")}
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>{t("licenses.revoke")}</AlertDialogTitle>
                          <AlertDialogDescription>{t("licenses.revokeConfirm")}</AlertDialogDescription>
                        </AlertDialogHeader>
                        <div className="flex justify-end gap-2 mt-4">
                          <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
                          <AlertDialogAction
                            className="bg-destructive text-white hover:bg-destructive/90"
                            onClick={() => revokeMut.mutate()}
                          >
                            {t("licenses.revoke")}
                          </AlertDialogAction>
                        </div>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                  {/* Cancel and revoke (the /refund route): only a licence
                    a subscription bills has one to cancel. */}
                  {lic.stripe_subscription_id && lic.status !== "revoked" && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button
                          variant="outline"
                          size="sm"
                          className="text-destructive border-destructive"
                          disabled={refundMut.isPending}
                        >
                          {t("licenses.refund")}
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>{t("licenses.refund")}</AlertDialogTitle>
                          <AlertDialogDescription>{t("licenses.refundConfirm")}</AlertDialogDescription>
                        </AlertDialogHeader>
                        <div className="flex justify-end gap-2 mt-4">
                          <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
                          <AlertDialogAction
                            className="bg-destructive text-white hover:bg-destructive/90"
                            onClick={() => refundMut.mutate()}
                          >
                            {t("licenses.refund")}
                          </AlertDialogAction>
                        </div>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                  {/* A Stripe subscription owns the plan of the licence it
                    bills (the server refuses); a revoked one has none to
                    change. */}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!!lic.stripe_subscription_id || lic.status === "revoked"}
                    onClick={() => setChangingPlan(true)}
                  >
                    {t("licenses.changePlan")}
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    disabled={!lic.cleanup.deletable}
                    title={
                      lic.cleanup.deletable
                        ? t("licenses.deletePermanently")
                        : t("licenses.deleteUnavailable", {
                            reason: cleanupReasonLabel(lic.cleanup.reason, t),
                          })
                    }
                    onClick={() => setConfirmDelete(true)}
                  >
                    <Trash2 className="h-4 w-4 mr-1" /> {t("licenses.deletePermanently")}
                  </Button>
                  {!lic.cleanup.deletable && (
                    <p className="w-full text-xs text-muted-foreground">
                      {t("licenses.deleteUnavailable", {
                        reason: cleanupReasonLabel(lic.cleanup.reason, t),
                      })}
                    </p>
                  )}
                </div>

                {/* Activations — hidden for SaaS products (which don't
                  use per-device activation; their user model is seats). */}
                {lic.product?.type !== "saas" && (
                  <>
                    <Separator />
                    <div>
                      {/* What "in use" counts depends on the plan, as in
                        the list row. A floating plan holds its seats in
                        its own table and never writes activations. */}
                      <h3 className="font-semibold mb-3">
                        {t("licenses.activations")} (
                        {lic.plan?.license_model === "floating"
                          ? (lic.active_session_count ?? 0)
                          : lic.activations?.length || 0}{" "}
                        / {(lic.activation_limit ?? lic.plan?.max_activations) || "-"})
                      </h3>
                      {lic.activations && lic.activations.length > 0 ? (
                        <DataTable>
                          <DataTableHeader>
                            <DataTableRow>
                              <DataTableHead>{t("licenses.identifier")}</DataTableHead>
                              <DataTableHead>{t("licenses.type")}</DataTableHead>
                              <DataTableHead>{t("licenses.label")}</DataTableHead>
                              <DataTableHead>{t("licenses.keyHolder")}</DataTableHead>
                              <DataTableHead>{t("licenses.lastVerified")}</DataTableHead>
                              <DataTableHead className="w-12" />
                            </DataTableRow>
                          </DataTableHeader>
                          <DataTableBody>
                            {lic.activations.map((act) => (
                              <DataTableRow key={act.id}>
                                <DataTableCell>
                                  <code className="block max-w-[22ch] break-all text-xs" title={act.identifier}>
                                    {act.identifier}
                                  </code>
                                </DataTableCell>
                                <DataTableCell>
                                  <Badge variant="secondary">{act.identifier_type}</Badge>
                                </DataTableCell>
                                <DataTableCell className="text-muted-foreground">{act.label || "-"}</DataTableCell>
                                <DataTableCell className="text-muted-foreground text-xs break-all">
                                  {act.member_email ?? t("licenses.keyHolderLicense")}
                                </DataTableCell>
                                <DataTableCell className="text-muted-foreground text-xs">
                                  {formatDate(act.last_verified)}
                                </DataTableCell>
                                <DataTableCell>
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    className="h-7 w-7"
                                    onClick={() =>
                                      setConfirmDeactivation({ id: act.id, label: act.label || act.identifier })
                                    }
                                    disabled={deleteActMut.isPending && deleteActMut.variables === act.id}
                                  >
                                    <Trash2 className="h-3 w-3 text-destructive" />
                                  </Button>
                                </DataTableCell>
                              </DataTableRow>
                            ))}
                          </DataTableBody>
                        </DataTable>
                      ) : (
                        <p className="text-sm text-muted-foreground">
                          {t(
                            lic.plan?.license_model === "floating"
                              ? "licenses.floatingNotListed"
                              : "licenses.noActivations",
                          )}
                        </p>
                      )}
                    </div>
                  </>
                )}

                {/* Entitlements */}
                {lic.plan?.entitlements && lic.plan.entitlements.length > 0 && (
                  <>
                    <Separator />
                    <div>
                      <h3 className="font-semibold mb-3">{t("plans.entitlements")}</h3>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {lic.plan.entitlements.map((e) => (
                          <div key={e.id} className="flex justify-between bg-muted/50 rounded px-3 py-2 text-sm">
                            <span className="font-medium">{e.feature}</span>
                            <span className="text-muted-foreground">{e.value}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </>
                )}
              </div>
            </TabsContent>

            <TabsContent value="usage" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <UsageTab licenseId={id} />
            </TabsContent>

            {lic.activation_term_scope === "device" && (
              <TabsContent value="device-seats" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
                <DeviceSeatsTab licenseId={id} />
              </TabsContent>
            )}

            <TabsContent value="ip-policy" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <LicenseIPTab licenseId={id} deviceSeatScope={lic.activation_term_scope === "device"} />
            </TabsContent>
            <TabsContent value="ip-activity" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <LicenseIPActivityTab licenseId={id} />
            </TabsContent>
            <TabsContent value="risk" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <LicenseRiskTab licenseId={id} />
            </TabsContent>

            <TabsContent value="seats" className="-mr-6 min-h-0 flex-1 overflow-y-auto pr-6">
              <SeatsTab
                licenseId={id}
                maxSeats={lic?.seat_limit ?? lic?.plan?.max_seats ?? 0}
                hasSeats={lic?.product?.type === "saas" || lic?.product?.type === "hybrid"}
                ownerEmail={lic?.email ?? ""}
              />
            </TabsContent>
          </Tabs>
        )}

        {/* Change Plan Dialog */}
        {changingPlan && lic && (
          <ChangePlanDialog
            licenseId={id}
            productId={lic.product_id}
            currentPlanId={lic.plan_id}
            currentPlan={lic.plan}
            onClose={() => setChangingPlan(false)}
          />
        )}
        <AlertDialog open={confirmUnlink} onOpenChange={() => setConfirmUnlink(false)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t("licenses.unlinkTitle")}</AlertDialogTitle>
              <AlertDialogDescription>{t("licenses.unlinkConfirm")}</AlertDialogDescription>
            </AlertDialogHeader>
            <div className="flex justify-end gap-2">
              <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
              <AlertDialogAction onClick={() => unlinkMut.mutate()} disabled={unlinkMut.isPending}>
                {unlinkMut.isPending ? t("common.loading") : t("licenses.unlink")}
              </AlertDialogAction>
            </div>
          </AlertDialogContent>
        </AlertDialog>
        <AlertDialog open={confirmRotate} onOpenChange={(o) => !o && !rotateMut.isPending && setConfirmRotate(false)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t("licenses.rotateKeyTitle")}</AlertDialogTitle>
              <AlertDialogDescription>
                {t("licenses.rotateKeyDesc")} {t("licenses.rotateKeyAdminNote")}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <div className="flex justify-end gap-2">
              <AlertDialogCancel disabled={rotateMut.isPending}>{t("common.cancel")}</AlertDialogCancel>
              <AlertDialogAction
                className="bg-destructive text-white hover:bg-destructive/90"
                disabled={rotateMut.isPending}
                onClick={(e) => {
                  e.preventDefault()
                  if (rotating.current) return
                  rotating.current = true
                  rotateMut.mutate()
                }}
              >
                {t("licenses.rotateKey")}
              </AlertDialogAction>
            </div>
          </AlertDialogContent>
        </AlertDialog>
        {editingKey && lic && (
          <CustomKeyDialog
            currentKey={maskKey(lic.license_key_hint, lic.license_key_prefix)}
            onClose={() => setEditingKey(false)}
            onSubmit={(key) => keyChangeMut.mutate(key)}
            loading={keyChangeMut.isPending}
          />
        )}
        {fillingEmail && lic && !lic.email && (
          <FillLicenseEmailDialog
            onClose={() => setFillingEmail(false)}
            onSubmit={(email) => fillEmailMut.mutate(email)}
            loading={fillEmailMut.isPending}
          />
        )}
        <AlertDialog open={!!confirmDeactivation} onOpenChange={() => setConfirmDeactivation(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                {t("licenses.deactivateTitle", { device: confirmDeactivation?.label || "" })}
              </AlertDialogTitle>
              <AlertDialogDescription>{t("licenses.deactivateDesc")}</AlertDialogDescription>
            </AlertDialogHeader>
            <div className="flex justify-end gap-2">
              <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
              <AlertDialogAction
                className="bg-destructive text-white hover:bg-destructive/90"
                onClick={() => confirmDeactivation && deleteActMut.mutate(confirmDeactivation.id)}
              >
                {t("licenses.deactivate")}
              </AlertDialogAction>
            </div>
          </AlertDialogContent>
        </AlertDialog>
        {confirmDelete && lic && (
          <DeleteLicenseDialog
            license={lic}
            onClose={() => setConfirmDelete(false)}
            onDeleted={() => {
              setConfirmDelete(false)
              onClose()
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function FillLicenseEmailDialog({
  onClose,
  onSubmit,
  loading,
}: {
  onClose: () => void
  onSubmit: (email: string) => void
  loading: boolean
}) {
  const { t } = useI18n()
  const [email, setEmail] = useState("")
  const trimmed = email.trim()
  const valid = validEmailAddress(trimmed)

  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("licenses.fillEmailTitle")}</DialogTitle>
          <DialogDescription>{t("licenses.fillEmailDesc")}</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (loading || !valid) return
            onSubmit(trimmed)
          }}
          className="space-y-4"
        >
          <div className="space-y-2">
            <Label htmlFor="fill-license-email">{t("common.email")}</Label>
            <Input
              id="fill-license-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="customer@example.com"
              autoFocus
            />
            {trimmed !== "" && !valid && <p className="text-xs text-destructive">{t("licenses.invalidEmail")}</p>}
            <p className="text-xs text-muted-foreground">{t("licenses.fillEmailHint")}</p>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={loading || !valid}>
              {loading ? t("common.loading") : t("licenses.fillEmailAction")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function CustomKeyDialog({
  currentKey,
  onClose,
  onSubmit,
  loading,
}: {
  currentKey: string
  onClose: () => void
  onSubmit: (key: string) => void
  loading: boolean
}) {
  const { t } = useI18n()
  const [value, setValue] = useState("")
  const key = normalizeLicenseKey(value)
  const valid = validLicenseKey(value)
  const lowEntropy = valid && key.length < 16

  return (
    <Dialog open onOpenChange={(open) => !open && !loading && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("licenses.customKeyTitle")}</DialogTitle>
          <DialogDescription>{t("licenses.customKeyDesc")}</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (valid && !loading) onSubmit(key)
          }}
          className="space-y-4"
        >
          <div className="space-y-2">
            <Label>{t("licenses.licenseKey")}</Label>
            <div className="flex items-center gap-2 text-sm">
              <span className="text-muted-foreground">{t("licenses.currentKey")}</span>
              <code className="rounded bg-muted px-2 py-1 text-xs">{currentKey}</code>
            </div>
            <Input
              autoFocus
              value={value}
              onChange={(e) => setValue(e.target.value.toUpperCase())}
              placeholder="ABCD"
              maxLength={128}
              required
            />
            <p className="text-xs text-muted-foreground">{t("licenses.fixedKeyHint")}</p>
            {!valid && value.length > 0 && <p className="text-xs text-destructive">{t("licenses.invalidKey")}</p>}
          </div>
          <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
            <div className="space-y-2">
              <p>{t("licenses.customKeyWarning")}</p>
              {lowEntropy && (
                <p className="font-medium text-amber-700 dark:text-amber-400">{t("licenses.customKeyLowEntropy")}</p>
              )}
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={loading}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={loading || !valid}>
              {loading ? t("common.loading") : t("licenses.confirmChange")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function UsageTab({ licenseId }: { licenseId: string }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const pg = useServerPagination(20)
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "license-usage", licenseId, pg.page, pg.pageSize],
    queryFn: () => admin.getLicenseUsage(licenseId, pg.params),
  })

  // confirmResetUsage holds the counter row pending confirmation.
  // Reset is destructive: it zeroes the counter for the live period,
  // which most plans will treat as "free re-use until the next
  // reset" — a stray click can effectively grant the customer free
  // usage. The AlertDialog forces an intentional click.
  const [confirmResetUsage, setConfirmResetUsage] = useState<UsageCounter | null>(null)
  const resetMut = useMutation({
    mutationFn: (c: UsageCounter) =>
      admin.resetUsageCounter(licenseId, { feature: c.feature, period: c.period, period_key: c.period_key }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "license-usage", licenseId] })
      setConfirmResetUsage(null)
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })

  const counters = data?.counters || []
  const { items: events, total, totalPages } = pg.from(data, data?.events)

  if (isLoading) return <div className="h-32 animate-pulse bg-muted rounded-lg" />

  return (
    <div className="space-y-6 pt-2">
      {/* Counters */}
      <div>
        <h3 className="font-semibold mb-3">{t("licenses.usageCounters")}</h3>
        {counters.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("licenses.noUsageCounters")}</p>
        ) : (
          <DataTable>
            <DataTableHeader>
              <DataTableRow>
                <DataTableHead>{t("licenses.feature")}</DataTableHead>
                <DataTableHead>{t("licenses.period")}</DataTableHead>
                <DataTableHead>{t("licenses.periodKey")}</DataTableHead>
                <DataTableHead>{t("licenses.used")}</DataTableHead>
                <DataTableHead>{t("licenses.updated")}</DataTableHead>
                <DataTableHead className="w-12" />
              </DataTableRow>
            </DataTableHeader>
            <DataTableBody>
              {counters.map((c) => (
                <DataTableRow key={c.id}>
                  <DataTableCell className="font-medium">{c.feature}</DataTableCell>
                  <DataTableCell>
                    <Badge variant="secondary">{c.period}</Badge>
                  </DataTableCell>
                  <DataTableCell className="text-muted-foreground text-xs">{c.period_key}</DataTableCell>
                  <DataTableCell className="font-medium">{c.used}</DataTableCell>
                  <DataTableCell className="text-muted-foreground text-xs">{formatDate(c.updated_at)}</DataTableCell>
                  <DataTableCell>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7"
                      title={t("licenses.resetCounter")}
                      onClick={() => setConfirmResetUsage(c)}
                      disabled={resetMut.isPending && resetMut.variables?.id === c.id}
                    >
                      <RefreshCw className="h-3 w-3" />
                    </Button>
                  </DataTableCell>
                </DataTableRow>
              ))}
            </DataTableBody>
          </DataTable>
        )}
      </div>

      <Separator />

      {/* Recent events */}
      <div>
        <h3 className="font-semibold mb-3">{t("licenses.recentEvents")}</h3>
        {events.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("licenses.noUsageEvents")}</p>
        ) : (
          <>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("licenses.feature")}</DataTableHead>
                  <DataTableHead>{t("licenses.quantity")}</DataTableHead>
                  <DataTableHead>{t("licenses.ip")}</DataTableHead>
                  <DataTableHead>{t("licenses.recorded")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {events.map((e) => (
                  <DataTableRow key={e.id}>
                    <DataTableCell className="font-medium">{e.feature}</DataTableCell>
                    <DataTableCell>{e.quantity}</DataTableCell>
                    <DataTableCell className="text-muted-foreground text-xs">{e.ip_address || "-"}</DataTableCell>
                    <DataTableCell className="text-muted-foreground text-xs">{formatDate(e.recorded_at)}</DataTableCell>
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
      </div>
      <AlertDialog open={!!confirmResetUsage} onOpenChange={() => setConfirmResetUsage(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("licenses.resetCounterTitle", {
                feature: confirmResetUsage
                  ? `${confirmResetUsage.feature} (${confirmResetUsage.period} ${confirmResetUsage.period_key})`
                  : "",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("licenses.resetCounterDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex justify-end gap-2">
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => confirmResetUsage && resetMut.mutate(confirmResetUsage)}>
              {t("licenses.resetCounter")}
            </AlertDialogAction>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

// SeatsTab is the licence's members as support sees them: each one's
// own key (masked; shown on request, audited, as the licence's key is),
// their devices, and what support does for a customer: take a member off
// or cancel an invitation, and reissue a member's key that got out.
//
// It does not invite. Adding someone to a customer's licence is the
// owner's to decide; an operator doing it from here would change who
// uses the licence without their consent.
function SeatsTab({
  licenseId,
  maxSeats,
  hasSeats,
  ownerEmail,
}: {
  licenseId: string
  maxSeats: number
  hasSeats: boolean
  ownerEmail: string
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const pg = useServerPagination(20)
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "license-seats", licenseId, pg.page, pg.pageSize],
    queryFn: () => admin.getLicenseSeats(licenseId, pg.params),
  })
  // Keys shown, by seat, only while this tab is open. One whose hint no
  // longer matches the seat's (reissued meanwhile, by another admin or
  // through the API) is dropped rather than shown or copied.
  const [shown, setShown] = useState<Record<string, string>>({})
  const shownKey = (seat: AdminSeat) => {
    const key = shown[seat.id]
    return key && (!seat.key_hint || key.endsWith(seat.key_hint)) ? key : undefined
  }
  // Set as a confirmation is pressed, before the mutation is pending, so
  // a double click cannot send it twice.
  const submitting = useRef(false)
  // The server's codes, in the admin's language.
  const seatError = (e: Error) =>
    errorCode(e) === "SEAT_NOT_JOINED"
      ? t("licenses.seatNotJoined")
      : ["SEAT_NOT_FOUND", "NOT_FOUND", "LICENSE_NOT_FOUND"].includes(errorCode(e) ?? "")
        ? t("licenses.seatGone")
        : e.message
  const [copied, setCopied] = useState<string | null>(null)
  // The seat a confirmation asks about stays set while it closes.
  const [asking, setAsking] = useState<{ seat: AdminSeat; action: "remove" | "reissue" } | null>(null)
  const [confirming, setConfirming] = useState(false)
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["admin", "license-seats", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
  }

  const revealMut = useMutation({
    mutationFn: (seat: AdminSeat) => admin.revealMemberKey(licenseId, seat.id),
    meta: { ownErrors: true },
    onSuccess: (r, seat) => setShown((m) => ({ ...m, [seat.id]: r.license_key })),
    onError: (e: Error) => {
      refresh()
      showToast(seatError(e), "error")
    },
  })
  const reissueMut = useMutation({
    mutationFn: (seat: AdminSeat) => admin.rotateMemberKey(licenseId, seat.id),
    meta: { ownErrors: true },
    onSuccess: (r, seat) => {
      setShown((m) => ({ ...m, [seat.id]: r.license_key }))
      showToast(t("licenses.memberKeyReissued"), "success")
    },
    onError: (e: Error) => showToast(seatError(e), "error"),
    onSettled: () => {
      submitting.current = false
      refresh()
      setConfirming(false)
    },
  })
  const removeMut = useMutation({
    mutationFn: (seat: AdminSeat) => admin.removeLicenseSeat(licenseId, seat.id),
    meta: { ownErrors: true },
    onSuccess: (_, seat) =>
      showToast(t(seat.accepted_at ? "licenses.memberRemoved" : "licenses.inviteCancelled"), "success"),
    onError: (e: Error) => showToast(seatError(e), "error"),
    onSettled: () => {
      submitting.current = false
      refresh()
      setConfirming(false)
    },
  })
  const copy = (seat: AdminSeat) => {
    const write = (key: string) => {
      navigator.clipboard.writeText(key)
      setCopied(seat.id)
      setTimeout(() => setCopied((c) => (c === seat.id ? null : c)), 2000)
    }
    const key = shownKey(seat)
    if (key) write(key)
    else revealMut.mutate(seat, { onSuccess: (r) => write(r.license_key) })
  }

  const { items: seats, total, totalPages } = pg.from(data, data?.seats)
  // active_count is the members; on a product with seats max_seats
  // counts the owner too, who holds one without a row.
  const activeCount = (data?.active_count ?? 0) + (hasSeats ? 1 : 0)
  const busy = reissueMut.isPending || removeMut.isPending

  if (isLoading) return <div className="h-32 animate-pulse bg-muted rounded-lg" />

  return (
    <div className="space-y-4 pt-2">
      <h3 className="font-semibold">
        {t("licenses.seats")} (
        {maxSeats > 0
          ? t("licenses.seatsUsedOf").replace("{used}", String(activeCount)).replace("{max}", String(maxSeats))
          : t("licenses.seatsUsed").replace("{used}", String(activeCount))}
        )
      </h3>
      {hasSeats && <p className="text-xs text-muted-foreground">{t("licenses.seatsIncludeOwner")}</p>}
      {seats.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t(hasSeats ? "licenses.noMembers" : "licenses.noSeats")}</p>
      ) : (
        <DataTable>
          <DataTableHeader>
            <DataTableRow>
              <DataTableHead>{t("common.email")}</DataTableHead>
              <DataTableHead>{t("licenses.activations")}</DataTableHead>
              <DataTableHead className="text-right">{t("common.actions")}</DataTableHead>
            </DataTableRow>
          </DataTableHeader>
          <DataTableBody>
            {seats.map((s) => {
              const joined = !!s.accepted_at && !s.removed_at
              const expired =
                !s.accepted_at && !!s.invite_expires_at && new Date(s.invite_expires_at).getTime() < Date.now()
              return (
                <DataTableRow key={s.id}>
                  <DataTableCell>
                    <div className="font-medium break-all">{s.email}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      {/* A seat at the owner's own address (the license email
                        changed to a member's) is the owner, not counted as a
                        member in active_count. */}
                      <Badge variant="secondary">
                        {s.email.toLowerCase() === ownerEmail.toLowerCase()
                          ? t("portal.roleOwner")
                          : t("portal.roleMember")}
                      </Badge>
                      {joined && s.paused ? (
                        <Badge className="bg-amber-100 text-amber-800" title={t("portal.seatPausedHint")}>
                          {t("portal.seatPaused")}
                        </Badge>
                      ) : joined ? (
                        <Badge className="bg-emerald-100 text-emerald-800">{t("licenses.active")}</Badge>
                      ) : expired ? (
                        <Badge className="bg-red-100 text-red-800">{t("portal.inviteExpired")}</Badge>
                      ) : (
                        <Badge className="bg-amber-100 text-amber-800">{t("licenses.pending")}</Badge>
                      )}
                      <span className="text-xs text-muted-foreground">
                        {joined
                          ? `${t("licenses.accepted")} ${formatDate(s.accepted_at)}`
                          : `${t("licenses.invited")} ${formatDate(s.invited_at)}`}
                      </span>
                    </div>
                    {/* The member's own key, under the address so the row
                      fits a narrow screen. */}
                    {joined && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        <span className="basis-full text-xs text-muted-foreground sm:basis-auto">
                          {t("licenses.memberKey")}
                        </span>
                        <code
                          className={`min-w-0 bg-muted px-1.5 py-0.5 rounded text-xs ${shownKey(s) ? "break-all" : "whitespace-nowrap"}`}
                        >
                          {shownKey(s) ?? maskKey(s.key_hint, s.key_prefix)}
                        </code>
                        {!shownKey(s) && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-6 w-6 shrink-0"
                            title={t("licenses.revealKey")}
                            aria-label={t("licenses.revealKey")}
                            disabled={revealMut.isPending && revealMut.variables?.id === s.id}
                            onClick={() => revealMut.mutate(s)}
                          >
                            <Eye className="h-3 w-3" />
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-6 w-6 shrink-0"
                          title={t("common.copy")}
                          aria-label={t("common.copy")}
                          onClick={() => copy(s)}
                        >
                          {copied === s.id ? (
                            <Check className="h-3 w-3 text-emerald-600" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </Button>
                      </div>
                    )}
                  </DataTableCell>
                  <DataTableCell className="text-muted-foreground">{joined ? s.device_count : "-"}</DataTableCell>
                  <DataTableCell className="text-right whitespace-nowrap">
                    {joined && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7"
                        title={t("licenses.rotateKey")}
                        aria-label={t("licenses.rotateKey")}
                        disabled={busy}
                        onClick={() => {
                          setAsking({ seat: s, action: "reissue" })
                          setConfirming(true)
                        }}
                      >
                        <RotateCw className="h-3.5 w-3.5" />
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 text-destructive"
                      title={t(joined ? "portal.removeMember" : "portal.cancelInvite")}
                      aria-label={t(joined ? "portal.removeMember" : "portal.cancelInvite")}
                      disabled={busy}
                      onClick={() => {
                        setAsking({ seat: s, action: "remove" })
                        setConfirming(true)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </DataTableCell>
                </DataTableRow>
              )
            })}
          </DataTableBody>
        </DataTable>
      )}
      {total > pg.pageSize && (
        <DataTablePagination
          page={pg.page}
          totalPages={totalPages}
          total={total}
          pageSize={pg.pageSize}
          onPageChange={pg.setPage}
          onPageSizeChange={pg.setPageSize}
        />
      )}

      <AlertDialog open={confirming} onOpenChange={(o) => !o && !busy && setConfirming(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {asking?.action === "reissue"
                ? t("licenses.reissueMemberKeyTitle").replace("{email}", asking.seat.email)
                : t(asking?.seat.accepted_at ? "portal.removeMemberTitle" : "portal.cancelInviteTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {(asking?.action === "reissue"
                ? t("licenses.reissueMemberKeyDesc")
                : t(asking?.seat.accepted_at ? "licenses.adminRemoveMemberDesc" : "licenses.adminCancelInviteDesc")
              ).replace("{email}", asking?.seat.email ?? "")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex justify-end gap-2">
            <AlertDialogCancel disabled={busy}>
              {t(asking?.action === "remove" && !asking.seat.accepted_at ? "portal.keepInvite" : "common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              disabled={busy}
              onClick={(e) => {
                e.preventDefault()
                if (!asking || submitting.current) return
                submitting.current = true
                if (asking.action === "reissue") reissueMut.mutate(asking.seat)
                else removeMut.mutate(asking.seat)
              }}
            >
              {asking?.action === "reissue"
                ? t("licenses.rotateKey")
                : t(asking?.seat.accepted_at ? "portal.removeMember" : "portal.cancelInvite")}
            </AlertDialogAction>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

// LicenseIPTab configures the admin-only IP policy for one license. The
// allowlist is edited entry by entry so every change is immediately
// effective and audited server-side.
function LicenseIPTab({ licenseId, deviceSeatScope }: { licenseId: string; deviceSeatScope: boolean }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const {
    data: policy,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ["admin", "license-ip-policy", licenseId],
    queryFn: () => admin.getLicenseIPPolicy(licenseId),
  })
  const [cidr, setCidr] = useState("")
  const [note, setNote] = useState("")
  const [formError, setFormError] = useState("")

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["admin", "license-ip-policy", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license-ip-activity", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license-device-seats", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license", licenseId] })
  }

  const policyMut = useMutation({
    mutationFn: (data: Partial<Pick<LicenseIPPolicy, "ip_whitelist_enabled" | "device_seat_ip_limit_enabled">>) =>
      admin.updateLicenseIPPolicy(licenseId, data),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("licenses.ipPolicyUpdated"), "success")
    },
    onError: (e: Error) => showToast(ipPolicyErrorMessage(e, t), "error"),
  })

  const addMut = useMutation({
    mutationFn: (data: { cidr: string; note?: string }) => admin.addLicenseIPAllowlist(licenseId, data),
    meta: { ownErrors: true },
    onSuccess: () => {
      setCidr("")
      setNote("")
      setFormError("")
      refresh()
      showToast(t("licenses.ipAllowlistAdded"), "success")
    },
    onError: (e: Error) => setFormError(ipPolicyErrorMessage(e, t)),
  })

  const deleteMut = useMutation({
    mutationFn: (entryId: string) => admin.deleteLicenseIPAllowlist(licenseId, entryId),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("licenses.ipAllowlistRemoved"), "success")
    },
    onError: (e: Error) => showToast(ipPolicyErrorMessage(e, t), "error"),
  })

  const toggleWhitelist = (next: boolean) => {
    if (next && (policy?.allowlist.length ?? 0) === 0) {
      showToast(t("licenses.ipAllowlistNeedOne"), "error")
      return
    }
    setFormError("")
    policyMut.mutate({ ip_whitelist_enabled: next })
  }

  const submitAllowlist = () => {
    if (addMut.isPending) return
    if (!cidr.trim()) {
      setFormError(t("licenses.ipAllowlistInvalid"))
      return
    }
    setFormError("")
    addMut.mutate({ cidr: cidr.trim(), note: note.trim() || undefined })
  }

  const removeAllowlist = (entryId: string) => {
    if (policy?.ip_whitelist_enabled && policy.allowlist.length <= 1) {
      showToast(t("licenses.ipAllowlistLastEntry"), "error")
      return
    }
    deleteMut.mutate(entryId)
  }

  if (isLoading && !policy) return <div className="h-32 animate-pulse rounded-lg bg-muted" />
  if (error && !policy) {
    return (
      <div role="alert" className="space-y-3 py-4">
        <p className="text-sm text-destructive">{error.message}</p>
        <Button variant="outline" onClick={() => refetch()}>
          <RefreshCw className="h-3.5 w-3.5" />
          {t("common.retry")}
        </Button>
      </div>
    )
  }
  if (!policy) return null

  return (
    <div className="space-y-5 pt-2">
      <div className="space-y-1">
        <h3 className="font-semibold">{t("licenses.ipPolicy")}</h3>
        <p className="text-xs text-muted-foreground">{t("licenses.ipPolicyHint")}</p>
      </div>

      <Card>
        <CardContent className="space-y-4 p-4">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0 space-y-1">
              <p className="font-medium">{t("licenses.ipWhitelist")}</p>
              <p className="text-xs text-muted-foreground">{t("licenses.ipWhitelistDesc")}</p>
            </div>
            <PolicySwitch
              checked={policy.ip_whitelist_enabled}
              onChange={toggleWhitelist}
              disabled={policyMut.isPending}
              label={t("licenses.ipWhitelist")}
            />
          </div>

          <Separator />

          <div className="space-y-2">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5">
                <p className="text-sm font-medium">{t("licenses.ipAllowlist")}</p>
                <HelpTip text={t("licenses.ipAllowlistDetails")} />
              </div>
              <p className="text-xs text-muted-foreground">{t("licenses.ipAllowlistHint")}</p>
            </div>
            <form
              className="flex flex-col gap-2 sm:flex-row"
              onSubmit={(e) => {
                e.preventDefault()
                submitAllowlist()
              }}
            >
              <Input
                aria-label={t("licenses.ipAllowlist")}
                placeholder={t("licenses.ipAllowlistPlaceholder")}
                value={cidr}
                maxLength={128}
                onChange={(e) => setCidr(e.target.value)}
              />
              <Input
                aria-label={t("licenses.ipAllowlistNote")}
                placeholder={t("licenses.ipAllowlistNotePlaceholder")}
                value={note}
                maxLength={500}
                onChange={(e) => setNote(e.target.value)}
              />
              <Button type="submit" disabled={addMut.isPending || !cidr.trim()}>
                <Plus className="h-3.5 w-3.5" />
                {t("licenses.ipAllowlistAdd")}
              </Button>
            </form>
            {formError && (
              <p role="alert" className="text-xs text-destructive">
                {formError}
              </p>
            )}
            {policy.allowlist.length === 0 ? (
              <p className="py-2 text-sm text-muted-foreground">{t("licenses.ipAllowlistEmpty")}</p>
            ) : (
              <DataTable>
                <DataTableHeader>
                  <DataTableRow>
                    <DataTableHead>{t("licenses.ipAllowlistCIDR")}</DataTableHead>
                    <DataTableHead>{t("licenses.ipAllowlistNote")}</DataTableHead>
                    <DataTableHead>{t("licenses.ipAllowlistAddedAt")}</DataTableHead>
                    <DataTableHead className="w-12" />
                  </DataTableRow>
                </DataTableHeader>
                <DataTableBody>
                  {policy.allowlist.map((entry) => (
                    <DataTableRow key={entry.id}>
                      <DataTableCell>
                        <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{entry.cidr}</code>
                      </DataTableCell>
                      <DataTableCell className="text-xs text-muted-foreground">{entry.note || "-"}</DataTableCell>
                      <DataTableCell className="text-xs text-muted-foreground">
                        {formatDate(entry.created_at)}
                      </DataTableCell>
                      <DataTableCell>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-destructive"
                          title={t("licenses.ipAllowlistDelete")}
                          aria-label={t("licenses.ipAllowlistDelete")}
                          disabled={deleteMut.isPending}
                          onClick={() => removeAllowlist(entry.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </DataTableCell>
                    </DataTableRow>
                  ))}
                </DataTableBody>
              </DataTable>
            )}
          </div>
        </CardContent>
      </Card>

      {deviceSeatScope ? (
        <Card>
          <CardContent className="space-y-4 p-4">
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0 space-y-1">
                <p className="font-medium">{t("licenses.deviceSeatIPLimit")}</p>
                <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatIPLimitDesc")}</p>
              </div>
              <PolicySwitch
                checked={policy.device_seat_ip_limit_enabled}
                onChange={(next) => policyMut.mutate({ device_seat_ip_limit_enabled: next })}
                disabled={policyMut.isPending}
                label={t("licenses.deviceSeatIPLimit")}
              />
            </div>

            <div className="space-y-1 rounded-md bg-muted/50 p-3 text-xs text-muted-foreground">
              <p>{t("licenses.deviceSeatIPLimitReality")}</p>
              <p>{t("licenses.ipPolicyRealtimeNote")}</p>
            </div>

            {(policy.device_seat_ip_conflicts > 0 || policy.device_seats_missing_claim_ip > 0) && (
              <div className="flex flex-wrap gap-2">
                {policy.device_seat_ip_conflicts > 0 && (
                  <Badge variant="secondary">
                    {t("licenses.deviceSeatIPConflictsBadge", { count: policy.device_seat_ip_conflicts })}
                  </Badge>
                )}
                {policy.device_seats_missing_claim_ip > 0 && (
                  <Badge variant="secondary">
                    {t("licenses.deviceSeatsMissingClaimIPBadge", {
                      count: policy.device_seats_missing_claim_ip,
                    })}
                  </Badge>
                )}
              </div>
            )}

            {policy.device_seat_ip_conflicts > 0 && (
              <p className="text-xs text-amber-700 dark:text-amber-400">{t("licenses.deviceSeatIPConflictWarning")}</p>
            )}
            {policy.device_seats_missing_claim_ip > 0 && (
              <p className="text-xs text-amber-700 dark:text-amber-400">{t("licenses.deviceSeatIPMissingWarning")}</p>
            )}
          </CardContent>
        </Card>
      ) : (
        <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatIPNotApplicable")}</p>
      )}
    </div>
  )
}

type EventActionFilter = LicenseIPAction | ""
type EventOutcomeFilter = LicenseIPOutcome | ""

interface EventFilters {
  ip: string
  action: EventActionFilter
  outcome: EventOutcomeFilter
  from: string
  to: string
}

const EMPTY_EVENT_FILTERS: EventFilters = { ip: "", action: "", outcome: "", from: "", to: "" }

function shortRef(value: string): string {
  return value.length > 8 ? value.slice(0, 8) : value
}

// LicenseIPActivityTab shows the per-IP aggregate and the sampled detail
// events behind it. IP history is deliberately admin-only.
function LicenseIPActivityTab({ licenseId }: { licenseId: string }) {
  const { t } = useI18n()
  const summaryPg = useServerPagination(20, [])
  const summaryQuery = useQuery({
    queryKey: ["admin", "license-ip-activity", licenseId, summaryPg.page, summaryPg.pageSize],
    queryFn: () => admin.getLicenseIPActivity(licenseId, summaryPg.params),
  })
  const {
    items: activity,
    total: summaryTotal,
    totalPages: summaryTotalPages,
  } = summaryPg.from(summaryQuery.data, summaryQuery.data?.items)

  const [eventInputs, setEventInputs] = useState<EventFilters>(EMPTY_EVENT_FILTERS)
  const [eventFilters, setEventFilters] = useState<EventFilters>(EMPTY_EVENT_FILTERS)
  const [eventError, setEventError] = useState("")
  const eventsPg = useServerPagination(20, [eventFilters])
  const eventsQuery = useQuery({
    queryKey: [
      "admin",
      "license-ip-events",
      licenseId,
      eventFilters.ip,
      eventFilters.action,
      eventFilters.outcome,
      eventFilters.from,
      eventFilters.to,
      eventsPg.page,
      eventsPg.pageSize,
    ],
    queryFn: () =>
      admin.listLicenseIPEvents(licenseId, {
        ...eventsPg.params,
        ip: eventFilters.ip || undefined,
        action: eventFilters.action || undefined,
        outcome: eventFilters.outcome || undefined,
        from: eventFilters.from || undefined,
        to: eventFilters.to || undefined,
      }),
  })
  const {
    items: events,
    total: eventsTotal,
    totalPages: eventsTotalPages,
  } = eventsPg.from(eventsQuery.data, eventsQuery.data?.items)

  const applyEventFilters = () => {
    const from = eventInputs.from ? new Date(eventInputs.from) : null
    const to = eventInputs.to ? new Date(eventInputs.to) : null
    if ((from && Number.isNaN(from.getTime())) || (to && Number.isNaN(to.getTime()))) {
      setEventError(t("licenses.ipActivityInvalidTime"))
      return
    }
    if (from && to && from.getTime() >= to.getTime()) {
      setEventError(t("licenses.ipActivityInvalidRange"))
      return
    }
    setEventError("")
    setEventFilters({
      ip: eventInputs.ip.trim(),
      action: eventInputs.action,
      outcome: eventInputs.outcome,
      from: from ? from.toISOString() : "",
      to: to ? to.toISOString() : "",
    })
  }

  const clearEventFilters = () => {
    setEventInputs(EMPTY_EVENT_FILTERS)
    setEventFilters(EMPTY_EVENT_FILTERS)
    setEventError("")
  }

  const viewEventsFor = (ip: string) => {
    const next: EventFilters = { ...EMPTY_EVENT_FILTERS, ip }
    setEventInputs(next)
    setEventFilters(next)
    setEventError("")
  }

  const summaryError = summaryQuery.error ? ipActivityErrorMessage(summaryQuery.error, t) : ""
  const eventsError = eventsQuery.error ? ipActivityErrorMessage(eventsQuery.error, t) : ""

  return (
    <div className="space-y-5 pt-2">
      <div className="space-y-1">
        <h3 className="font-semibold">{t("licenses.ipActivity")}</h3>
        <p className="text-xs text-muted-foreground">{t("licenses.ipActivityHint")}</p>
      </div>

      <section className="space-y-2">
        <h4 className="text-sm font-semibold">{t("licenses.ipActivitySummary")}</h4>
        {summaryQuery.isLoading && !summaryQuery.data ? (
          <div className="h-28 animate-pulse rounded-lg bg-muted" />
        ) : summaryError && !summaryQuery.data ? (
          <div role="alert" className="space-y-2 rounded-md border p-3">
            <p className="text-sm text-destructive">{summaryError}</p>
            <Button size="sm" variant="outline" onClick={() => summaryQuery.refetch()}>
              <RefreshCw className="h-3.5 w-3.5" />
              {t("common.retry")}
            </Button>
          </div>
        ) : activity.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("licenses.ipActivityEmpty")}</p>
        ) : (
          <>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("licenses.ipActivityIp")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityFirstSeen")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityLastSeen")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityUses")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityBlocked")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityLastActivity")}</DataTableHead>
                  <DataTableHead className="w-24" />
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {activity.map((row) => (
                  <DataTableRow key={row.ip_address}>
                    <DataTableCell className="font-mono text-xs">{row.ip_address}</DataTableCell>
                    <DataTableCell className="text-xs text-muted-foreground">
                      {formatDate(row.first_seen_at)}
                    </DataTableCell>
                    <DataTableCell className="text-xs text-muted-foreground">
                      {formatDate(row.last_seen_at)}
                    </DataTableCell>
                    <DataTableCell>{row.use_count}</DataTableCell>
                    <DataTableCell>{row.blocked_count}</DataTableCell>
                    <DataTableCell>
                      <div className="space-y-1">
                        <div className="text-xs">{ipActionLabel(row.last_action, t)}</div>
                        <Badge className={ipOutcomeColor(row.last_outcome)}>
                          {ipOutcomeLabel(row.last_outcome, t)}
                        </Badge>
                      </div>
                    </DataTableCell>
                    <DataTableCell>
                      <Button type="button" size="sm" variant="outline" onClick={() => viewEventsFor(row.ip_address)}>
                        {t("licenses.ipActivityViewEvents")}
                      </Button>
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
            {summaryTotal > 0 && (
              <DataTablePagination
                page={summaryPg.page}
                totalPages={summaryTotalPages}
                total={summaryTotal}
                pageSize={summaryPg.pageSize}
                onPageChange={summaryPg.setPage}
                onPageSizeChange={summaryPg.setPageSize}
              />
            )}
          </>
        )}
      </section>

      <Separator />

      <section className="space-y-3">
        <div className="space-y-1">
          <h4 className="text-sm font-semibold">{t("licenses.ipActivityEvents")}</h4>
          <p className="text-xs text-muted-foreground">{t("licenses.ipActivityFilterHint")}</p>
        </div>

        <form
          className="space-y-3 rounded-md border bg-muted/20 p-3"
          onSubmit={(e) => {
            e.preventDefault()
            applyEventFilters()
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="space-y-1">
              <Label htmlFor="ip-event-filter-ip">{t("licenses.ipActivityFilterIp")}</Label>
              <Input
                id="ip-event-filter-ip"
                placeholder="203.0.113.10"
                value={eventInputs.ip}
                onChange={(e) => setEventInputs((current) => ({ ...current, ip: e.target.value }))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ip-event-filter-action">{t("licenses.ipActivityFilterAction")}</Label>
              <Select
                value={eventInputs.action || "all"}
                onValueChange={(value) =>
                  setEventInputs((current) => ({
                    ...current,
                    action: value === "all" ? "" : (value as EventActionFilter),
                  }))
                }
              >
                <SelectTrigger id="ip-event-filter-action" aria-label={t("licenses.ipActivityFilterAction")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("common.all")}</SelectItem>
                  {IP_ACTIONS.map((action) => (
                    <SelectItem key={action} value={action}>
                      {ipActionLabel(action, t)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="ip-event-filter-outcome">{t("licenses.ipActivityFilterOutcome")}</Label>
              <Select
                value={eventInputs.outcome || "all"}
                onValueChange={(value) =>
                  setEventInputs((current) => ({
                    ...current,
                    outcome: value === "all" ? "" : (value as EventOutcomeFilter),
                  }))
                }
              >
                <SelectTrigger id="ip-event-filter-outcome" aria-label={t("licenses.ipActivityFilterOutcome")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("common.all")}</SelectItem>
                  {IP_OUTCOMES.map((outcome) => (
                    <SelectItem key={outcome} value={outcome}>
                      {ipOutcomeLabel(outcome, t)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="ip-event-filter-from">{t("licenses.ipActivityFilterFrom")}</Label>
              <Input
                id="ip-event-filter-from"
                type="datetime-local"
                value={eventInputs.from}
                onChange={(e) => setEventInputs((current) => ({ ...current, from: e.target.value }))}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ip-event-filter-to">{t("licenses.ipActivityFilterTo")}</Label>
              <Input
                id="ip-event-filter-to"
                type="datetime-local"
                value={eventInputs.to}
                onChange={(e) => setEventInputs((current) => ({ ...current, to: e.target.value }))}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm">
              {t("common.filter")}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={clearEventFilters}>
              {t("licenses.ipActivityClearFilters")}
            </Button>
          </div>
          {eventError && (
            <p role="alert" className="text-xs text-destructive">
              {eventError}
            </p>
          )}
        </form>

        {eventsQuery.isLoading && !eventsQuery.data ? (
          <div className="h-28 animate-pulse rounded-lg bg-muted" />
        ) : eventsError && !eventsQuery.data ? (
          <div role="alert" className="space-y-2 rounded-md border p-3">
            <p className="text-sm text-destructive">{eventsError}</p>
            <Button size="sm" variant="outline" onClick={() => eventsQuery.refetch()}>
              <RefreshCw className="h-3.5 w-3.5" />
              {t("common.retry")}
            </Button>
          </div>
        ) : events.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("licenses.ipActivityEventsEmpty")}</p>
        ) : (
          <>
            <DataTable>
              <DataTableHeader>
                <DataTableRow>
                  <DataTableHead>{t("licenses.ipActivityTime")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityIp")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityAction")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityOutcome")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityReason")}</DataTableHead>
                  <DataTableHead>{t("licenses.ipActivityReferences")}</DataTableHead>
                </DataTableRow>
              </DataTableHeader>
              <DataTableBody>
                {events.map((event: LicenseIPEvent) => (
                  <DataTableRow key={event.id}>
                    <DataTableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDate(event.created_at)}
                    </DataTableCell>
                    <DataTableCell className="text-xs">
                      <div className="font-mono">{event.ip_address}</div>
                      {event.peer_ip && (
                        <div className="text-muted-foreground">
                          {t("licenses.ipActivityPeerIP")}: {event.peer_ip}
                        </div>
                      )}
                    </DataTableCell>
                    <DataTableCell className="text-xs">{ipActionLabel(event.action, t)}</DataTableCell>
                    <DataTableCell>
                      <Badge className={ipOutcomeColor(event.outcome)}>{ipOutcomeLabel(event.outcome, t)}</Badge>
                    </DataTableCell>
                    <DataTableCell className="text-xs">
                      {event.reason_code ? (
                        <code className="rounded bg-muted px-1.5 py-0.5">{event.reason_code}</code>
                      ) : (
                        "-"
                      )}
                    </DataTableCell>
                    <DataTableCell className="space-y-1 text-xs">
                      {event.device_ref && (
                        <div className="break-all">
                          <span className="text-muted-foreground">{t("licenses.ipActivityDeviceRef")}: </span>
                          <code>{event.device_ref}</code>
                        </div>
                      )}
                      {event.device_seat_id && (
                        <div title={event.device_seat_id}>
                          <span className="text-muted-foreground">{t("licenses.ipActivitySeatRef")}: </span>
                          <code>{shortRef(event.device_seat_id)}</code>
                        </div>
                      )}
                      {event.activation_id && (
                        <div title={event.activation_id}>
                          <span className="text-muted-foreground">{t("licenses.ipActivityActivationRef")}: </span>
                          <code>{shortRef(event.activation_id)}</code>
                        </div>
                      )}
                      {!event.device_ref && !event.device_seat_id && !event.activation_id && "-"}
                    </DataTableCell>
                  </DataTableRow>
                ))}
              </DataTableBody>
            </DataTable>
            {eventsTotal > 0 && (
              <DataTablePagination
                page={eventsPg.page}
                totalPages={eventsTotalPages}
                total={eventsTotal}
                pageSize={eventsPg.pageSize}
                onPageChange={eventsPg.setPage}
                onPageSizeChange={eventsPg.setPageSize}
              />
            )}
          </>
        )}
      </section>

      <p className="text-xs text-muted-foreground">{t("licenses.ipActivityRetention")}</p>
    </div>
  )
}

// DeviceSeatsTab manages the durable activation slots of a shared key.
// Unlike the member seats above, these rows never disappear: expired and
// revoked seats keep counting toward the plan's device limit.
function DeviceSeatsTab({ licenseId }: { licenseId: string }) {
  const { t, locale } = useI18n()
  const qc = useQueryClient()
  const [filter, setFilter] = useState<DeviceSeatFilter>("all")
  const pg = useServerPagination(20, [filter])
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["admin", "license-device-seats", licenseId, filter, pg.page, pg.pageSize],
    queryFn: () => admin.getLicenseDeviceSeats(licenseId, { ...pg.params, status: filter }),
  })

  const [deadlineSeat, setDeadlineSeat] = useState<DeviceSeat | null>(null)
  const [deadlineValue, setDeadlineValue] = useState("")
  const [deadlineNote, setDeadlineNote] = useState("")
  const [deadlineError, setDeadlineError] = useState("")
  const [confirmRevoke, setConfirmRevoke] = useState<DeviceSeat | null>(null)
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["admin", "license-device-seats", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license-ip-policy", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "license", licenseId] })
    qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
  }
  const deviceSeatError = (e: Error) =>
    errorCode(e) === "DEVICE_SEAT_NOT_FOUND" ? t("licenses.deviceSeatsGone") : e.message

  const setDeadlineMut = useMutation({
    mutationFn: (vars: { seat: DeviceSeat; validUntil: string; note: string }) =>
      admin.setDeviceSeatValidUntil(licenseId, vars.seat.id, {
        valid_until: vars.validUntil,
        note: vars.note,
      }),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      setDeadlineSeat(null)
      setDeadlineError("")
      showToast(t("licenses.deviceSeatsDeadlineSaved"), "success")
    },
    onError: (e: Error) => showToast(deviceSeatError(e), "error"),
  })
  const extendMut = useMutation({
    mutationFn: (vars: { seat: DeviceSeat; minutes: number }) =>
      admin.extendDeviceSeat(licenseId, vars.seat.id, { minutes: vars.minutes }),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("licenses.deviceSeatsExtended"), "success")
    },
    onError: (e: Error) => showToast(deviceSeatError(e), "error"),
  })
  const revokeMut = useMutation({
    mutationFn: (seat: DeviceSeat) => admin.revokeDeviceSeat(licenseId, seat.id),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      setConfirmRevoke(null)
      showToast(t("licenses.deviceSeatsRevoked"), "success")
    },
    onError: (e: Error) => showToast(deviceSeatError(e), "error"),
  })
  const restoreMut = useMutation({
    mutationFn: (seat: DeviceSeat) => admin.restoreDeviceSeat(licenseId, seat.id),
    meta: { ownErrors: true },
    onSuccess: () => {
      refresh()
      showToast(t("licenses.deviceSeatsRestored"), "success")
    },
    onError: (e: Error) => showToast(deviceSeatError(e), "error"),
  })
  const mutating = setDeadlineMut.isPending || extendMut.isPending || revokeMut.isPending || restoreMut.isPending

  const filterLabel = (value: DeviceSeatFilter): string => {
    switch (value) {
      case "active":
        return t("licenses.deviceSeatsFilterActive")
      case "expired":
        return t("licenses.deviceSeatsFilterExpired")
      case "revoked":
        return t("licenses.deviceSeatsFilterRevoked")
      default:
        return t("licenses.deviceSeatsFilterAll")
    }
  }
  const openDeadline = (seat: DeviceSeat) => {
    setDeadlineSeat(seat)
    setDeadlineValue(localDateTimeValue(seat.valid_until))
    setDeadlineNote(seat.expiry_note ?? "")
    setDeadlineError("")
  }
  const submitDeadline = () => {
    if (!deadlineSeat || setDeadlineMut.isPending) return
    const deadline = new Date(deadlineValue)
    if (
      !deadlineValue ||
      Number.isNaN(deadline.getTime()) ||
      deadline.getUTCFullYear() < 2000 ||
      deadline.getUTCFullYear() > 2200
    ) {
      setDeadlineError(t("licenses.deviceSeatsDeadlineInvalid"))
      return
    }
    setDeadlineError("")
    setDeadlineMut.mutate({ seat: deadlineSeat, validUntil: deadline.toISOString(), note: deadlineNote.trim() })
  }
  const remainingLabel = (seat: DeviceSeat) =>
    seat.status === "active" ? formatRemainingTime(seat.remaining_seconds, locale) : "-"

  if (isLoading && !data) return <div className="h-32 animate-pulse rounded-lg bg-muted" />
  if (error && !data) {
    return (
      <div role="alert" className="space-y-3 py-4">
        <p className="text-sm text-destructive">{error.message}</p>
        <Button variant="outline" onClick={() => refetch()}>
          <RefreshCw className="h-3.5 w-3.5" />
          {t("common.retry")}
        </Button>
      </div>
    )
  }

  const summary = data?.summary ?? {
    capacity: 0,
    consumed: 0,
    available: 0,
    active: 0,
    expired: 0,
    revoked: 0,
  }
  const summaryCards = [
    { label: t("licenses.deviceSeatsSummaryCapacity"), value: summary.capacity },
    { label: t("licenses.deviceSeatsSummaryConsumed"), value: summary.consumed },
    { label: t("licenses.deviceSeatsSummaryAvailable"), value: summary.available },
    { label: t("licenses.deviceSeatsSummaryActive"), value: summary.active },
    { label: t("licenses.deviceSeatsSummaryExpired"), value: summary.expired },
    { label: t("licenses.deviceSeatsSummaryRevoked"), value: summary.revoked },
  ]
  const { items: seats, total, totalPages } = pg.from(data, data?.device_seats)

  return (
    <div className="space-y-4 pt-2">
      <div className="space-y-1">
        <h3 className="font-semibold">{t("licenses.deviceSeats")}</h3>
        <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatsHint")}</p>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        {summaryCards.map((item) => (
          <Card key={item.label}>
            <CardContent className="p-3">
              <p className="text-xs text-muted-foreground">{item.label}</p>
              <p className="mt-1 text-lg font-semibold">{item.value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {summary.revoked > 0 && <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatsRestoreHint")}</p>}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <fieldset className="m-0 flex min-w-0 flex-wrap gap-1.5 border-0 p-0" aria-label={t("licenses.deviceSeats")}>
          {DEVICE_SEAT_FILTERS.map((value) => (
            <Button
              key={value}
              type="button"
              size="sm"
              variant={filter === value ? "default" : "outline"}
              aria-pressed={filter === value}
              onClick={() => setFilter(value)}
            >
              {filterLabel(value)}
            </Button>
          ))}
        </fieldset>
      </div>

      {seats.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("licenses.deviceSeatsEmpty")}</p>
      ) : (
        <div className="space-y-2">
          {seats.map((seat) => {
            const seatName = formatDeviceSeatNo(seat.seat_no)
            return (
              <Card key={seat.id}>
                <CardContent className="p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold">{seatName}</span>
                        <Badge className={statusColor(seat.status)}>
                          {t(`status.${seat.status}` as TranslationKeys)}
                        </Badge>
                      </div>
                      <p className="break-words text-sm">
                        <span className="text-muted-foreground">{t("licenses.deviceSeatsDeviceLabel")}: </span>
                        <span className="font-medium">{seat.device_label || "-"}</span>
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {t("licenses.deviceSeatsDeviceRef")}:{" "}
                        <code className="rounded bg-muted px-1.5 py-0.5 text-[11px]">{seat.device_ref}</code>
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={mutating}
                        onClick={() => openDeadline(seat)}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                        {t("licenses.deviceSeatsSetDeadline")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={mutating}
                        onClick={() => extendMut.mutate({ seat, minutes: 60 })}
                      >
                        {t("licenses.deviceSeatsExtendOneHour")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={mutating}
                        onClick={() => extendMut.mutate({ seat, minutes: 1440 })}
                      >
                        {t("licenses.deviceSeatsExtendOneDay")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={mutating}
                        onClick={() => extendMut.mutate({ seat, minutes: 2880 })}
                      >
                        {t("licenses.deviceSeatsExtendTwoDays")}
                      </Button>
                      <HelpTip text={t("licenses.deviceSeatsExtendHint")} />
                      {seat.status === "revoked" ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={mutating}
                          onClick={() => restoreMut.mutate(seat)}
                        >
                          <Play className="h-3.5 w-3.5" />
                          {t("licenses.deviceSeatsRestore")}
                        </Button>
                      ) : (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="text-destructive"
                          disabled={mutating}
                          onClick={() => setConfirmRevoke(seat)}
                        >
                          <Ban className="h-3.5 w-3.5" />
                          {t("licenses.revoke")}
                        </Button>
                      )}
                    </div>
                  </div>

                  <Separator className="my-3" />

                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsActivatedAt")}</dt>
                      <dd className="mt-0.5">{formatDate(seat.activated_at)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.validUntil")}</dt>
                      <dd className="mt-0.5">{formatDate(seat.valid_until)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsRemaining")}</dt>
                      <dd className="mt-0.5">{remainingLabel(seat)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsClaimIP")}</dt>
                      <dd className="mt-0.5 font-mono text-[11px]">
                        {seat.claim_ip ? (
                          seat.claim_ip
                        ) : (
                          <span className="font-sans text-muted-foreground">
                            {t("licenses.deviceSeatsMissingClaimIP")}
                          </span>
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsLastIP")}</dt>
                      <dd className="mt-0.5 font-mono text-[11px]">{seat.last_ip || "-"}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsLastSeen")}</dt>
                      <dd className="mt-0.5">{formatDate(seat.last_seen_at)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsExpirySource")}</dt>
                      <dd className="mt-0.5">
                        {t(
                          seat.expiry_source === "manual"
                            ? "licenses.deviceSeatsSourceManual"
                            : "licenses.deviceSeatsSourceAutomatic",
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t("licenses.lastVerified")}</dt>
                      <dd className="mt-0.5">{formatDate(seat.last_verified_at)}</dd>
                    </div>
                    <div className="col-span-2 sm:col-span-3">
                      <dt className="text-muted-foreground">{t("licenses.deviceSeatsNote")}</dt>
                      <dd className="mt-0.5 whitespace-pre-wrap break-words">{seat.expiry_note || "-"}</dd>
                    </div>
                  </dl>
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}

      {total > pg.pageSize && (
        <DataTablePagination
          page={pg.page}
          totalPages={totalPages}
          total={total}
          pageSize={pg.pageSize}
          onPageChange={pg.setPage}
          onPageSizeChange={pg.setPageSize}
        />
      )}

      <Dialog
        open={!!deadlineSeat}
        onOpenChange={(open) => {
          if (!open && !setDeadlineMut.isPending) setDeadlineSeat(null)
        }}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t("licenses.deviceSeatsSetDeadlineTitle", {
                seat: deadlineSeat ? formatDeviceSeatNo(deadlineSeat.seat_no) : "",
              })}
            </DialogTitle>
            <DialogDescription>{t("licenses.deviceSeatsSetDeadlineDesc")}</DialogDescription>
          </DialogHeader>
          <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatsOfflineNote")}</p>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="device-seat-deadline">{t("licenses.deviceSeatsDeadline")}</Label>
              <Input
                id="device-seat-deadline"
                type="datetime-local"
                min="2000-01-01T00:00"
                max="2200-12-31T23:59"
                value={deadlineValue}
                onChange={(e) => setDeadlineValue(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="device-seat-note">{t("licenses.deviceSeatsDeadlineNote")}</Label>
              <Input
                id="device-seat-note"
                maxLength={500}
                value={deadlineNote}
                onChange={(e) => setDeadlineNote(e.target.value)}
              />
            </div>
            {deadlineError && (
              <p role="alert" className="text-xs text-destructive">
                {deadlineError}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={setDeadlineMut.isPending}
              onClick={() => setDeadlineSeat(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button type="button" disabled={setDeadlineMut.isPending || !deadlineValue} onClick={submitDeadline}>
              {setDeadlineMut.isPending ? t("common.loading") : t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={!!confirmRevoke}
        onOpenChange={(open) => {
          if (!open && !revokeMut.isPending) setConfirmRevoke(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("licenses.deviceSeatsRevokeTitle", {
                seat: confirmRevoke ? formatDeviceSeatNo(confirmRevoke.seat_no) : "",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("licenses.deviceSeatsRevokeDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <p className="text-xs text-muted-foreground">{t("licenses.deviceSeatsOfflineNote")}</p>
          <div className="flex justify-end gap-2">
            <AlertDialogCancel disabled={revokeMut.isPending}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              disabled={revokeMut.isPending}
              onClick={(e) => {
                e.preventDefault()
                if (confirmRevoke && !revokeMut.isPending) revokeMut.mutate(confirmRevoke)
              }}
            >
              {revokeMut.isPending ? t("common.loading") : t("licenses.revoke")}
            </AlertDialogAction>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function ChangePlanDialog({
  licenseId,
  productId,
  currentPlanId,
  currentPlan,
  onClose,
}: {
  licenseId: string
  productId: string
  currentPlanId: string
  // The plan the licence is on now, so the box shows it even when the
  // product has more plans than one page of candidates.
  currentPlan?: Plan | null
  onClose: () => void
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [planId, setPlanId] = useState(currentPlanId)

  const changeMut = useMutation({
    mutationFn: () => admin.changeLicensePlan(licenseId, { plan_id: planId }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      onClose()
    },
    onError: (e: Error) => showToast(e.message, "error"),
  })

  return (
    <Dialog open onOpenChange={onClose}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("licenses.changePlan")}</DialogTitle>
          <DialogDescription>{t("licenses.changePlanDesc")}</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            changeMut.mutate()
          }}
          className="flex min-h-0 flex-1 flex-col gap-4"
        >
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label>{t("common.plan")}</Label>
              <PlanSelect
                productId={productId}
                value={planId}
                onChange={setPlanId}
                current={currentPlan}
                placeholder={t("licenses.selectPlan")}
                className="w-full"
                withType
              />
            </div>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={changeMut.isPending || planId === currentPlanId}>
              {changeMut.isPending ? t("common.loading") : t("licenses.changePlan")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// QuantityField shows the seats a license on a plan sold per seat holds.
// A Stripe subscription's seats are Stripe's, changed by the customer in
// the portal or in Stripe; any other license's are set here.
function QuantityField({ license }: { license: License }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [value, setValue] = useState(String(license.quantity ?? 1))
  const n = Number(value)
  // What the plan sells, as a checkout or the portal would allow.
  const min = license.plan?.min_quantity ?? 1
  const max = license.plan?.max_quantity ?? 10000
  const valid = Number.isInteger(n) && n >= min && n <= max
  const saveMut = useMutation({
    mutationFn: () => admin.setLicenseQuantity(license.id, n),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["admin", "license", license.id] })
      qc.invalidateQueries({ queryKey: ["admin", "licenses"] })
      setEditing(false)
      showToast(t("licenses.quantitySaved"), "success")
    },
    meta: { ownErrors: true },
    onError: (e: Error) => {
      // Billed by Stripe, or moved off a plan sold per seat, meanwhile:
      // the field shows the licence as it is now.
      if (errorCode(e) === "STRIPE_MANAGED" || errorCode(e) === "NOT_PER_SEAT") {
        qc.invalidateQueries({ queryKey: ["admin", "license", license.id] })
        setEditing(false)
      }
      // Below what the licence uses: the same refusal the portal gives
      // its owner, who frees the room first.
      const d = errorDetails(e) ?? {}
      showToast(
        errorCode(e) === "STRIPE_MANAGED"
          ? t("licenses.quantityStripeManaged")
          : errorCode(e) === "NOT_PER_SEAT"
            ? t("licenses.quantityNotPerSeat")
            : errorCode(e) === "QUANTITY_OUT_OF_RANGE"
              ? t("licenses.quantityOutOfRange")
                  .replace("{min}", String(d.min ?? min))
                  .replace("{max}", String(d.max ?? max))
              : errorCode(e) === "SEATS_IN_USE"
                ? t("portal.changeSeatsInUse")
                    .replace("{people}", String(d.in_use ?? ""))
                    .replace("{seats}", String(d.seat_limit ?? n))
                : errorCode(e) === "DEVICES_IN_USE"
                  ? t(d.kind === "sessions" ? "portal.changeSessionsInUse" : "portal.changeDevicesInUse")
                      .replace("{inUse}", String(d.in_use ?? ""))
                      .replace("{limit}", String(d.activation_limit ?? ""))
                  : e.message,
        "error",
      )
    },
  })
  const stripeManaged = !!license.stripe_subscription_id
  return (
    <div>
      <p className="text-muted-foreground">{t("licenses.seatsBought")}</p>
      {editing ? (
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <Input
            type="number"
            min={min}
            max={max}
            className="h-8 w-24"
            aria-label={t("licenses.seatsBought")}
            value={value}
            autoFocus
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && valid && !saveMut.isPending) saveMut.mutate()
            }}
          />
          <Button size="sm" className="h-8" disabled={!valid || saveMut.isPending} onClick={() => saveMut.mutate()}>
            {t("common.save")}
          </Button>
          <Button size="sm" variant="ghost" className="h-8" onClick={() => setEditing(false)}>
            {t("common.cancel")}
          </Button>
          {/* Why Save may be off: the plan's range. */}
          <p className={`basis-full text-xs ${valid ? "text-muted-foreground" : "text-destructive"}`}>
            {t("licenses.quantityOutOfRange").replace("{min}", String(min)).replace("{max}", String(max))}
          </p>
        </div>
      ) : (
        <div className="mt-1 flex items-center gap-2">
          <span className="font-medium">{license.quantity ?? 1}</span>
          {stripeManaged ? (
            <span className="text-xs text-muted-foreground">{t("licenses.quantityStripe")}</span>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              className="h-6 px-2 text-xs"
              onClick={() => {
                setValue(String(license.quantity ?? 1))
                setEditing(true)
              }}
            >
              {t("common.edit")}
            </Button>
          )}
        </div>
      )}
    </div>
  )
}
