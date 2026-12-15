import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, Check, ChevronLeft, RefreshCw, Trash2 } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { CopyableId } from "@/components/copyable-id"
import { PlanSelect } from "@/components/plan-select"
import { ProductSelect } from "@/components/product-select"
import { showToast } from "@/components/toast"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { DataTablePagination } from "@/components/ui/data-table"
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
  errorCode,
  type LicenseCleanupBulkResult,
  type LicenseCleanupBulkSkippedItem,
  type LicenseCleanupFilter,
  type LicenseCleanupPreview,
  type LicenseCleanupPreviewItem,
  type LicenseCleanupReason,
  type LicenseCleanupType,
} from "@/lib/api"
import { formatDate, statusColor } from "@/lib/utils"
import {
  buildLicenseCleanupFilter,
  cleanupErrorMessage,
  cleanupReasonLabel,
  cleanupTypeLabel,
  emptyLicenseCleanupDraft,
  LICENSE_CLEANUP_TYPES,
  type LicenseCleanupDraft,
  type LicenseCleanupInvalidatedPreset,
  licenseCleanupDraftSignature,
  MAX_LICENSE_CLEANUP_BATCH,
} from "./license-cleanup-utils"

const PREVIEW_PAGE_SIZE = 20

type CleanupStep = "filters" | "confirm" | "result"

interface CleanupConfirmation {
  filter: LicenseCleanupFilter
  mode: "selected" | "all"
  licenseIds: string[]
  confirmCount: number
  releasedSeats: number
  selectionToken: string
}

const INVALIDATED_PRESETS: LicenseCleanupInvalidatedPreset[] = ["all", "7d", "30d", "custom"]
const INVALIDATED_PRESET_LABELS: Record<LicenseCleanupInvalidatedPreset, TranslationKeys> = {
  all: "licenses.cleanupInvalidatedPreset.all",
  "7d": "licenses.cleanupInvalidatedPreset.7d",
  "30d": "licenses.cleanupInvalidatedPreset.30d",
  custom: "licenses.cleanupInvalidatedPreset.custom",
}

function skippedReasonCounts(items: LicenseCleanupBulkSkippedItem[]): [LicenseCleanupReason, number][] {
  const counts = new Map<LicenseCleanupReason, number>()
  for (const item of items) {
    counts.set(item.reason, (counts.get(item.reason) ?? 0) + 1)
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1])
}

function SummaryCard({
  label,
  value,
  tone = "default",
}: {
  label: string
  value: string | number
  tone?: "default" | "good" | "warn" | "info"
}) {
  const toneClass =
    tone === "good"
      ? "text-emerald-700"
      : tone === "warn"
        ? "text-amber-700"
        : tone === "info"
          ? "text-blue-700"
          : "text-foreground"
  return (
    <div className="rounded-md border bg-muted/25 p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`mt-1 text-xl font-semibold tabular-nums ${toneClass}`}>{value}</p>
    </div>
  )
}

function PreviewTable({
  preview,
  selectedSeats,
  selectAllEligible,
  selectionLocked,
  onToggleItem,
  onPageChange,
  page,
}: {
  preview: LicenseCleanupPreview
  selectedSeats: Record<string, number>
  selectAllEligible: boolean
  selectionLocked: boolean
  onToggleItem: (item: LicenseCleanupPreviewItem) => void
  onPageChange: (page: number) => void
  page: number
}) {
  const { t } = useI18n()
  const totalPages = Math.max(1, Math.ceil(preview.total / PREVIEW_PAGE_SIZE))

  if (preview.total === 0) {
    return (
      <p className="rounded-md border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
        {t("licenses.cleanupPreviewEmpty")}
      </p>
    )
  }

  return (
    <>
      <div className="overflow-x-auto rounded-md border">
        <table className="w-full min-w-[1080px] text-left text-xs">
          <thead className="bg-muted/60 text-muted-foreground">
            <tr>
              <th className="w-10 px-3 py-2">
                <span className="sr-only">{t("licenses.cleanupSelectColumn")}</span>
              </th>
              <th className="px-3 py-2 font-medium">{t("licenses.licenseKey")}</th>
              <th className="px-3 py-2 font-medium">{t("common.email")}</th>
              <th className="px-3 py-2 font-medium">{t("common.plan")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.batchId")}</th>
              <th className="px-3 py-2 font-medium">{t("common.status")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.cleanupTypeColumn")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.cleanupInvalidatedAt")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.activationCount")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.deviceSeatsConsumed")}</th>
              <th className="px-3 py-2 font-medium">{t("licenses.cleanupEligibility")}</th>
            </tr>
          </thead>
          <tbody>
            {preview.items.map((item) => {
              const checked = item.deletable && (selectAllEligible || item.id in selectedSeats)
              const displayKey = item.license_key_masked || item.id
              return (
                <tr key={item.id} className="border-t align-top">
                  <td className="px-3 py-2.5">
                    <input
                      type="checkbox"
                      className="mt-0.5 h-4 w-4 accent-primary"
                      checked={checked}
                      disabled={!item.deletable || selectAllEligible || selectionLocked}
                      onChange={() => onToggleItem(item)}
                      aria-label={t("licenses.cleanupRowSelect", { key: displayKey })}
                    />
                  </td>
                  <td className="px-3 py-2.5">
                    <code className="whitespace-nowrap rounded bg-muted px-1.5 py-0.5">{displayKey}</code>
                  </td>
                  <td className="max-w-[190px] px-3 py-2.5">
                    <span className="block break-all">{item.email || "-"}</span>
                    {item.notes && (
                      <span className="mt-1 block truncate text-[11px] text-muted-foreground" title={item.notes}>
                        {item.notes}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2.5">{item.plan_name || "-"}</td>
                  <td className="max-w-[150px] px-3 py-2.5 font-mono text-[11px]">
                    <span className="block truncate" title={item.batch_id || undefined}>
                      {item.batch_id || "-"}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <Badge className={statusColor(item.status)}>{item.status}</Badge>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">{cleanupTypeLabel(item.cleanup_type, t)}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-muted-foreground">
                    {formatDate(item.invalidated_at || item.valid_until)}
                  </td>
                  <td className="px-3 py-2.5 tabular-nums">{item.activation_count}</td>
                  <td className="px-3 py-2.5 tabular-nums">{item.device_seat_count}</td>
                  <td className="max-w-[190px] px-3 py-2.5">
                    {item.deletable ? (
                      <Badge className="bg-emerald-100 text-emerald-800">{t("licenses.cleanupDeletable")}</Badge>
                    ) : (
                      <span className="text-destructive">{cleanupReasonLabel(item.reason, t)}</span>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {totalPages > 1 && (
        <DataTablePagination
          page={page}
          totalPages={totalPages}
          total={preview.total}
          pageSize={PREVIEW_PAGE_SIZE}
          onPageChange={onPageChange}
        />
      )}
    </>
  )
}

export function LicenseCleanupDialog({ initialProductId, onClose }: { initialProductId: string; onClose: () => void }) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [step, setStep] = useState<CleanupStep>("filters")
  const [draft, setDraft] = useState<LicenseCleanupDraft>(() => emptyLicenseCleanupDraft(initialProductId))
  const [appliedFilter, setAppliedFilter] = useState<LicenseCleanupFilter | null>(null)
  const [appliedSignature, setAppliedSignature] = useState<string | null>(null)
  const [page, setPage] = useState(0)
  const [previewAttempted, setPreviewAttempted] = useState(false)
  const [selectedSeats, setSelectedSeats] = useState<Record<string, number>>({})
  const [selectAllEligible, setSelectAllEligible] = useState(false)
  const [confirmation, setConfirmation] = useState<CleanupConfirmation | null>(null)
  const [confirmText, setConfirmText] = useState("")
  const [reason, setReason] = useState("")
  const [operationError, setOperationError] = useState("")
  const [result, setResult] = useState<LicenseCleanupBulkResult | null>(null)
  const previewSectionRef = useRef<HTMLElement>(null)
  const previewScrollPendingRef = useRef(false)

  const signature = licenseCleanupDraftSignature(draft)
  const draftDirty = appliedSignature !== null && appliedSignature !== signature
  const filterBuild = buildLicenseCleanupFilter(draft)
  const filterProblem = filterBuild.problem

  const { data: selectedProduct } = useQuery({
    queryKey: ["admin", "product", draft.productId],
    queryFn: () => admin.getProduct(draft.productId),
    enabled: !!draft.productId,
  })
  const { data: selectedPlan } = useQuery({
    queryKey: ["admin", "plan", draft.planId],
    queryFn: () => admin.getPlan(draft.planId),
    enabled: !!draft.planId,
  })

  const {
    data: preview,
    isFetching,
    error: previewError,
    refetch: refetchPreview,
  } = useQuery({
    queryKey: ["admin", "license-cleanup", "preview", appliedFilter, page],
    queryFn: () =>
      admin.previewLicenseCleanup({
        ...appliedFilter!,
        limit: PREVIEW_PAGE_SIZE,
        offset: page * PREVIEW_PAGE_SIZE,
      }),
    enabled: !!appliedFilter && step === "filters",
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  })

  useEffect(() => {
    if (!preview) return
    const totalPages = Math.max(1, Math.ceil(preview.total / PREVIEW_PAGE_SIZE))
    if (page >= totalPages) setPage(totalPages - 1)
  }, [page, preview])

  useEffect(() => {
    if (step !== "filters" || !previewScrollPendingRef.current || isFetching) return
    if (!preview && !previewError) return
    previewScrollPendingRef.current = false
    const frame = window.requestAnimationFrame(() => {
      previewSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })
    })
    return () => window.cancelAnimationFrame(frame)
  }, [isFetching, preview, previewError, step])

  const selectedIds = Object.keys(selectedSeats)
  const selectedCount = selectAllEligible ? (preview?.eligible ?? 0) : selectedIds.length
  const selectedSeatTotal = selectAllEligible
    ? (preview?.released_device_seats ?? 0)
    : Object.values(selectedSeats).reduce((sum, seats) => sum + seats, 0)
  const pageDeletable = preview?.items.filter((item) => item.deletable) ?? []
  const pageHasUnselectedEligible = pageDeletable.some((item) => !(item.id in selectedSeats))
  const canSelectPage = !selectAllEligible && !isFetching && !draftDirty && pageHasUnselectedEligible
  const canSelectAll =
    !!preview &&
    !isFetching &&
    !draftDirty &&
    preview.eligible > 0 &&
    preview.eligible <= MAX_LICENSE_CLEANUP_BATCH &&
    !selectAllEligible
  const canOpenConfirm =
    !!preview &&
    !isFetching &&
    !draftDirty &&
    !!preview.selection_token &&
    selectedCount > 0 &&
    selectedCount <= MAX_LICENSE_CLEANUP_BATCH

  function clearSelection() {
    setSelectedSeats({})
    setSelectAllEligible(false)
    setConfirmText("")
  }

  function updateDraft(patch: Partial<LicenseCleanupDraft>) {
    setDraft((current) => ({ ...current, ...patch }))
    clearSelection()
    setOperationError("")
  }

  function toggleType(type: LicenseCleanupType) {
    const next = new Set(draft.types)
    if (next.has(type)) next.delete(type)
    else next.add(type)
    updateDraft({ types: LICENSE_CLEANUP_TYPES.filter((candidate) => next.has(candidate)) })
  }

  function handlePreview() {
    setPreviewAttempted(true)
    if (filterProblem || !filterBuild.filter) return

    previewScrollPendingRef.current = true
    clearSelection()
    setOperationError("")
    setPage(0)
    if (appliedSignature === signature) {
      void refetchPreview()
      return
    }
    setAppliedFilter(filterBuild.filter)
    setAppliedSignature(signature)
  }

  function toggleItem(item: LicenseCleanupPreviewItem) {
    if (!item.deletable || selectAllEligible) return
    setSelectedSeats((current) => {
      if (item.id in current) {
        const next = { ...current }
        delete next[item.id]
        return next
      }
      if (Object.keys(current).length >= MAX_LICENSE_CLEANUP_BATCH) {
        showToast(t("licenses.cleanupError.limitExceeded"), "error")
        return current
      }
      return { ...current, [item.id]: item.device_seat_count }
    })
  }

  function selectCurrentPage() {
    if (!preview || selectAllEligible) return
    const toAdd = preview.items.filter((item) => item.deletable && !(item.id in selectedSeats))
    if (toAdd.length === 0) return
    if (selectedIds.length + toAdd.length > MAX_LICENSE_CLEANUP_BATCH) {
      showToast(t("licenses.cleanupError.limitExceeded"), "error")
      return
    }
    setSelectedSeats((current) => {
      const next = { ...current }
      for (const item of toAdd) next[item.id] = item.device_seat_count
      return next
    })
  }

  function selectAllInFilter() {
    if (!preview || !canSelectAll) return
    setSelectedSeats({})
    setSelectAllEligible(true)
    setConfirmText("")
  }

  const cleanupMut = useMutation({
    mutationFn: (snapshot: CleanupConfirmation) =>
      admin.cleanupLicenses({
        ...snapshot.filter,
        selection_mode: snapshot.mode,
        license_ids: snapshot.mode === "selected" ? snapshot.licenseIds : undefined,
        selection_token: snapshot.selectionToken,
        confirm_count: snapshot.confirmCount,
        reason: reason.trim() || undefined,
      }),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ["admin"] })
      setConfirmation(null)
      setResult(data)
      setOperationError("")
      setStep("result")
    },
    onError: (error: Error) => {
      const message = cleanupErrorMessage(error, t)
      setOperationError(message)
      showToast(message, "error")
      qc.invalidateQueries({ queryKey: ["admin", "license-cleanup"] })
      if (errorCode(error) === "LICENSE_CLEANUP_SCOPE_CHANGED") {
        clearSelection()
        setConfirmation(null)
        setStep("filters")
      }
    },
  })

  function beginConfirm() {
    if (!canOpenConfirm || !preview || !appliedFilter) return
    previewScrollPendingRef.current = false
    setConfirmation({
      filter: appliedFilter,
      mode: selectAllEligible ? "all" : "selected",
      licenseIds: selectAllEligible ? [] : selectedIds,
      confirmCount: selectedCount,
      releasedSeats: selectedSeatTotal,
      selectionToken: preview.selection_token,
    })
    setConfirmText("")
    setReason("")
    setOperationError("")
    setStep("confirm")
  }

  function backToFilters() {
    if (cleanupMut.isPending) return
    previewScrollPendingRef.current = false
    setConfirmation(null)
    setOperationError("")
    setStep("filters")
  }

  function submitCleanup() {
    if (!confirmation || confirmText.trim() !== "DELETE" || cleanupMut.isPending) return
    cleanupMut.mutate(confirmation)
  }

  function closeDialog() {
    if (!cleanupMut.isPending) onClose()
  }

  const headerTitle =
    step === "filters"
      ? t("licenses.cleanupTitle")
      : step === "confirm"
        ? t("licenses.cleanupConfirmTitle")
        : t("licenses.cleanupResultTitle")
  const headerDescription =
    step === "filters"
      ? t("licenses.cleanupDesc")
      : step === "confirm" && confirmation
        ? t("licenses.cleanupConfirmDesc", {
            count: confirmation.confirmCount,
            seats: confirmation.releasedSeats,
          })
        : step === "result" && result
          ? t("licenses.cleanupResultDesc", {
              deleted: result.deleted_count,
              skipped: result.skipped_count,
              seats: result.released_device_seats,
            })
          : ""

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) closeDialog()
      }}
    >
      <DialogContent className="flex h-[min(900px,92vh)] w-[calc(100vw-1rem)] max-w-6xl flex-col overflow-hidden">
        <DialogHeader>
          <DialogTitle
            className={`flex items-center gap-2 ${step === "result" ? "text-emerald-700" : "text-destructive"}`}
          >
            {step === "result" ? <Check className="h-5 w-5" /> : <AlertTriangle className="h-5 w-5" />}
            {headerTitle}
          </DialogTitle>
          <DialogDescription>{headerDescription}</DialogDescription>
        </DialogHeader>

        <DialogBody className="space-y-5">
          {operationError && step !== "result" && (
            <p
              role="alert"
              className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive"
            >
              {operationError}
            </p>
          )}

          {step === "filters" && (
            <>
              <section className="space-y-4 rounded-lg border p-4">
                <div>
                  <h2 className="text-sm font-semibold">{t("licenses.cleanupFiltersTitle")}</h2>
                  <p className="mt-1 text-xs text-muted-foreground">{t("licenses.cleanupFiltersHint")}</p>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label>{t("common.product")} *</Label>
                    <ProductSelect
                      value={draft.productId}
                      onChange={(value) => updateDraft({ productId: value, planId: "", batchId: "" })}
                      current={
                        selectedProduct
                          ? { id: selectedProduct.id, name: selectedProduct.name, type: selectedProduct.type }
                          : null
                      }
                      placeholder={t("licenses.cleanupProductPlaceholder")}
                      className="w-full"
                      withType
                    />
                    {!draft.productId && (
                      <p className="text-xs text-muted-foreground">{t("licenses.cleanupError.productRequired")}</p>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <Label>{t("common.plan")}</Label>
                    <PlanSelect
                      productId={draft.productId}
                      value={draft.planId}
                      onChange={(value) => updateDraft({ planId: value })}
                      current={selectedPlan ?? null}
                      allLabel={t("filter.allPlans")}
                      className="w-full"
                      disabled={!draft.productId}
                      withType
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-batch">{t("licenses.batchId")}</Label>
                    <Input
                      id="license-cleanup-batch"
                      value={draft.batchId}
                      onChange={(event) => updateDraft({ batchId: event.target.value })}
                      placeholder={t("licenses.cleanupBatchPlaceholder")}
                      maxLength={128}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-notes">{t("licenses.notes")}</Label>
                    <Input
                      id="license-cleanup-notes"
                      value={draft.notes}
                      onChange={(event) => updateDraft({ notes: event.target.value })}
                      placeholder={t("licenses.cleanupNotesPlaceholder")}
                      maxLength={500}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-created-from">
                      {t("licenses.cleanupCreatedRange")} · {t("licenses.cleanupFrom")}
                    </Label>
                    <Input
                      id="license-cleanup-created-from"
                      type="datetime-local"
                      value={draft.createdFrom}
                      onChange={(event) => updateDraft({ createdFrom: event.target.value })}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-created-to">
                      {t("licenses.cleanupCreatedRange")} · {t("licenses.cleanupTo")}
                    </Label>
                    <Input
                      id="license-cleanup-created-to"
                      type="datetime-local"
                      value={draft.createdTo}
                      onChange={(event) => updateDraft({ createdTo: event.target.value })}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label>{t("licenses.cleanupInvalidatedRange")}</Label>
                    <Select
                      value={draft.invalidatedPreset}
                      onValueChange={(value) =>
                        updateDraft({ invalidatedPreset: value as LicenseCleanupInvalidatedPreset })
                      }
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {INVALIDATED_PRESETS.map((preset) => (
                          <SelectItem key={preset} value={preset}>
                            {t(INVALIDATED_PRESET_LABELS[preset])}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  {draft.invalidatedPreset === "custom" && (
                    <>
                      <div className="space-y-1.5">
                        <Label htmlFor="license-cleanup-invalidated-from">
                          {t("licenses.cleanupInvalidatedRange")} · {t("licenses.cleanupFrom")}
                        </Label>
                        <Input
                          id="license-cleanup-invalidated-from"
                          type="datetime-local"
                          value={draft.invalidatedFrom}
                          onChange={(event) => updateDraft({ invalidatedFrom: event.target.value })}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="license-cleanup-invalidated-to">
                          {t("licenses.cleanupInvalidatedRange")} · {t("licenses.cleanupTo")}
                        </Label>
                        <Input
                          id="license-cleanup-invalidated-to"
                          type="datetime-local"
                          value={draft.invalidatedTo}
                          onChange={(event) => updateDraft({ invalidatedTo: event.target.value })}
                        />
                      </div>
                    </>
                  )}
                </div>

                <div className="space-y-1.5">
                  <Label>{t("licenses.cleanupTypes")}</Label>
                  <div className="flex flex-wrap gap-x-5 gap-y-2">
                    {LICENSE_CLEANUP_TYPES.map((type) => (
                      <label key={type} className="flex items-center gap-2 text-sm">
                        <input
                          type="checkbox"
                          className="h-4 w-4 accent-primary"
                          checked={draft.types.includes(type)}
                          onChange={() => toggleType(type)}
                        />
                        {cleanupTypeLabel(type, t)}
                      </label>
                    ))}
                  </div>
                  <p className="text-xs text-muted-foreground">{t("licenses.cleanupTypesHint")}</p>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label>{t("licenses.cleanupActivationState")}</Label>
                    <Select
                      value={draft.activationState || "all"}
                      onValueChange={(value) =>
                        updateDraft({ activationState: value === "all" ? "" : (value as "activated" | "unactivated") })
                      }
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">{t("licenses.cleanupActivation.all")}</SelectItem>
                        <SelectItem value="activated">{t("licenses.cleanupActivation.activated")}</SelectItem>
                        <SelectItem value="unactivated">{t("licenses.cleanupActivation.unactivated")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-min-seats">{t("licenses.cleanupMinSeats")}</Label>
                    <Input
                      id="license-cleanup-min-seats"
                      type="number"
                      min={0}
                      step={1}
                      value={draft.minDeviceSeats}
                      onChange={(event) => updateDraft({ minDeviceSeats: event.target.value })}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="license-cleanup-max-seats">{t("licenses.cleanupMaxSeats")}</Label>
                    <Input
                      id="license-cleanup-max-seats"
                      type="number"
                      min={0}
                      step={1}
                      value={draft.maxDeviceSeats}
                      onChange={(event) => updateDraft({ maxDeviceSeats: event.target.value })}
                    />
                  </div>
                </div>

                <p className="text-xs text-muted-foreground">{t("licenses.cleanupProtectedHint")}</p>

                {previewAttempted && filterProblem && (
                  <p role="alert" className="text-sm text-destructive">
                    {t(filterProblem)}
                  </p>
                )}
                {draftDirty && !filterProblem && (
                  <p role="status" className="text-sm text-amber-700">
                    {t("licenses.cleanupFilterDirty")}
                  </p>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-muted-foreground">
                    {t("licenses.cleanupLimitHint", { limit: MAX_LICENSE_CLEANUP_BATCH })}
                  </p>
                  <Button type="button" onClick={handlePreview} disabled={isFetching || !!filterProblem}>
                    <RefreshCw className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`} />
                    {!appliedFilter || draftDirty ? t("licenses.cleanupPreview") : t("licenses.cleanupRefreshPreview")}
                  </Button>
                </div>
              </section>

              <section ref={previewSectionRef} className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold">{t("licenses.cleanupPreviewTitle")}</h2>
                  {preview && !previewError && (
                    <span className="text-xs text-muted-foreground">
                      {t("licenses.cleanupLimitHint", { limit: MAX_LICENSE_CLEANUP_BATCH })}
                    </span>
                  )}
                </div>

                {!appliedFilter ? (
                  <p className="rounded-md border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
                    {t("licenses.cleanupPreviewNotLoaded")}
                  </p>
                ) : previewError ? (
                  <p
                    role="alert"
                    className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive"
                  >
                    {cleanupErrorMessage(previewError, t)}
                  </p>
                ) : !preview ? (
                  <div className="h-32 animate-pulse rounded-md bg-muted" />
                ) : (
                  <>
                    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                      <SummaryCard label={t("licenses.cleanupTotal")} value={preview.total} />
                      <SummaryCard label={t("licenses.cleanupEligible")} value={preview.eligible} tone="good" />
                      <SummaryCard label={t("licenses.cleanupProtected")} value={preview.protected} tone="warn" />
                      <SummaryCard
                        label={t("licenses.cleanupReleasedSeats")}
                        value={preview.released_device_seats}
                        tone="info"
                      />
                    </div>

                    {Object.keys(preview.by_reason).length > 0 && (
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="text-muted-foreground">{t("licenses.cleanupProtectedReasons")}:</span>
                        {(Object.entries(preview.by_reason) as [LicenseCleanupReason, number][]).map(
                          ([reasonKey, count]) => (
                            <Badge key={reasonKey} variant="outline">
                              {cleanupReasonLabel(reasonKey, t)} · {count}
                            </Badge>
                          ),
                        )}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-muted/25 p-3">
                      <p className="text-sm font-medium">
                        {selectAllEligible
                          ? t("licenses.cleanupSelectedAll", { count: selectedCount })
                          : t("licenses.cleanupSelectedCount", { count: selectedCount })}
                      </p>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          onClick={selectCurrentPage}
                          disabled={!canSelectPage}
                        >
                          {t("licenses.cleanupSelectPage")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          onClick={selectAllInFilter}
                          disabled={!canSelectAll}
                        >
                          {t("licenses.cleanupSelectAll")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={clearSelection}
                          disabled={selectedCount === 0}
                        >
                          {t("licenses.cleanupClearSelection")}
                        </Button>
                      </div>
                    </div>

                    {preview.eligible > MAX_LICENSE_CLEANUP_BATCH && (
                      <p role="alert" className="text-xs text-destructive">
                        {t("licenses.cleanupAllDisabled", {
                          count: preview.eligible,
                          limit: MAX_LICENSE_CLEANUP_BATCH,
                        })}
                      </p>
                    )}

                    <PreviewTable
                      preview={preview}
                      selectedSeats={selectedSeats}
                      selectAllEligible={selectAllEligible}
                      selectionLocked={isFetching || draftDirty}
                      onToggleItem={toggleItem}
                      onPageChange={setPage}
                      page={page}
                    />
                  </>
                )}
              </section>
            </>
          )}

          {step === "confirm" && confirmation && (
            <>
              <div className="rounded-md border border-destructive/40 bg-destructive/5 p-4 text-sm">
                <p className="font-medium text-destructive">{t("licenses.deleteIrreversible")}</p>
                <p className="mt-1 text-muted-foreground">{t("licenses.cleanupConfirmWarning")}</p>
                <p className="mt-2 text-muted-foreground">{t("licenses.deleteOfflineTokenWarning")}</p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <SummaryCard label={t("licenses.cleanupConfirmCount")} value={confirmation.confirmCount} tone="warn" />
                <SummaryCard
                  label={t("licenses.cleanupReleasedSeats")}
                  value={confirmation.releasedSeats}
                  tone="info"
                />
              </div>

              <p className="rounded-md border bg-muted/25 p-3 text-sm text-muted-foreground">
                {confirmation.mode === "all"
                  ? t("licenses.cleanupConfirmAllHint", { count: confirmation.confirmCount })
                  : t("licenses.cleanupConfirmSelectedHint", { count: confirmation.confirmCount })}
              </p>

              <div className="space-y-1.5">
                <Label htmlFor="license-cleanup-reason">{t("licenses.deleteReason")}</Label>
                <Input
                  id="license-cleanup-reason"
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder={t("licenses.deleteReasonPlaceholder")}
                  maxLength={500}
                  disabled={cleanupMut.isPending}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="license-cleanup-confirm">{t("licenses.cleanupConfirmLabel")}</Label>
                <Input
                  id="license-cleanup-confirm"
                  value={confirmText}
                  onChange={(event) => setConfirmText(event.target.value)}
                  placeholder="DELETE"
                  autoComplete="off"
                  className="font-mono"
                  disabled={cleanupMut.isPending}
                />
              </div>
            </>
          )}

          {step === "result" && result && (
            <>
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <SummaryCard label={t("licenses.cleanupResultRequested")} value={result.requested_count} />
                <SummaryCard label={t("licenses.cleanupResultDeleted")} value={result.deleted_count} tone="good" />
                <SummaryCard
                  label={t("licenses.cleanupResultSkipped")}
                  value={result.skipped_count}
                  tone={result.skipped_count > 0 ? "warn" : "default"}
                />
                <SummaryCard
                  label={t("licenses.cleanupResultSeats")}
                  value={result.released_device_seats}
                  tone="info"
                />
              </div>

              {result.skipped_items.length > 0 && (
                <section className="space-y-2 rounded-md border p-4">
                  <h2 className="text-sm font-semibold">{t("licenses.cleanupResultSkippedReasons")}</h2>
                  <div className="flex flex-wrap gap-2">
                    {skippedReasonCounts(result.skipped_items).map(([reason, count]) => (
                      <Badge key={reason} variant="outline">
                        {cleanupReasonLabel(reason, t)} · {count}
                      </Badge>
                    ))}
                  </div>
                </section>
              )}

              <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded-md border p-4 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-muted-foreground">{t("licenses.cleanupResultOperation")}</dt>
                  <dd className="mt-1">
                    <CopyableId id={result.batch_operation_id} />
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t("licenses.cleanupResultCompletedAt")}</dt>
                  <dd className="mt-1">{formatDate(result.completed_at)}</dd>
                </div>
                <div className="sm:col-span-2">
                  <p className="text-muted-foreground">{t("licenses.cleanupResultAuditHint")}</p>
                </div>
              </dl>

              <p className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                {t("licenses.deleteOfflineTokenWarning")}
              </p>
            </>
          )}
        </DialogBody>

        {step === "filters" && (
          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeDialog}>
              {t("common.cancel")}
            </Button>
            <Button type="button" variant="destructive" onClick={beginConfirm} disabled={!canOpenConfirm}>
              <Trash2 className="h-4 w-4" />
              {selectedCount > 0
                ? t("licenses.cleanupConfirmActionCount", { count: selectedCount })
                : t("licenses.cleanupConfirmAction")}
            </Button>
          </DialogFooter>
        )}

        {step === "confirm" && (
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={backToFilters} disabled={cleanupMut.isPending}>
              <ChevronLeft className="h-4 w-4" />
              {t("licenses.cleanupBack")}
            </Button>
            <Button type="button" variant="outline" onClick={closeDialog} disabled={cleanupMut.isPending}>
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={submitCleanup}
              disabled={confirmText.trim() !== "DELETE" || cleanupMut.isPending}
            >
              <Trash2 className="h-4 w-4" />
              {cleanupMut.isPending ? t("common.loading") : t("licenses.cleanupConfirmSubmit")}
            </Button>
          </DialogFooter>
        )}

        {step === "result" && (
          <DialogFooter>
            <Button type="button" onClick={closeDialog}>
              {t("common.close")}
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  )
}
