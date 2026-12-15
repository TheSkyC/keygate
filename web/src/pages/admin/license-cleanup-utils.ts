import type { TranslationKeys } from "@/i18n"
import {
  errorCode,
  type LicenseCleanupActivationState,
  type LicenseCleanupFilter,
  type LicenseCleanupReason,
  type LicenseCleanupType,
} from "@/lib/api"

type Translate = (key: TranslationKeys, params?: Record<string, string | number>) => string

export const MAX_LICENSE_CLEANUP_BATCH = 500

export const LICENSE_CLEANUP_TYPES: readonly LicenseCleanupType[] = ["revoked", "expired", "canceled", "stale_expired"]

export const DEFAULT_LICENSE_CLEANUP_TYPES: LicenseCleanupType[] = ["revoked", "expired"]

export type LicenseCleanupInvalidatedPreset = "all" | "7d" | "30d" | "custom"

export interface LicenseCleanupDraft {
  productId: string
  planId: string
  batchId: string
  notes: string
  createdFrom: string
  createdTo: string
  invalidatedPreset: LicenseCleanupInvalidatedPreset
  invalidatedFrom: string
  invalidatedTo: string
  types: LicenseCleanupType[]
  activationState: "" | LicenseCleanupActivationState
  minDeviceSeats: string
  maxDeviceSeats: string
}

const CLEANUP_REASONS = new Set<LicenseCleanupReason>([
  "still_active",
  "suspended",
  "payment_record",
  "subscription_record",
  "invalid_status",
  "not_found",
  "out_of_scope",
])

export function emptyLicenseCleanupDraft(productId = ""): LicenseCleanupDraft {
  return {
    productId,
    planId: "",
    batchId: "",
    notes: "",
    createdFrom: "",
    createdTo: "",
    invalidatedPreset: "all",
    invalidatedFrom: "",
    invalidatedTo: "",
    types: [...DEFAULT_LICENSE_CLEANUP_TYPES],
    activationState: "",
    minDeviceSeats: "",
    maxDeviceSeats: "",
  }
}

export function cleanupTypeLabel(type: LicenseCleanupType, t: Translate): string {
  return t(`licenses.cleanupType.${type}` as TranslationKeys)
}

export function cleanupReasonLabel(reason: LicenseCleanupReason | undefined, t: Translate): string {
  const key = reason && CLEANUP_REASONS.has(reason) ? reason : "invalid_status"
  return t(`licenses.cleanupReason.${key}` as TranslationKeys)
}

export function licenseCleanupDraftSignature(draft: LicenseCleanupDraft): string {
  return JSON.stringify({
    ...draft,
    types: [...draft.types].sort(),
  })
}

function parseLocalDateTime(raw: string): Date | null | undefined {
  const value = raw.trim()
  if (!value) return undefined
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}

function parseSeatCount(raw: string): number | null | undefined {
  const value = raw.trim()
  if (!value) return undefined
  if (!/^\d+$/.test(value)) return null
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) ? parsed : null
}

export function buildLicenseCleanupFilter(
  draft: LicenseCleanupDraft,
  now = new Date(),
): { filter?: LicenseCleanupFilter; problem?: TranslationKeys } {
  const productId = draft.productId.trim()
  if (!productId) return { problem: "licenses.cleanupError.productRequired" }
  if (draft.types.length === 0) return { problem: "licenses.cleanupError.typesRequired" }

  const createdFrom = parseLocalDateTime(draft.createdFrom)
  const createdTo = parseLocalDateTime(draft.createdTo)
  if (createdFrom === null || createdTo === null) {
    return { problem: "licenses.cleanupError.invalidDate" }
  }
  if (createdFrom && createdTo && createdFrom.getTime() > createdTo.getTime()) {
    return { problem: "licenses.cleanupError.createdRange" }
  }

  let invalidatedFrom: Date | null | undefined
  let invalidatedTo: Date | null | undefined
  switch (draft.invalidatedPreset) {
    case "7d":
      invalidatedFrom = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)
      break
    case "30d":
      invalidatedFrom = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000)
      break
    case "custom":
      invalidatedFrom = parseLocalDateTime(draft.invalidatedFrom)
      invalidatedTo = parseLocalDateTime(draft.invalidatedTo)
      break
  }
  if (invalidatedFrom === null || invalidatedTo === null) {
    return { problem: "licenses.cleanupError.invalidDate" }
  }
  if (invalidatedFrom && invalidatedTo && invalidatedFrom.getTime() > invalidatedTo.getTime()) {
    return { problem: "licenses.cleanupError.invalidatedRange" }
  }

  const minDeviceSeats = parseSeatCount(draft.minDeviceSeats)
  const maxDeviceSeats = parseSeatCount(draft.maxDeviceSeats)
  if (minDeviceSeats === null || maxDeviceSeats === null) {
    return { problem: "licenses.cleanupError.invalidSeats" }
  }
  if (minDeviceSeats !== undefined && maxDeviceSeats !== undefined && minDeviceSeats > maxDeviceSeats) {
    return { problem: "licenses.cleanupError.seatRange" }
  }

  const filter: LicenseCleanupFilter = {
    product_id: productId,
    types: [...draft.types],
  }
  if (draft.planId.trim()) filter.plan_id = draft.planId.trim()
  if (draft.batchId.trim()) filter.batch_id = draft.batchId.trim()
  if (draft.notes.trim()) filter.notes = draft.notes.trim()
  if (createdFrom) filter.created_from = createdFrom.toISOString()
  if (createdTo) filter.created_to = createdTo.toISOString()
  if (invalidatedFrom) filter.invalidated_from = invalidatedFrom.toISOString()
  if (invalidatedTo) filter.invalidated_to = invalidatedTo.toISOString()
  if (draft.activationState) filter.activation_state = draft.activationState
  if (minDeviceSeats !== undefined) filter.min_device_seats = minDeviceSeats
  if (maxDeviceSeats !== undefined) filter.max_device_seats = maxDeviceSeats
  return { filter }
}

// Maps the server's cleanup error codes to actionable, localized copy.
// Unknown failures keep the server message instead of being hidden.
export function cleanupErrorMessage(error: unknown, t: Translate): string {
  switch (errorCode(error)) {
    case "LICENSE_STILL_ACTIVE":
      return t("licenses.cleanupError.stillActive")
    case "LICENSE_SUSPENDED":
      return t("licenses.cleanupError.suspended")
    case "LICENSE_HAS_PAYMENT_RECORD":
      return t("licenses.cleanupError.paymentRecord")
    case "LICENSE_HAS_SUBSCRIPTION_RECORD":
      return t("licenses.cleanupError.subscriptionRecord")
    case "LICENSE_NOT_DELETABLE":
      return t("licenses.cleanupError.notDeletable")
    case "NOT_FOUND":
      return t("licenses.cleanupError.notFound")
    case "LICENSE_CLEANUP_SCOPE_CHANGED":
      return t("licenses.cleanupError.scopeChanged")
    case "LICENSE_CLEANUP_SELECTION_INVALID":
      return t("licenses.cleanupError.selectionInvalid")
    case "LICENSE_CLEANUP_LIMIT_EXCEEDED":
      return t("licenses.cleanupError.limitExceeded")
    default:
      return error instanceof Error ? error.message : String(error)
  }
}
