import type { TranslationKeys } from "@/i18n"
import { errorCode, type LicenseCleanupReason } from "@/lib/api"

type Translate = (key: TranslationKeys, params?: Record<string, string | number>) => string

const CLEANUP_REASONS = new Set<LicenseCleanupReason>([
  "still_active",
  "suspended",
  "payment_record",
  "subscription_record",
  "invalid_status",
  "not_found",
  "out_of_scope",
])

export function cleanupReasonLabel(reason: LicenseCleanupReason | undefined, t: Translate): string {
  const key = reason && CLEANUP_REASONS.has(reason) ? reason : "invalid_status"
  return t(`licenses.cleanupReason.${key}` as TranslationKeys)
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
