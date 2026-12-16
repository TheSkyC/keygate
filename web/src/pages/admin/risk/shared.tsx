import type { TranslationKeys } from "@/i18n"
import { errorCode, type RiskDecision, type RiskMode, type RiskRuleAction, type RiskSeverity } from "@/lib/api"

export const RISK_SEVERITIES: RiskSeverity[] = ["info", "low", "medium", "high", "critical"]
export const RISK_MODES: RiskMode[] = ["observe", "alert", "enforce"]
export const RISK_DECISIONS: RiskDecision[] = ["observe", "notify", "throttle", "require_review", "block", "restrict"]
export const RISK_RULE_ACTIONS: RiskRuleAction[] = [
  "observe",
  "notify",
  "throttle",
  "require_review",
  "block_activation",
  "block_seat_claim",
  "block_verify",
  "block_download",
  "create_event",
]
export const RISK_SUBJECTS = ["license", "ip", "device", "activation"] as const
export const RISK_SCOPES = ["system", "product", "plan", "license"] as const
export const RISK_RESTRICTION_ACTIONS = [
  "throttle",
  "require_review",
  "block_activation",
  "block_seat_claim",
  "block_verify",
  "block_download",
] as const
export const RISK_WINDOWS = ["5m", "15m", "1h", "24h", "7d"]
export const RISK_OPERATORS = ["eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in"]

export function severityTone(value: string): string {
  switch (value) {
    case "critical":
      return "bg-red-200 text-red-950"
    case "high":
      return "bg-red-100 text-red-800"
    case "medium":
      return "bg-amber-100 text-amber-800"
    case "low":
      return "bg-sky-100 text-sky-800"
    default:
      return "bg-slate-100 text-slate-700"
  }
}

export function stateTone(value: string): string {
  switch (value) {
    case "restricted":
      return "bg-red-100 text-red-800"
    case "review":
      return "bg-orange-100 text-orange-800"
    case "watch":
      return "bg-amber-100 text-amber-800"
    default:
      return "bg-emerald-100 text-emerald-800"
  }
}

export function decisionTone(value: string): string {
  switch (value) {
    case "block":
    case "restrict":
      return "bg-red-100 text-red-800"
    case "require_review":
      return "bg-orange-100 text-orange-800"
    case "throttle":
      return "bg-amber-100 text-amber-800"
    case "notify":
      return "bg-sky-100 text-sky-800"
    default:
      return "bg-slate-100 text-slate-700"
  }
}

export function label(
  t: (key: TranslationKeys) => string,
  group: "severity" | "state" | "decision" | "mode" | "status" | "caseStatus" | "subject" | "action" | "scope",
  value: string,
): string {
  return t(`risk.${group}.${value}` as TranslationKeys)
}

export function prettyJSON(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

const RISK_ERROR_KEYS: Record<string, TranslationKeys> = {
  RISK_THROTTLED: "risk.error.throttled",
  LICENSE_RESTRICTED: "risk.error.restricted",
  LICENSE_UNDER_REVIEW: "risk.error.underReview",
  PRODUCT_SCOPE_MISMATCH: "risk.error.productScope",
  RISK_POLICY_NOT_FOUND: "risk.error.policyNotFound",
  RISK_EVENT_NOT_FOUND: "risk.error.eventNotFound",
  RISK_EVENT_STATE: "risk.error.eventState",
  RISK_CASE_NOT_FOUND: "risk.error.caseNotFound",
  RISK_LABEL_NOT_FOUND: "risk.error.labelNotFound",
  RISK_LABEL_CONFLICT: "risk.error.labelConflict",
  RISK_RESTRICTION_NOT_FOUND: "risk.error.restrictionNotFound",
  RISK_RESTRICTION_INACTIVE: "risk.error.restrictionInactive",
  RISK_RESTRICTION_CONFLICT: "risk.error.restrictionConflict",
  RISK_GUARDRAIL_NOT_FOUND: "risk.error.guardrailNotFound",
  RISK_ESCALATION_NOT_FOUND: "risk.error.escalationNotFound",
  RISK_GUARDRAIL_BLOCKED: "risk.error.guardrailBlocked",
  DEVICE_TRANSFER_POLICY_NOT_FOUND: "risk.error.deviceTransferPolicyNotFound",
  DEVICE_TRANSFER_DISABLED: "risk.error.deviceTransferBlocked",
  DEVICE_TRANSFER_COOLDOWN: "risk.error.deviceTransferBlocked",
  DEVICE_TRANSFER_LIMIT: "risk.error.deviceTransferBlocked",
  DEVICE_TRANSFER_REVIEW_REQUIRED: "risk.error.deviceTransferBlocked",
  DEVICE_TRANSFER_BLOCKED: "risk.error.deviceTransferBlocked",
  EMERGENCY_SWITCH_ACTIVE: "risk.error.emergencyActive",
  EMERGENCY_SWITCH_NOT_FOUND: "risk.error.emergencyNotFound",
  EMERGENCY_SWITCH_INACTIVE: "risk.error.emergencyInactive",
  EMERGENCY_OPERATION_INVALID: "risk.error.emergencyOperation",
  INVALID_RISK_RULE: "risk.error.invalidRule",
  INVALID_RISK_SIGNAL: "risk.error.invalidSignal",
  IDEMPOTENCY_KEY_REQUIRED: "risk.error.idempotencyRequired",
  INVALID_IP: "risk.error.invalidIP",
  LICENSE_NOT_FOUND: "risk.error.licenseNotFound",
  RISK_IP_NOT_FOUND: "risk.error.ipNotFound",
}

export function riskErrorText(err: unknown, t: (key: TranslationKeys) => string): string {
  const code = errorCode(err)
  if (code && RISK_ERROR_KEYS[code]) return t(RISK_ERROR_KEYS[code])
  return err instanceof Error ? err.message : t("risk.error.generic")
}

export function durationLabel(seconds: number): string {
  if (seconds < 3600) return `${Math.max(1, Math.round(seconds / 60))}m`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h`
  return `${Math.round(seconds / 86400)}d`
}

export function roleList(actions: string[] | undefined, t: (key: TranslationKeys) => string): string[] {
  return (actions || []).map((a) => t(`risk.action.${a}` as TranslationKeys))
}
