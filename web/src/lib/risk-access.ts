export type DelegatedRiskRole = "risk_viewer" | "risk_analyst" | "risk_operator" | "risk_policy_admin"

export interface RiskAccessUser {
  is_admin?: boolean
  is_system_admin?: boolean
  admin_role?: string
}

export interface RiskCapabilities {
  systemAdmin: boolean
  canOpenRiskCenter: boolean
  canReadEvidence: boolean
  canTriage: boolean
  canDispose: boolean
  canManagePolicy: boolean
  canExport: boolean
  canManageTeam: boolean
}

// Mirrors the server-side role matrix. These flags only shape what the UI
// offers; every capability is enforced again by middleware and handlers.
export function riskCapabilities(user: (RiskAccessUser & { role?: string }) | null | undefined): RiskCapabilities {
  const role = user?.admin_role || ""
  const systemAdmin = user?.is_system_admin === true || role === "system_admin"
  const delegated = ["risk_viewer", "risk_analyst", "risk_operator", "risk_policy_admin"].includes(role)
  const evidence = systemAdmin || role === "risk_analyst" || role === "risk_operator"
  return {
    systemAdmin,
    canOpenRiskCenter: systemAdmin || delegated,
    canReadEvidence: evidence,
    canTriage: evidence,
    canDispose: systemAdmin || role === "risk_operator",
    canManagePolicy: systemAdmin || role === "risk_policy_admin",
    canExport: systemAdmin,
    canManageTeam: user?.role === "owner",
  }
}
