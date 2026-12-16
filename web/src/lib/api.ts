const BASE = `${import.meta.env.VITE_API_URL || ""}/api/v1`

// ServiceUnavailableError means the server could not be reached or could
// not answer right now: a network failure, a 429 or a 5xx — including a
// session renewal that failed for one of those reasons. The user may
// well still be signed in, so it must never be read as a sign-out; the
// auth layer retries instead (see AuthProvider).
export class ServiceUnavailableError extends Error {}

// errorCode reads the server's error code from a failed request, if any.
export function errorCode(err: unknown): string | undefined {
  return (err as { code?: string } | null)?.code
}

// errorDetails reads the details the server attached to an error, if any.
export function errorDetails(err: unknown): Record<string, unknown> | undefined {
  return (err as { details?: Record<string, unknown> } | null)?.details
}

type RefreshOutcome = "ok" | "denied" | "unavailable"

// The session cookie lives 24 hours; the refresh cookie 30 days. When a
// call comes back 401, renew the session once and retry it. Only one
// refresh runs per page at a time: the server rotates the refresh token
// on every use, so parallel calls would present the same token twice.
// (The server also tolerates a just-rotated token for a few seconds,
// which covers several tabs renewing at the same moment.)
let refreshing: Promise<RefreshOutcome> | null = null

function refreshSession(): Promise<RefreshOutcome> {
  refreshing ??= fetch(`${BASE}/auth/refresh`, { method: "POST", credentials: "include" })
    // Only 401/403 mean the refresh cookie is no good. A 429 (shared
    // rate limit) or a 5xx is a hiccup: the user is still signed in.
    .then((r): RefreshOutcome => (r.ok ? "ok" : r.status === 401 || r.status === 403 ? "denied" : "unavailable"))
    .catch((): RefreshOutcome => "unavailable")
    .finally(() => {
      refreshing = null
    })
  return refreshing
}

async function request<T>(path: string, opts?: RequestInit, retried = false): Promise<T> {
  let res: Response
  try {
    const headers = new Headers(opts?.headers)
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json")
    res = await fetch(BASE + path, {
      credentials: "include",
      ...opts,
      headers,
    })
  } catch (e) {
    // Network-level failure (server down, DNS, CORS). fetch() throws
    // a TypeError here; we surface a friendly message instead of
    // "Failed to fetch" which is meaningless to end users.
    const reason = e instanceof Error ? e.message : String(e)
    throw new ServiceUnavailableError(`Network error: ${reason}. Is the server reachable?`)
  }

  // Session expired: renew it and retry the call once. Auth endpoints
  // answer 401 for their own reasons (a wrong code, no refresh cookie),
  // so they are not retried — that would mask the error or loop. Logout
  // is the exception: it needs a live session to revoke the refresh
  // token, and if it fails the login page would silently renew the
  // session and sign the user straight back in.
  // The sign-up form answers 401 for a wrong code, not for a session: it
  // keeps its own error and is never renewed or sent to the login page.
  const signup = path.startsWith("/signup/")
  const renewable = (!path.startsWith("/auth/") && !signup) || path === "/auth/logout"
  if (res.status === 401 && !retried && renewable) {
    const outcome = await refreshSession()
    if (outcome === "ok") return request<T>(path, opts, true)
    if (outcome === "unavailable") {
      // Not a sign-out: the session may well still be renewable.
      throw new ServiceUnavailableError("Could not renew your session right now. Check your connection and try again.")
    }
  }

  // Could not renew: redirect to login. Only for calls a session would
  // have carried: an auth call's 401 ("invalid or expired code") is its
  // own answer and falls through to be shown as it is.
  if (res.status === 401 && renewable) {
    // Don't redirect if already on login page or fetching auth state
    if (!window.location.pathname.startsWith("/login") && path !== "/portal/me") {
      window.location.href = "/login"
    }
    throw new Error("Session expired")
  }

  if (res.status === 204) return undefined as T

  // Read the body as text first so an empty or non-JSON response (502
  // from a proxy, server crash mid-response, HTML error page, etc.)
  // doesn't produce the cryptic "Unexpected end of JSON input" — that
  // error confuses users who clicked a normal button.
  const raw = await res.text()
  let json: any = null
  if (raw) {
    try {
      json = JSON.parse(raw)
    } catch {
      // body wasn't JSON — keep `json` null, fall through to text path
    }
  }

  if (!res.ok) {
    const msg =
      json?.error?.message ||
      (typeof json?.error === "string" ? json.error : null) ||
      (raw && raw.length < 200 ? raw : null) ||
      `Request failed (${res.status}${res.statusText ? ` ${res.statusText}` : ""})`
    // A 429 or 5xx says nothing about the session: the server is busy or
    // failing. Callers that decide "signed in or not" must tell it apart.
    // The server's error code rides along for callers that translate it.
    const err = res.status === 429 || res.status >= 500 ? new ServiceUnavailableError(msg) : new Error(msg)
    throw Object.assign(err, {
      code: typeof json?.error?.code === "string" ? json.error.code : undefined,
      details: json?.error?.details && typeof json.error.details === "object" ? json.error.details : undefined,
    })
  }
  return (json?.data !== undefined ? json.data : json) as T
}

function get<T>(path: string) {
  return request<T>(path)
}

// downloadFile saves what path answers as filename. A plain <a href>
// skips the session renewal every other call gets, so a page left open
// past the session's day saved the 401 error as the file. Here an
// expired session is renewed once, and a failure is thrown, not saved.
async function downloadFile(path: string, filename: string): Promise<void> {
  const fetchIt = () => fetch(BASE + path, { credentials: "include" })
  let res = await fetchIt()
  if (res.status === 401 && (await refreshSession()) === "ok") res = await fetchIt()
  if (!res.ok) {
    const json = await res.json().catch(() => null)
    throw new Error(json?.error?.message || `Download failed (${res.status})`)
  }
  const url = URL.createObjectURL(await res.blob())
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
function post<T>(path: string, body?: unknown, headers?: HeadersInit) {
  return request<T>(path, { method: "POST", body: body ? JSON.stringify(body) : undefined, headers })
}
function put<T>(path: string, body?: unknown) {
  return request<T>(path, { method: "PUT", body: body ? JSON.stringify(body) : undefined })
}
// eslint-disable-next-line @typescript-eslint/no-unused-vars
function patch<T>(path: string, body?: unknown) {
  return request<T>(path, { method: "PATCH", body: body ? JSON.stringify(body) : undefined })
}
function del<T>(path: string, body?: unknown) {
  return request<T>(path, { method: "DELETE", body: body ? JSON.stringify(body) : undefined })
}

// ─── Site Config (public, no auth) ───
export const site = {
  config: () => get<Record<string, string>>("/config"),
}

// ─── Auth ───
// First run setup. Public: the server refuses initialize once an owner, an
// admin or a product exists.
export const setup = {
  status: () => get<{ needed: boolean; step: string }>("/setup/status"),
  initialize: (body: {
    admin_name: string
    admin_email: string
    admin_password?: string
    site_name: string
    product_name: string
    product_slug: string
    product_type: "desktop" | "saas" | "hybrid"
  }) => post<{ user: unknown; product: unknown; plan: unknown }>("/setup/initialize", body),
}

export const auth = {
  me: () =>
    get<{
      id: string
      email: string
      name: string
      avatar_url: string
      is_admin: boolean
      is_system_admin: boolean
      admin_role: string
      role: string
      password_set: boolean
    }>("/portal/me"),
  providers: () => get<{ dev_login: boolean; otp: boolean; password: boolean }>("/auth/providers"),
  logout: () => post<void>("/auth/logout"),
  devLogin: (email: string, name: string) => post<{ status: string }>("/auth/dev-login", { email, name }),
  passwordLogin: (email: string, password: string) =>
    post<{
      status: string
      email: string
      name: string
      is_admin: boolean
      is_system_admin: boolean
      admin_role: string
      role: string
    }>("/auth/password/login", {
      email,
      password,
    }),
  otpSend: (email: string) => post<{ status: string }>("/auth/otp/send", { email }),
  otpVerify: (email: string, code: string) =>
    post<{
      status: string
      email: string
      name: string
      is_admin: boolean
      is_system_admin: boolean
      admin_role: string
      role: string
    }>("/auth/otp/verify", {
      email,
      code,
    }),
}

// ─── Self sign-up (public) ───
// A free plan's /pay link leads to /signup/:checkoutId when the plan
// takes self sign-ups. verify signs the visitor in and emails the key.
export interface SignupInfo {
  product_name: string
  plan_name: string
  license_type: string
  trial_days: number
  consent_text: string
}

export const signup = {
  info: (checkoutId: string) => get<SignupInfo>(`/signup/${encodeURIComponent(checkoutId)}`),
  send: (checkoutId: string, email: string) =>
    post<{ status: string }>(`/signup/${encodeURIComponent(checkoutId)}/send`, { email }),
  // consentText is the wording the form showed; the server records a
  // yes only against the wording it holds now.
  verify: (checkoutId: string, email: string, code: string, marketingConsent: boolean, consentText: string) =>
    post<{ status: "created" | "existing"; license_id: string; license_status?: string; license_usable?: boolean }>(
      `/signup/${encodeURIComponent(checkoutId)}/verify`,
      {
        email,
        code,
        marketing_consent: marketingConsent,
        consent_text: consentText,
      },
    ),
}

// ─── Checkout ───
export const checkout = {
  verify: (sessionId: string) =>
    get<{ status: string; email?: string; kind?: string }>(`/checkout/verify?session_id=${sessionId}`),
}

// ─── Invites (public, token-only) ───
// The plain invite token IS the email-ownership proof — no session
// required. Backend collapses bad/expired/already-accepted into one
// generic error so an attacker can't probe token validity; only a valid
// invitation with no seat free says so (SEAT_LIMIT).
export const invites = {
  // Looks the invitation up without accepting it.
  preview: (token: string) => post<{ email: string; product_name?: string }>("/invites/preview", { token }),
  accept: (token: string) =>
    post<{ user_id: string; email: string; license_id: string; product_name?: string; role: string }>(
      "/invites/accept",
      { token },
    ),
}

// ─── Portal ───
export const portal = {
  licenses: () => get<{ licenses: PortalLicense[]; renewals_enabled?: boolean }>("/portal/licenses"),
  listPlans: (productId: string) => get<{ plans: Plan[] }>(`/portal/plans?product_id=${productId}`),
  updateProfile: (data: { name: string }) =>
    put<{ id: string; email: string; name: string; avatar_url: string; role: string }>("/portal/profile", data),
  setPassword: (data: { current_password?: string; new_password: string }) =>
    put<{ status: string; password_set: boolean }>("/portal/password", data),
  recordUsage: (data: { license_key: string; feature: string; quantity?: number }) =>
    post<{ status?: string }>("/portal/usage", data),
  quotaStatus: (data: { license_key: string; feature: string }) =>
    post<{ used?: number; limit?: number; remaining?: number }>("/portal/usage/status", data),
  // Customer-facing team management for multi-seat plans. Session-
  // authed (cookie); the body's license_key only names the target
  // license — the cookie is the actual authentication.
  // Self-service device/activation management. Backend authorises the
  // license owner (every device) OR an accepted member (their own) — a
  // teammate who lost a laptop can free their own slot without a support ticket
  // (internal/handler/portal_activations.go). license_key is in the
  // path; the session cookie is the actual auth.
  listActivations: (licenseKey: string) =>
    get<{ activations: Activation[]; max: number }>(`/portal/licenses/${encodeURIComponent(licenseKey)}/activations`),
  removeActivation: (licenseKey: string, activationId: string) =>
    del<{ status: string }>(
      `/portal/licenses/${encodeURIComponent(licenseKey)}/activations/${encodeURIComponent(activationId)}`,
    ),
  listSeats: (licenseKey: string) => post<{ seats: Seat[] }>("/portal/seats", { license_key: licenseKey }),
  addSeat: (data: { license_key: string; email: string }) => post<Seat>("/portal/seats/add", data),
  removeSeat: (data: { license_key: string; seat_id: string }) =>
    post<{ status: string }>("/portal/seats/remove", data),
  // A change to the subscription's plan or seats: previewed, then made
  // from the preview's signed token (its target, the terms it started
  // from and its proration date).
  previewChange: (data: { license_id: string; price_id?: string; quantity?: number }) =>
    post<SubscriptionChangePreview>("/portal/subscription/preview", data),
  changeSubscription: (data: { license_id: string; preview_token: string }) =>
    post<SubscriptionChangeResult>("/portal/subscription/change", data),
  pendingChange: (data: { license_id: string }) =>
    post<{
      status: "none" | "pending_payment"
      hosted_invoice_url?: string
      expires_at?: string
      quantity?: number
      plan_name?: string
    }>("/portal/subscription/pending", data),
  cancelSubscription: (data: { license_id: string; immediate?: boolean }) =>
    post<{ status: string; immediate: boolean }>("/portal/subscription/cancel", data),
  getBillingPortal: (data: { license_id: string }) =>
    post<{ url: string }>("/portal/subscription/billing-portal", data),
  getInvoices: (licenseId: string) =>
    get<{ invoices: Invoice[] }>(`/portal/subscription/invoices?license_id=${licenseId}`),
  renewUpdates: (data: { license_id: string }) => post<{ url: string }>("/portal/updates/renew", data),
  // Moves a licence Stripe doesn't bill (a free plan's) to a paid plan
  // through checkout; the licence keeps its key.
  upgrade: (data: { license_id: string; plan_id: string }) => post<{ url: string }>("/portal/licenses/upgrade", data),
}

export interface SubscriptionTerms {
  plan_id: string
  plan_name: string
  price_id: string
  per_seat: boolean
  quantity: number
  seat_limit: number
  activation_limit: number
}

export interface SubscriptionChangePreview {
  current: SubscriptionTerms
  target: SubscriptionTerms
  // The change itself in the smallest currency unit: charged now when
  // positive, credited to the customer's balance when negative.
  total: number
  credit_balance: number
  due_now: number
  currency: string
  proration_date: number
  seats_in_use: number
  devices_in_use: number
  replaces_pending: boolean
  // A downgrade (it lowers a limit) applies now and is not prorated:
  // nothing is charged or credited today, and the next invoice, due at
  // next_invoice_at (unix seconds), bills next_invoice_total.
  downgrade: boolean
  next_invoice_total?: number
  next_invoice_at?: number
  preview_token: string
}

export interface SubscriptionChangeResult {
  status: "applied" | "pending_payment" | "processing"
  plan_id: string
  plan_name: string
  quantity: number
  hosted_invoice_url?: string
  expires_at?: string
  downgrade?: boolean
  keep?: boolean
}

// ─── Admin ───
// Every list endpoint answers with its rows under their own name and
// the same three numbers beside them. `limit` is what the server
// applied, not what was asked for — it clamps.
// Builds a list request's query string. Empty and undefined values
// are left out so a filter that is not set does not become one that
// matches the empty string.
function listQuery(params?: Record<string, string | number | undefined>) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== "" && v !== null) q.set(k, String(v))
  }
  return q.toString()
}

export type Paged<T> = T & { total: number; limit: number; offset: number }

// A device's use of its one trial of a product (one trial per device).
// license_id is null once that license was deleted.
export interface TrialClaim {
  id: string
  license_id: string | null
  created_at: string
  reset_at: string | null
  reset_by: string | null
}

export const admin = {
  stats: () => get<Stats>("/admin/stats"),

  listProducts: (params?: { search?: string; type?: string; limit?: number; offset?: number }) =>
    get<Paged<{ products: Product[] }>>(`/admin/products?${listQuery(params)}`),
  getProduct: (id: string) => get<Product>(`/admin/products/${id}`),
  createProduct: (data: {
    name: string
    slug: string
    type: string
    license_prefix?: string
    feed_license_required?: boolean
    download_url?: string
  }) => post<Product>("/admin/products", data),
  updateProduct: (id: string, data: Partial<Product>) => put<Product>(`/admin/products/${id}`, data),
  deleteProduct: (id: string) => del(`/admin/products/${id}`),
  listTrialClaims: (productId: string, params?: { identifier?: string; limit?: number; offset?: number }) =>
    get<Paged<{ claims: TrialClaim[] }>>(`/admin/products/${productId}/trial-claims?${listQuery(params)}`),
  resetTrialClaim: (productId: string, claimId: string) =>
    post<{ reset: boolean }>(`/admin/products/${productId}/trial-claims/${claimId}/reset`),

  listPlans: (params?: { product_id?: string; search?: string; limit?: number; offset?: number }) =>
    get<Paged<{ plans: Plan[] }>>(`/admin/plans?${listQuery(params)}`),
  getPlan: (id: string) => get<Plan>(`/admin/plans/${id}`),
  createPlan: (data: Partial<Plan>) => post<Plan>("/admin/plans", data),
  updatePlan: (id: string, data: Partial<Plan>) => put<Plan>(`/admin/plans/${id}`, data),
  // How many of the plan's licenses would hold more people than maxSeats.
  planSeatImpact: (id: string, maxSeats: number) =>
    get<{ max_seats: number; licenses_over: number }>(`/admin/plans/${id}/seat-impact?max_seats=${maxSeats}`),
  deletePlan: (id: string) => del(`/admin/plans/${id}`),

  createEntitlement: (data: { plan_id: string; feature: string; value_type: string; value: string }) =>
    post<Entitlement>("/admin/entitlements", data),
  updateEntitlement: (id: string, data: Partial<Entitlement>) => put<Entitlement>(`/admin/entitlements/${id}`, data),
  deleteEntitlement: (id: string) => del(`/admin/entitlements/${id}`),

  listLicenses: (params?: {
    product_id?: string
    status?: string
    search?: string
    external_customer_id?: string
    external_workspace_id?: string
    // Server-side ordering. The API refuses a column it does not
    // know rather than quietly serving a different order, so these
    // have to match its allowlist: created_at, valid_until, email,
    // status, product, plan.
    sort?: string
    order?: "asc" | "desc"
    offset?: number
    limit?: number
  }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.status) q.set("status", params.status)
    if (params?.search) q.set("search", params.search)
    if (params?.external_customer_id) q.set("external_customer_id", params.external_customer_id)
    if (params?.external_workspace_id) q.set("external_workspace_id", params.external_workspace_id)
    if (params?.sort) q.set("sort", params.sort)
    if (params?.order) q.set("order", params.order)
    if (params?.offset) q.set("offset", String(params.offset))
    if (params?.limit) q.set("limit", String(params.limit))
    return get<{
      licenses: License[]
      total: number
      limit: number
      offset: number
      license_key_hints: Record<string, string>
      license_key_prefixes: Record<string, string>
      license_cleanup: Record<string, LicenseCleanupAssessment>
    }>(`/admin/licenses?${q}`)
  },
  // The licence keeps its own shape; only the key is gone, replaced by
  // a last-four hint and the key's prefix.
  getLicense: (id: string) => get<AdminLicenseDetail>(`/admin/licenses/${id}`),
  // Only an empty email can be filled. Existing addresses are immutable
  // through this endpoint; a conflict answers EMAIL_ALREADY_SET.
  setLicenseEmail: (id: string, email: string) => patch<AdminLicenseDetail>(`/admin/licenses/${id}/email`, { email }),
  // The key is never in a list or detail payload — one explicit
  // request per key, audited server-side.
  revealLicenseKey: (id: string) => get<{ license_key: string }>(`/admin/licenses/${id}/key`),
  rotateLicenseKey: (id: string) =>
    post<{ license_key: string; devices_removed: number }>(`/admin/licenses/${id}/rotate-key`, {}),
  setLicenseKey: (id: string, licenseKey: string) =>
    put<{ license_key: string; devices_removed: number; changed: boolean }>(`/admin/licenses/${id}/key`, {
      license_key: licenseKey,
    }),
  // Re-queues the "here is your key" mail. The address is the one on
  // the licence; the server does not accept one from here.
  resendLicenseEmail: (id: string) =>
    post<{ queued: boolean; email: string }>(`/admin/licenses/${id}/resend-email`, {}),
  createLicense: (data: {
    product_id: string
    plan_id: string
    email?: string
    notes?: string
    external_customer_id?: string
    external_workspace_id?: string
    valid_until?: string
    key_mode?: "random" | "exact" | "template"
    key_value?: string
    key_template?: string
  }) => post<License>("/admin/licenses", data),
  createLicenseBatch: (data: LicenseBatchCreateRequest, idempotencyKey: string) =>
    post<LicenseBatchResult>("/admin/licenses/batch", data, { "Idempotency-Key": idempotencyKey }),
  // Empty valid_until clears the expiry (perpetual license).
  setLicenseValidUntil: (id: string, validUntil: string) =>
    post<License>(`/admin/licenses/${id}/valid-until`, { valid_until: validUntil }),
  // Empty updates_until means updates for life.
  setLicenseUpdatesUntil: (id: string, updatesUntil: string) =>
    post<License>(`/admin/licenses/${id}/updates-until`, { updates_until: updatesUntil }),
  revokeLicense: (id: string) => post(`/admin/licenses/${id}/revoke`),
  suspendLicense: (id: string) => post(`/admin/licenses/${id}/suspend`),
  reinstateLicense: (id: string) =>
    post<{ status: string; usable?: boolean; notice?: string }>(`/admin/licenses/${id}/reinstate`),
  refundLicense: (id: string) => post(`/admin/licenses/${id}/refund`),
  deleteLicense: (id: string, data?: { reason?: string; confirm_key?: string }) =>
    del<LicenseDeletionResult>(`/admin/licenses/${id}`, data),
  previewLicenseCleanup: (data: LicenseCleanupFilter) =>
    post<LicenseCleanupPreview>("/admin/licenses/cleanup/preview", data),
  cleanupLicenses: (data: LicenseCleanupBulkRequest) => post<LicenseCleanupBulkResult>("/admin/licenses/cleanup", data),

  deleteActivation: (id: string) => del(`/admin/activations/${id}`),

  listAPIKeys: (params?: { product_id?: string; search?: string; limit?: number; offset?: number }) =>
    get<Paged<{ api_keys: APIKey[] }>>(`/admin/api-keys?${listQuery(params)}`),
  createAPIKey: (data: { product_id?: string; name: string; scopes?: string[] }) =>
    post<APIKey & { key: string }>("/admin/api-keys", data),
  rotateAPIKey: (id: string) => post<APIKey & { key: string }>(`/admin/api-keys/${id}/rotate`, {}),
  deleteAPIKey: (id: string) => del(`/admin/api-keys/${id}`),

  listWebhooks: (params?: { product_id?: string; search?: string; limit?: number; offset?: number }) =>
    get<Paged<{ webhooks: WebhookConfig[] }>>(`/admin/webhooks?${listQuery(params)}`),
  createWebhook: (data: { product_id: string; url: string; events: string[] }) =>
    post<WebhookConfig & { secret: string }>("/admin/webhooks", data),
  updateWebhook: (id: string, data: Partial<WebhookConfig>) => put<WebhookConfig>(`/admin/webhooks/${id}`, data),
  deleteWebhook: (id: string) => del(`/admin/webhooks/${id}`),
  listWebhookDeliveries: (
    id: string,
    params?: { offset?: number; limit?: number; status?: string; event?: string },
  ) => {
    const q = new URLSearchParams()
    if (params?.offset) q.set("offset", String(params.offset))
    if (params?.limit) q.set("limit", String(params.limit))
    if (params?.status) q.set("status", params.status)
    if (params?.event) q.set("event", params.event)
    return get<{ deliveries: WebhookDeliveryLog[]; total: number }>(`/admin/webhooks/${id}/deliveries?${q}`)
  },
  resendWebhookDelivery: (webhookId: string, deliveryId: string) =>
    post<WebhookDeliveryLog>(`/admin/webhooks/${webhookId}/deliveries/${deliveryId}/resend`),
  testWebhook: (id: string) =>
    post<{ status: string; delivery_id: string; response_code: number; response_body: string }>(
      `/admin/webhooks/${id}/test`,
    ),

  getLicenseUsage: (id: string, params?: { feature?: string; offset?: number; limit?: number }) => {
    const q = new URLSearchParams()
    if (params?.feature) q.set("feature", params.feature)
    if (params?.offset) q.set("offset", String(params.offset))
    if (params?.limit) q.set("limit", String(params.limit))
    return get<{ events: UsageEvent[]; counters: UsageCounter[]; total: number }>(`/admin/licenses/${id}/usage?${q}`)
  },
  resetUsageCounter: (id: string, data: { feature: string; period?: string; period_key?: string }) =>
    post(`/admin/licenses/${id}/usage/reset`, data),

  getLicenseSeats: (id: string, params?: { limit?: number; offset?: number }) =>
    get<Paged<{ seats: AdminSeat[]; active_count: number }>>(`/admin/licenses/${id}/seats?${listQuery(params)}`),
  // A member's own key: revealed one at a time and audited, reissued, or
  // the seat removed (an invitation cancelled), as the owner would.
  revealMemberKey: (licenseId: string, seatId: string) =>
    get<{ license_key: string }>(`/admin/licenses/${licenseId}/seats/${seatId}/key`),
  rotateMemberKey: (licenseId: string, seatId: string) =>
    post<{ license_key: string; devices_removed: number }>(
      `/admin/licenses/${licenseId}/seats/${seatId}/rotate-key`,
      {},
    ),
  removeLicenseSeat: (licenseId: string, seatId: string) =>
    del<{ status: string }>(`/admin/licenses/${licenseId}/seats/${seatId}`),

  getLicenseDeviceSeats: (
    id: string,
    params?: { status?: DeviceSeatStatus | "all"; limit?: number; offset?: number },
  ) => {
    const q = new URLSearchParams()
    if (params?.status) q.set("status", params.status)
    if (params?.limit) q.set("limit", String(params.limit))
    if (params?.offset) q.set("offset", String(params.offset))
    return get<{
      device_seats: DeviceSeat[]
      summary: DeviceSeatSummary
      total: number
      limit: number
      offset: number
    }>(`/admin/licenses/${id}/device-seats?${q}`)
  },
  setDeviceSeatValidUntil: (licenseId: string, seatId: string, data: { valid_until: string; note?: string }) =>
    patch<DeviceSeat>(`/admin/licenses/${licenseId}/device-seats/${seatId}`, data),
  extendDeviceSeat: (licenseId: string, seatId: string, data: { minutes: number; note?: string }) =>
    post<DeviceSeat>(`/admin/licenses/${licenseId}/device-seats/${seatId}/extend`, data),
  revokeDeviceSeat: (licenseId: string, seatId: string, note?: string) =>
    post<DeviceSeat>(`/admin/licenses/${licenseId}/device-seats/${seatId}/revoke`, note ? { note } : {}),
  restoreDeviceSeat: (licenseId: string, seatId: string, note?: string) =>
    post<DeviceSeat>(`/admin/licenses/${licenseId}/device-seats/${seatId}/restore`, note ? { note } : {}),

  // IP policy and usage are admin-only. The customer portal intentionally
  // never receives allowlist contents or IP history.
  getLicenseIPPolicy: (id: string) => get<LicenseIPPolicy>(`/admin/licenses/${id}/ip-policy`),
  updateLicenseIPPolicy: (
    id: string,
    data: Partial<Pick<LicenseIPPolicy, "ip_whitelist_enabled" | "device_seat_ip_limit_enabled">>,
  ) => patch<LicenseIPPolicy>(`/admin/licenses/${id}/ip-policy`, data),
  addLicenseIPAllowlist: (id: string, data: { cidr: string; note?: string }) =>
    post<LicenseIPAllowlist>(`/admin/licenses/${id}/ip-allowlist`, data),
  deleteLicenseIPAllowlist: (id: string, entryId: string) => del<void>(`/admin/licenses/${id}/ip-allowlist/${entryId}`),
  getLicenseIPActivity: (id: string, params?: { ip?: string; limit?: number; offset?: number }) =>
    get<Paged<{ items: LicenseIPActivity[] }>>(`/admin/licenses/${id}/ip-activity?${listQuery(params)}`),
  listLicenseIPEvents: (
    id: string,
    params?: {
      ip?: string
      action?: LicenseIPAction
      outcome?: LicenseIPOutcome
      from?: string
      to?: string
      limit?: number
      offset?: number
    },
  ) => get<Paged<{ items: LicenseIPEvent[] }>>(`/admin/licenses/${id}/ip-events?${listQuery(params)}`),

  // ─── IP / device risk center (admin-only) ───
  // These endpoints never back the customer portal: scores, rule names,
  // internal evidence and cross-license IP history stay inside the admin
  // surface. A product-bound API key is still narrowed by the server.
  getRiskOverview: (params?: { product_id?: string }) => get<RiskOverview>(`/admin/risk/overview?${listQuery(params)}`),
  getRiskOperationsReport: (params?: { product_id?: string; from?: string; to?: string }) =>
    get<RiskOperationsReport>(`/admin/risk/reports/operations?${listQuery(params)}`),
  getRiskCatalog: () => get<RiskCatalog>("/admin/risk/catalog"),
  listRiskPolicyTemplates: () => get<{ templates: RiskPolicyTemplate[] }>("/admin/risk/policy-templates"),
  listRiskEvents: (params?: {
    product_id?: string
    status?: string
    severity?: string
    decision?: string
    rule_key?: string
    license_id?: string
    ip?: string
    device_ref?: string
    from?: string
    to?: string
    sort?: string
    order?: "asc" | "desc"
    limit?: number
    offset?: number
  }) => get<Paged<{ events: RiskEvent[] }>>(`/admin/risk/events?${listQuery(params)}`),
  getRiskEvent: (id: string) => get<RiskEvent>(`/admin/risk/events/${encodeURIComponent(id)}`),
  ackRiskEvent: (id: string, data?: { note?: string }) =>
    post<RiskEvent>(`/admin/risk/events/${encodeURIComponent(id)}/ack`, data || {}),
  resolveRiskEvent: (id: string, data: { reason: string; note?: string }) =>
    post<RiskEvent>(`/admin/risk/events/${encodeURIComponent(id)}/resolve`, data),
  dismissRiskEvent: (id: string, data: { reason: string; note?: string }) =>
    post<RiskEvent>(`/admin/risk/events/${encodeURIComponent(id)}/dismiss`, data),

  listRiskCases: (params?: {
    product_id?: string
    status?: string
    severity?: string
    subject_type?: string
    subject_id?: string
    sort?: string
    order?: "asc" | "desc"
    limit?: number
    offset?: number
  }) => get<Paged<{ cases: RiskCase[] }>>(`/admin/risk/cases?${listQuery(params)}`),
  createRiskCase: (data: {
    product_id?: string
    subject_type: RiskSubjectType
    subject_id: string
    title: string
    severity?: RiskSeverity
    summary?: string
    event_ids?: string[]
  }) => post<RiskCase>("/admin/risk/cases", data),
  getRiskCase: (id: string) => get<RiskCaseDetail>(`/admin/risk/cases/${encodeURIComponent(id)}`),
  updateRiskCase: (
    id: string,
    data: Partial<{
      title: string
      severity: RiskSeverity
      status: "open" | "investigating" | "closed"
      assignee_user_id: string
      summary: string
      resolution: string
    }>,
  ) => patch<RiskCase>(`/admin/risk/cases/${encodeURIComponent(id)}`, data),
  addRiskCaseNote: (id: string, body: string) =>
    post<RiskCaseNote>(`/admin/risk/cases/${encodeURIComponent(id)}/notes`, { body }),

  listRiskPolicies: (params?: {
    product_id?: string
    sort?: string
    order?: "asc" | "desc"
    limit?: number
    offset?: number
  }) =>
    get<Paged<{ policies: RiskPolicy[]; catalog?: RiskRuleDefinition[] }>>(`/admin/risk/policies?${listQuery(params)}`),
  getRiskPolicy: (id: string) => get<RiskPolicy>(`/admin/risk/policies/${encodeURIComponent(id)}`),
  createRiskPolicy: (data: RiskPolicyInput) => post<RiskPolicy>("/admin/risk/policies", data),
  createRiskPolicyFromTemplate: (data: RiskPolicyFromTemplateInput) =>
    post<RiskPolicy>("/admin/risk/policies/from-template", data),
  updateRiskPolicy: (id: string, data: Partial<RiskPolicyInput>) =>
    patch<RiskPolicy>(`/admin/risk/policies/${encodeURIComponent(id)}`, data),
  deleteRiskPolicy: (id: string) => del<void>(`/admin/risk/policies/${encodeURIComponent(id)}`),
  listRiskPolicyVersions: (id: string) =>
    get<{ policy_id: string; versions: RiskPolicyVersion[] }>(
      `/admin/risk/policies/${encodeURIComponent(id)}/versions`,
    ),
  simulateRiskPolicy: (data: {
    policy_id?: string
    mode?: RiskMode
    rules?: RiskRule[]
    scope_type?: string
    scope_id?: string
    license_id?: string
    product_id?: string
    plan_id?: string
    operation?: string
    ip_address?: string
    device_ref?: string
    client_version?: string
    metrics?: Record<string, unknown>
  }) => post<RiskSimulateResult>("/admin/risk/policies/simulate", data),

  listRiskNetworkLabels: (params?: { product_id?: string; limit?: number; offset?: number }) =>
    get<Paged<{ labels: RiskIPLabel[] }>>(`/admin/risk/network-labels?${listQuery(params)}`),
  createRiskNetworkLabel: (data: {
    scope_type: RiskScopeType
    scope_id: string
    label: "trusted_egress" | "shared_nat" | "watch"
    cidr: string
    note?: string
    expires_at?: string
  }) => post<RiskIPLabel>("/admin/risk/network-labels", data),
  updateRiskNetworkLabel: (
    id: string,
    data: Partial<{
      label: "trusted_egress" | "shared_nat" | "watch"
      cidr: string
      note: string
      expires_at: string
      clear_expires_at: boolean
    }>,
  ) => patch<RiskIPLabel>(`/admin/risk/network-labels/${encodeURIComponent(id)}`, data),
  deleteRiskNetworkLabel: (id: string) => del<void>(`/admin/risk/network-labels/${encodeURIComponent(id)}`),

  listRiskRestrictions: (params?: {
    product_id?: string
    status?: "all" | "active" | "expired" | "revoked"
    subject_type?: RiskSubjectType | ""
    subject_id?: string
    limit?: number
    offset?: number
  }) => get<Paged<{ restrictions: RiskRestriction[] }>>(`/admin/risk/restrictions?${listQuery(params)}`),
  createRiskIPAction: (ip: string, data: RiskRestrictionInput) =>
    post<RiskRestriction>(`/admin/risk/ips/${encodeURIComponent(ip)}/actions`, data),
  createRiskDeviceAction: (ref: string, data: RiskRestrictionInput & { product_id?: string }) =>
    post<RiskRestriction>(`/admin/risk/devices/${encodeURIComponent(ref)}/actions`, data),
  revokeRiskRestriction: (id: string, reason: string) =>
    del<RiskRestriction>(`/admin/risk/restrictions/${encodeURIComponent(id)}`, { reason }),

  listRiskGuardrails: (params?: { product_id?: string; plan_id?: string; license_id?: string }) =>
    get<RiskGuardrailList>(`/admin/risk/guardrails?${listQuery(params)}`),
  upsertRiskGuardrail: (data: RiskGuardrailInput) => put<RiskGuardrail>("/admin/risk/guardrails", data),
  deleteRiskGuardrail: (scopeType: RiskScopeType, scopeId: string) =>
    del<{ deleted: boolean }>(`/admin/risk/guardrails?${listQuery({ scope_type: scopeType, scope_id: scopeId })}`),
  listRiskEscalations: (params?: {
    product_id?: string
    subject_type?: "license" | "ip" | "device"
    subject_id?: string
    rule_key?: string
    operation?: string
    active_only?: "true" | "false"
    limit?: number
    offset?: number
  }) => get<Paged<{ escalations: RiskEscalationState[] }>>(`/admin/risk/escalations?${listQuery(params)}`),
  resetRiskEscalation: (data: RiskEscalationResetInput) =>
    post<{ reset: boolean; restriction_revoked: boolean }>("/admin/risk/escalations/reset", data),

  listDeviceTransferPolicies: (params?: { product_id?: string; plan_id?: string; license_id?: string }) =>
    get<DeviceTransferPolicyList>(`/admin/risk/device-transfer-policies?${listQuery(params)}`),
  upsertDeviceTransferPolicy: (data: DeviceTransferPolicyInput) =>
    put<DeviceTransferPolicy>("/admin/risk/device-transfer-policies", data),
  deleteDeviceTransferPolicy: (scopeType: RiskScopeType, scopeId: string) =>
    del<{ deleted: boolean }>(
      `/admin/risk/device-transfer-policies?${listQuery({ scope_type: scopeType, scope_id: scopeId })}`,
    ),
  listDeviceTransfers: (params?: {
    product_id?: string
    license_id?: string
    decision?: DeviceTransferDecision | ""
    limit?: number
    offset?: number
  }) => get<Paged<{ transfers: DeviceTransferEvent[] }>>(`/admin/risk/device-transfers?${listQuery(params)}`),

  listEmergencySwitches: (params?: {
    operation?: string
    active_only?: "true" | "false"
    limit?: number
    offset?: number
  }) =>
    get<Paged<{ switches: EmergencySwitch[]; operations: string[] }>>(
      `/admin/risk/emergency-switches?${listQuery(params)}`,
    ),
  activateEmergencySwitch: (data: { operation: string; reason: string; duration_minutes: number; confirm: true }) =>
    post<EmergencySwitch>("/admin/risk/emergency-switches", data),
  revokeEmergencySwitch: (id: string, reason: string) =>
    post<EmergencySwitch>(`/admin/risk/emergency-switches/${encodeURIComponent(id)}/revoke`, { reason }),

  getRiskIPProfile: (ip: string, productId?: string) =>
    get<RiskIPProfileDetail>(`/admin/risk/ips/${encodeURIComponent(ip)}?${listQuery({ product_id: productId })}`),
  getRiskDeviceProfile: (ref: string, productId: string) =>
    get<RiskDeviceProfileDetail>(
      `/admin/risk/devices/${encodeURIComponent(ref)}?${listQuery({ product_id: productId })}`,
    ),

  getLicenseRisk: (id: string) => get<LicenseRiskSummary>(`/admin/licenses/${encodeURIComponent(id)}/risk`),
  getLicenseRiskTimeline: (id: string, limit = 100) =>
    get<LicenseRiskTimeline>(`/admin/licenses/${encodeURIComponent(id)}/risk/timeline?limit=${limit}`),
  recheckLicenseRisk: (id: string) =>
    post<LicenseRiskState>(`/admin/licenses/${encodeURIComponent(id)}/risk/recheck`, {}),
  createLicenseRiskRestriction: (id: string, data: RiskRestrictionInput) =>
    post<RiskRestriction>(`/admin/licenses/${encodeURIComponent(id)}/risk/restrictions`, data),
  revokeLicenseRiskRestriction: (id: string, restrictionId: string, reason: string) =>
    del<RiskRestriction>(
      `/admin/licenses/${encodeURIComponent(id)}/risk/restrictions/${encodeURIComponent(restrictionId)}`,
      { reason },
    ),
  exportRiskEvents: (params?: {
    product_id?: string
    status?: string
    severity?: string
    decision?: string
    rule_key?: string
    license_id?: string
    ip?: string
    device_ref?: string
    from?: string
    to?: string
    format?: "csv" | "json"
  }) => {
    const format = params?.format || "csv"
    return downloadFile(`/admin/risk/export?${listQuery({ ...params, format })}`, `risk-events.${format}`)
  },

  getAnalytics: (params?: { product_id?: string; from?: string; to?: string; granularity?: string }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.from) q.set("from", params.from)
    if (params?.to) q.set("to", params.to)
    if (params?.granularity) q.set("granularity", params.granularity)
    return get<{ snapshots: AnalyticsSnapshot[] | AggregatedSnapshot[] }>(`/admin/analytics?${q}`)
  },

  getAnalyticsSummary: (params?: {
    product_id?: string
    plan_id?: string
    license_type?: string
    status?: string
    from?: string
    to?: string
  }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.plan_id) q.set("plan_id", params.plan_id)
    if (params?.license_type) q.set("license_type", params.license_type)
    if (params?.status) q.set("status", params.status)
    if (params?.from) q.set("from", params.from)
    if (params?.to) q.set("to", params.to)
    return get<AnalyticsSummary>(`/admin/analytics/summary?${q}`)
  },

  getAnalyticsBreakdown: (params: {
    product_id?: string
    plan_id?: string
    license_type?: string
    status?: string
    from?: string
    to?: string
    dimension: string
  }) => {
    const q = new URLSearchParams()
    if (params.product_id) q.set("product_id", params.product_id)
    if (params.plan_id) q.set("plan_id", params.plan_id)
    if (params.license_type) q.set("license_type", params.license_type)
    if (params.status) q.set("status", params.status)
    if (params.from) q.set("from", params.from)
    if (params.to) q.set("to", params.to)
    q.set("dimension", params.dimension)
    return get<{ items: BreakdownItem[] }>(`/admin/analytics/breakdown?${q}`)
  },

  getAnalyticsUsageTop: (params?: { product_id?: string; from?: string; to?: string; limit?: number }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.from) q.set("from", params.from)
    if (params?.to) q.set("to", params.to)
    if (params?.limit) q.set("limit", String(params.limit))
    return get<{ features: FeatureUsageItem[] }>(`/admin/analytics/usage-top?${q}`)
  },

  getAnalyticsActivationTrend: (params?: { product_id?: string; from?: string; to?: string }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.from) q.set("from", params.from)
    if (params?.to) q.set("to", params.to)
    return get<{ trend: TrendPoint[] }>(`/admin/analytics/activation-trend?${q}`)
  },

  // Cuts a licence loose from a Stripe subscription that is over, so
  // it can be managed locally again. Refused (409) while Stripe still
  // has the subscription.
  unlinkStripeSubscription: (id: string) => post<{ status: string }>(`/admin/licenses/${id}/stripe/unlink`, {}),
  changeLicensePlan: (id: string, data: { plan_id: string }) => post(`/admin/licenses/${id}/change-plan`, data),
  setLicenseQuantity: (id: string, quantity: number) => post<License>(`/admin/licenses/${id}/quantity`, { quantity }),

  // Addons
  listAddons: (params?: { product_id?: string; search?: string; limit?: number; offset?: number }) =>
    get<Paged<{ addons: Addon[] }>>(`/admin/addons?${listQuery(params)}`),
  createAddon: (data: Partial<Addon>) => post<Addon>("/admin/addons", data),
  updateAddon: (id: string, data: Partial<Addon>) => put<Addon>(`/admin/addons/${id}`, data),
  deleteAddon: (id: string) => del(`/admin/addons/${id}`),
  getLicenseAddons: (id: string, params?: { limit?: number; offset?: number }) =>
    get<Paged<{ addons: LicenseAddon[] }>>(`/admin/licenses/${id}/addons?${listQuery(params)}`),
  addLicenseAddon: (id: string, addonId: string) =>
    post<LicenseAddon>(`/admin/licenses/${id}/addons`, { addon_id: addonId }),
  removeLicenseAddon: (id: string, addonId: string) => del(`/admin/licenses/${id}/addons/${addonId}`),
  getFloatingSessions: (id: string, params?: { limit?: number; offset?: number }) =>
    get<Paged<{ sessions: FloatingSession[]; active: number }>>(`/admin/licenses/${id}/floating?${listQuery(params)}`),

  listAuditLogs: (params?: {
    entity?: string
    entity_id?: string
    product_id?: string
    ip?: string
    offset?: number
    limit?: number
  }) => {
    const q = new URLSearchParams()
    if (params?.entity) q.set("entity", params.entity)
    if (params?.entity_id) q.set("entity_id", params.entity_id)
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.ip) q.set("ip", params.ip)
    if (params?.offset) q.set("offset", String(params.offset))
    if (params?.limit) q.set("limit", String(params.limit))
    return get<{ audit_logs: AuditLog[]; total: number }>(`/admin/audit-logs?${q}`)
  },

  listUsers: (params?: { search?: string; offset?: number; limit?: number }) => {
    const q = new URLSearchParams()
    if (params?.search) q.set("search", params.search)
    if (params?.offset) q.set("offset", String(params.offset))
    if (params?.limit) q.set("limit", String(params.limit))
    return get<{ users: User[]; total: number }>(`/admin/users?${q}`)
  },

  // Team (admin management)
  listTeam: (params?: { limit?: number; offset?: number }) =>
    get<Paged<{ members: User[] }>>(`/admin/team?${listQuery(params)}`),
  inviteTeamMember: (data: { email: string; role?: string }) => post<User>("/admin/team", data),
  removeTeamMember: (id: string) => del(`/admin/team/${id}`),

  getAnalyticsInsights: (params?: { product_id?: string }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    return get<AnalyticsInsights>(`/admin/analytics/insights?${q}`)
  },

  getUserDetail: (id: string) =>
    get<
      UserDetail & {
        license_key_hints: Record<string, string>
        license_key_prefixes: Record<string, string>
        // By seat ID: a membership's own key.
        member_key_hints: Record<string, string>
        member_key_prefixes: Record<string, string>
      }
    >(`/admin/users/${id}`),

  // Settings
  getSettings: () =>
    get<{
      settings: Record<string, string>
      secrets_set?: Record<string, boolean>
      email?: { configured: boolean; provider: string; source: string; host: string; from: string }
    }>("/admin/settings"),
  updateSettings: (settings: Record<string, string>) => put<{ status: string }>("/admin/settings", { settings }),
  sendTestEmail: (to?: string) => post<{ status: string }>("/admin/settings/test-email", to ? { to } : {}),
  clearSecretSetting: (key: string) => del<{ status: string; key: string }>(`/admin/settings/secrets/${key}`),

  // Email Templates
  getEmailTemplates: () =>
    get<{
      templates: Record<
        string,
        {
          custom: string
          default: string
          subject_custom: string
          subject_default: string
          group: string
          variables: string[]
        }
      >
      order: string[]
    }>("/admin/email-templates"),

  // System
  getVersion: () => get<{ version: string; commit: string; build_date: string }>("/version"),
  checkUpdate: () =>
    get<{
      available: boolean
      latest_version: string
      current_version: string
      release_url?: string
      release_date?: string
      changelog?: string
      update_command?: string
      checked_at?: string
      // Set when GitHub could not be asked; nothing else is known then.
      error?: string
    }>("/admin/system/update-check"),

  // ─── Releases (industry-standard bundle model) ───
  listReleases: (params?: {
    product_id?: string
    channel?: string
    status?: string
    limit?: number
    offset?: number
  }) => {
    const q = new URLSearchParams()
    if (params?.product_id) q.set("product_id", params.product_id)
    if (params?.channel) q.set("channel", params.channel)
    if (params?.status) q.set("status", params.status)
    if (params?.limit) q.set("limit", String(params.limit))
    if (params?.offset) q.set("offset", String(params.offset))
    return get<{
      releases: Release[]
      total: number
      limit: number
      offset: number
      // Highest published version per product and channel, whatever the
      // filter and page.
      latest_published?: { product_id: string; channel: string; version: string }[]
    }>(`/admin/releases?${q}`)
  },
  getRelease: (id: string) => get<Release>(`/admin/releases/${id}`),
  createRelease: (data: {
    product_id: string
    version: string
    channel?: string
    name?: string
    release_notes?: string
  }) => post<Release>("/admin/releases", data),
  addArtifact: (
    releaseId: string,
    data: {
      platform: string
      content_type?: string
      expected_size?: number
      filename?: string
    },
  ) =>
    post<{ artifact: ReleaseArtifact; upload_url: string; expires_at: string }>(
      `/admin/releases/${releaseId}/artifacts`,
      data,
    ),
  finalizeArtifact: (releaseId: string, artifactId: string, data: { expected_sha256?: string }) =>
    post<ReleaseArtifact>(`/admin/releases/${releaseId}/artifacts/${artifactId}/finalize`, data),
  deleteArtifact: (releaseId: string, artifactId: string) =>
    del(`/admin/releases/${releaseId}/artifacts/${artifactId}`),
  publishRelease: (id: string) => post<Release>(`/admin/releases/${id}/actions/publish`),
  yankRelease: (id: string, reason: string) => post<Release>(`/admin/releases/${id}/actions/yank`, { reason }),
  unyankRelease: (id: string) => post<Release>(`/admin/releases/${id}/actions/unyank`),
  updateReleaseNotes: (id: string, data: { name?: string; release_notes?: string }) =>
    patch<Release>(`/admin/releases/${id}`, data),
  deleteRelease: (id: string) => del(`/admin/releases/${id}`),

  // ─── Release signing keys (per product) ───
  listSigningKeys: (productId: string) =>
    get<{ keys: ReleaseSigningKey[] }>(`/admin/products/${productId}/signing-keys`),
  generateSigningKey: (productId: string) => post<ReleaseSigningKey>(`/admin/products/${productId}/signing-key`),
  rotateSigningKey: (productId: string, note: string) =>
    post<ReleaseSigningKey>(`/admin/products/${productId}/signing-key/rotate`, { note }),
  deactivateSigningKey: (productId: string, note: string) =>
    request<{ status: string }>(`/admin/products/${productId}/signing-key`, {
      method: "DELETE",
      body: JSON.stringify({ note }),
    }),
  downloadPublicKey: (productId: string) =>
    downloadFile(`/admin/products/${productId}/signing-key/public.pem`, "public_key.pem"),
  tauriPublicKey: (productId: string) =>
    get<{ pubkey: string }>(`/admin/products/${productId}/signing-key/tauri-pubkey`),
}

// ─── Types ───

export interface User {
  id: string
  email: string
  name: string
  avatar_url?: string
  role: string // "owner" | "admin" | "user"
  admin_role?: string
  created_at: string
  updated_at: string
}

export interface Product {
  id: string
  name: string
  slug: string
  type: string
  license_prefix: string
  device_trial_enforcement?: boolean
  keyless_trials?: boolean
  has_trial_history?: boolean
  minimum_supported_version?: string
  minimum_supported_message?: string
  require_signing: boolean
  // Update feeds answer only with a license key (maintenance-period products).
  feed_license_required?: boolean
  feed_gated_at?: string
  /** Vendor's download page, used as {{.DownloadURL}} in emails. */
  download_url?: string
  created_at: string
}

export interface Plan {
  id: string
  product_id: string
  name: string
  slug: string
  checkout_id: string
  license_type: string
  billing_interval?: string
  max_activations: number
  license_model?: string
  floating_timeout?: number
  token_ttl_days?: number
  // Self sign-up (free plans only): visitors claim a licence from the
  // plan's /pay link by confirming their email.
  self_signup?: boolean
  signup_daily_cap?: number
  signup_consent_text?: string
  max_seats: number
  // Sold per seat (subscriptions only): the buyer picks a quantity in
  // [min_quantity, max_quantity]; max_activations is per seat.
  per_seat?: boolean
  min_quantity?: number
  max_quantity?: number
  trial_days: number
  // Trial plans only: the free plan a licence moves to when its trial
  // ends, instead of expiring. Absent = the trial expires.
  trial_fallback_plan_id?: string
  grace_days: number
  // Where a finite activation term starts: once for the whole licence, or
  // independently for each device seat on a shared key.
  activation_term_scope: ActivationTermScope
  // Perpetual plans only: a positive value starts a finite term on the
  // licence's first successful activation. 0 disables activation-based
  // expiry. Issued licences keep the term they were created with.
  activation_term_minutes: number
  // Whole-day representation kept for older API clients.
  activation_term_days: number
  stripe_price_id?: string
  // Maintenance period (perpetual plans): days of updates a purchase
  // includes (0 = for life) and the one-time renewal sold in the portal.
  updates_days?: number
  renewal_days?: number
  stripe_renewal_price_id?: string
  active: boolean
  sort_order: number
  created_at: string
  product?: Product
  entitlements?: Entitlement[]
}

export interface Entitlement {
  id: string
  plan_id: string
  feature: string
  value_type: string
  value: string
  quota_period?: string
  quota_unit?: string
}

export interface License {
  id: string
  product_id: string
  plan_id: string
  user_id?: string
  email: string
  // Present only where the server deliberately attaches it: the
  // customer portal (their own key) and the create-license response.
  // Admin list/detail carry a last-four hint instead — see PortalLicense.
  license_key?: string
  payment_provider?: string
  batch_id?: string
  // Set only for subscription-backed Stripe licenses. A one-time
  // purchase has no subscription, so nothing to change, cancel, or
  // update a payment method for.
  stripe_subscription_id?: string
  status: string
  // Frozen from the plan when the licence is issued.
  activation_term_scope: ActivationTermScope
  activation_term_minutes: number
  // Whole-day representation kept for older API clients.
  activation_term_days: number
  activated_at?: string
  valid_from: string
  valid_until?: string
  // End of a perpetual license's update period; absent = no separate limit.
  updates_until?: string
  canceled_at?: string
  suspended_at?: string
  org_name?: string
  notes?: string
  external_customer_id?: string
  external_workspace_id?: string
  // Set on a licence the customer claimed through self sign-up.
  signup_source?: string
  marketing_consent?: boolean
  marketing_consent_at?: string
  // Seats the licence is paid for; only a plan sold per seat turns it
  // into limits.
  quantity?: number
  // The limits the server enforces (people, devices or floating
  // sessions); 0 seats means no limit. Present when the plan is loaded.
  seat_limit?: number
  activation_limit?: number
  // A subscription change waits for payment until this moment.
  stripe_pending_update_expires_at?: string
  created_at: string
  updated_at: string
  product?: Product
  plan?: Plan
  // How many activations the licence has. Present on list rows, where
  // the activations themselves are not; the detail payload carries
  // both and they agree.
  activation_count?: number
  // Floating seats in use right now. A floating plan keeps occupancy
  // in its own table, so activation_count reads zero for one however
  // full it is; this is the number that answers "how full" there.
  active_session_count?: number
  // Device seats still occupying a device-scoped licence.
  device_seat_count?: number
  activations?: Activation[]
  seats?: Seat[]
  addons?: LicenseAddon[]
}

// The admin detail payload carries the licence plus the key hint and
// computed fields that the list/detail UI renders alongside it.
export interface AdminLicenseDetail extends License {
  license_key_hint: string
  license_key_prefix: string
  key_usable: boolean
  key_unusable_reason?: string
  cleanup: LicenseCleanupAssessment
}

export type ActivationTermScope = "license" | "device"
export type DeviceSeatStatus = "active" | "expired" | "revoked"

export interface DeviceSeat {
  id: string
  license_id: string
  seat_no: number
  device_ref: string
  identifier_type: string
  device_label?: string
  claim_ip?: string
  last_ip?: string
  last_seen_at?: string
  activation_term_minutes: number
  activated_at: string
  valid_until: string
  expiry_source: "automatic" | "manual"
  expiry_note?: string
  revoked_at?: string
  last_verified_at?: string
  created_at: string
  updated_at: string
  status: DeviceSeatStatus
  remaining_seconds: number
}

export interface DeviceSeatSummary {
  capacity: number
  consumed: number
  available: number
  active: number
  expired: number
  revoked: number
}

export interface LicenseIPAllowlist {
  id: string
  cidr: string
  note?: string
  created_by?: string
  created_at: string
  updated_at: string
}

export interface LicenseIPPolicy {
  ip_whitelist_enabled: boolean
  device_seat_ip_limit_enabled: boolean
  allowlist: LicenseIPAllowlist[]
  device_seat_ip_conflicts: number
  device_seats_missing_claim_ip: number
}

export type LicenseIPAction =
  | "activate"
  | "verify"
  | "deactivate"
  | "usage"
  | "usage_status"
  | "entitlement"
  | "floating_checkout"
  | "floating_heartbeat"
  | "floating_checkin"
  | "download"
  | "feed"

export type LicenseIPOutcome = "allowed" | "blocked" | "failed"

export interface LicenseIPActivity {
  ip_address: string
  first_seen_at: string
  last_seen_at: string
  use_count: number
  blocked_count: number
  last_action: LicenseIPAction | string
  last_outcome: LicenseIPOutcome | string
}

export interface LicenseIPEvent {
  id: string
  activation_id?: string
  device_seat_id?: string
  device_ref?: string
  action: LicenseIPAction | string
  outcome: LicenseIPOutcome | string
  reason_code?: string
  ip_address: string
  peer_ip?: string
  created_at: string
}

// ─── IP / device risk center ───

export type RiskMode = "observe" | "alert" | "enforce"
export type RiskSeverity = "info" | "low" | "medium" | "high" | "critical"
export type RiskState = "normal" | "watch" | "review" | "restricted"
export type RiskDecision = "observe" | "notify" | "throttle" | "require_review" | "block" | "restrict"
export type RiskScopeType = "system" | "product" | "plan" | "license"
export type RiskSubjectType = "license" | "ip" | "device" | "activation"
export type RiskRestrictionAction =
  | "throttle"
  | "require_review"
  | "block_activation"
  | "block_seat_claim"
  | "block_verify"
  | "block_download"
export type RiskRuleAction =
  | "observe"
  | "notify"
  | "throttle"
  | "require_review"
  | "block_activation"
  | "block_seat_claim"
  | "block_verify"
  | "block_download"
  | "create_event"

export interface RiskCondition {
  all?: RiskCondition[]
  any?: RiskCondition[]
  field?: string
  op?: string
  value?: unknown
}

export interface RiskEscalationTier {
  at: number
  actions: RiskRuleAction[]
  duration?: string
}

export interface RiskEscalation {
  enabled: boolean
  reset_after?: string
  tiers?: RiskEscalationTier[]
}

export interface RiskRule {
  rule_key: string
  enabled?: boolean
  subject?: string
  window?: string
  conditions: RiskCondition
  severity?: RiskSeverity
  score_delta?: number
  actions?: RiskRuleAction[]
  dedupe_window?: string
  cooldown?: string
  trusted_egress_exempt?: boolean
  escalation?: RiskEscalation
}

export interface RiskRuleDefinition {
  key: string
  category: string
  subject: string
  description: string
  fields: string[]
  severity: RiskSeverity
}

export interface RiskCatalog {
  rules: RiskRuleDefinition[]
  windows: string[]
  operators: string[]
  severities: RiskSeverity[]
  modes: RiskMode[]
  actions: RiskRuleAction[]
}

export interface RiskPolicyVersion {
  id: string
  policy_id: string
  version: number
  schema_version: number
  mode: RiskMode
  rules: RiskRule[]
  note: string
  checksum: string
  created_by?: string
  created_at: string
}

export interface RiskPolicy {
  id: string
  name: string
  description: string
  scope_type: RiskScopeType
  scope_id: string
  enabled: boolean
  priority: number
  active_version_id?: string
  created_by?: string
  created_at: string
  updated_at: string
  active_version?: RiskPolicyVersion
}

export interface RiskPolicyTemplate {
  id: string
  category: string
  name: string
  summary: string
  mode: RiskMode
  rules: RiskRule[]
}

export interface RiskPolicyFromTemplateInput {
  template_id: string
  name?: string
  description?: string
  scope_type: RiskScopeType
  scope_id?: string
  enabled?: boolean
  priority?: number
  note?: string
}

export interface RiskPolicyInput {
  name: string
  description?: string
  scope_type: RiskScopeType
  scope_id?: string
  enabled?: boolean
  priority?: number
  mode?: RiskMode
  rules?: RiskRule[]
  note?: string
}

export interface RiskEvent {
  id: string
  license_id?: string
  product_id?: string
  activation_id?: string
  device_seat_id?: string
  device_ref?: string
  ip_address?: string
  policy_id?: string
  policy_version_id?: string
  rule_key: string
  category: string
  severity: RiskSeverity
  status: "open" | "acknowledged" | "resolved" | "dismissed"
  decision: RiskDecision
  score_delta: number
  reason_code: string
  internal_reason?: string
  context: Record<string, unknown>
  dedupe_key: string
  occurrences: number
  first_seen_at: string
  last_seen_at: string
  acknowledged_by?: string
  acknowledged_at?: string
  resolved_by?: string
  resolved_at?: string
  resolution_note?: string
  created_at: string
  updated_at: string
  redacted?: boolean
}

export interface RiskSignal {
  id: string
  event_id?: string
  license_id?: string
  product_id?: string
  activation_id?: string
  device_seat_id?: string
  device_ref?: string
  ip_address?: string
  signal_type: string
  category: string
  value?: number
  severity: RiskSeverity
  score_delta: number
  context?: Record<string, unknown>
  dedupe_key?: string
  occurred_at: string
  expires_at?: string
  created_at: string
}

export interface RiskRestriction {
  id: string
  subject_type: RiskSubjectType
  subject_id: string
  action: RiskRestrictionAction
  reason: string
  source: string
  policy_id?: string
  policy_version_id?: string
  starts_at: string
  expires_at: string
  status: string
  created_by?: string
  revoked_by?: string
  revoked_at?: string
  revoked_reason?: string
  created_at: string
  updated_at: string
}

export interface RiskRestrictionInput {
  subject_type?: RiskSubjectType
  subject_id?: string
  product_id?: string
  action: RiskRestrictionAction
  reason: string
  expires_at?: string
  duration_seconds?: number
}

export interface RiskGuardrail {
  scope_type: RiskScopeType
  scope_id: string
  protect_inactive: boolean
  new_license_protection_minutes: number
  max_auto_duration_minutes: number
  allow_manual_override: boolean
  updated_by?: string
  created_at: string
  updated_at: string
}

export interface RiskGuardrailInput {
  scope_type: RiskScopeType
  scope_id: string
  protect_inactive: boolean
  new_license_protection_minutes: number
  max_auto_duration_minutes: number
  allow_manual_override: boolean
}

export interface RiskGuardrailList {
  guardrails: RiskGuardrail[]
  effective: RiskGuardrail
  defaults: RiskGuardrail
  scopes: RiskScopeType[]
}

export type DeviceTransferAction = "deny" | "review"
export type DeviceTransferDecision = "allowed" | "denied" | "review_required"

export interface DeviceTransferPolicy {
  scope_type: RiskScopeType
  scope_id: string
  allow_transfer: boolean
  cooldown_seconds: number
  quota_limit: number
  quota_window_minutes: number
  over_limit_action: DeviceTransferAction
  updated_by?: string
  created_at: string
  updated_at: string
}

export interface DeviceTransferPolicyInput {
  scope_type: RiskScopeType
  scope_id: string
  allow_transfer: boolean
  cooldown_seconds: number
  quota_limit: number
  quota_window_minutes: number
  over_limit_action: DeviceTransferAction
}

export interface DeviceTransferPolicyList {
  policies: DeviceTransferPolicy[]
  effective: DeviceTransferPolicy
  defaults: DeviceTransferPolicy
  scopes: RiskScopeType[]
}

export interface DeviceTransferEvent {
  id: string
  license_id: string
  product_id: string
  device_ref?: string
  ip_address?: string
  decision: DeviceTransferDecision
  reason_code?: string
  policy_scope_type?: RiskScopeType
  policy_scope_id?: string
  created_at: string
}

export interface RiskEscalationState {
  subject_type: "license" | "ip" | "device"
  subject_id: string
  rule_key: string
  operation: string
  policy_id?: string
  policy_version_id?: string
  tier: number
  violation_count: number
  window_started_at: string
  last_triggered_at: string
  reset_at: string
  last_decision: RiskDecision
  last_action: string
  active_restriction_id?: string
  active_until?: string
  updated_at: string
}

export interface RiskEscalationResetInput {
  subject_type: "license" | "ip" | "device"
  subject_id: string
  rule_key: string
  operation: string
  reason: string
  revoke_restriction: boolean
}

export interface EmergencySwitch {
  id: string
  operation: string
  reason: string
  starts_at: string
  expires_at: string
  created_by?: string
  revoked_by?: string
  revoked_at?: string
  revoked_reason?: string
  created_at: string
  updated_at: string
  status: "scheduled" | "active" | "expired" | "revoked"
}

export interface RiskEscalationSummary {
  active_states: number
  transitions_24h: number
  guardrail_downgrades_24h: number
  guardrail_downgrade_rate: number
  auto_restrictions_24h: number
  active_auto_restrictions: number
  revoked_auto_restrictions: number
  closed_events_7d: number
  dismissed_events_7d: number
  dismissal_rate: number
}

export interface RiskCase {
  id: string
  product_id?: string
  subject_type: RiskSubjectType
  subject_id: string
  title: string
  severity: RiskSeverity
  status: "open" | "investigating" | "closed"
  assignee_user_id?: string
  summary: string
  resolution: string
  opened_at: string
  updated_at: string
  closed_at?: string
  event_count?: number
}

export interface RiskCaseNote {
  id: string
  case_id: string
  author_id?: string
  body: string
  created_at: string
}

export interface RiskCaseDetail {
  case: RiskCase
  events: RiskEvent[]
  notes: RiskCaseNote[]
}

export interface LicenseRiskState {
  license_id: string
  risk_score: number
  risk_state: RiskState
  open_events: number
  open_cases: number
  last_risk_at?: string
  score_updated_at: string
}

export interface LicenseRiskSummary {
  state: LicenseRiskState
  restrictions: RiskRestriction[]
  restriction_total: number
  events: RiskEvent[]
  event_total: number
}

export interface LicenseRiskTimeline {
  events: RiskEvent[]
  signals: RiskSignal[]
  restrictions: RiskRestriction[]
}

export interface RiskIPProfile {
  ip_address: string
  first_seen_at: string
  last_seen_at: string
  license_count: number
  device_count: number
  request_count: number
  blocked_count: number
  risk_score: number
  risk_state: RiskState
  asn?: string
  organization?: string
  country_code?: string
  region?: string
  is_hosting: boolean
  is_proxy: boolean
  is_vpn: boolean
  is_tor: boolean
  is_shared_network: boolean
  is_trusted_egress: boolean
  classification_source?: string
  enriched_at?: string
  enrichment_expires_at?: string
  note?: string
  updated_at: string
}

export interface RiskDeviceProfile {
  product_id: string
  device_ref: string
  first_seen_at: string
  last_seen_at: string
  first_ip?: string
  last_ip?: string
  license_count: number
  seat_count: number
  risk_score: number
  risk_state: RiskState
  metadata?: Record<string, unknown>
  updated_at: string
}

export interface RiskIPLicense {
  license_id: string
  status: string
  product_name?: string
  plan_name?: string
  first_seen_at: string
  last_seen_at: string
  use_count: number
  blocked_count: number
}

export interface RiskDeviceLicense {
  license_id: string
  status: string
  product_name?: string
  plan_name?: string
  first_seen_at: string
  last_seen_at: string
}

export interface RiskIPProfileDetail {
  profile: RiskIPProfile
  licenses: RiskIPLicense[]
  events: RiskEvent[]
  restrictions: RiskRestriction[]
  signals: RiskSignal[]
}

export interface RiskDeviceProfileDetail {
  profile: RiskDeviceProfile
  licenses: RiskDeviceLicense[]
  ips: RiskIPProfile[]
  events: RiskEvent[]
  restrictions: RiskRestriction[]
  signals: RiskSignal[]
}

export interface RiskIPLabel {
  id: string
  scope_type: RiskScopeType
  scope_id: string
  label: "trusted_egress" | "shared_nat" | "watch"
  cidr: string
  note: string
  expires_at?: string
  created_by?: string
  created_at: string
  updated_at: string
}

export interface RiskTrendPoint {
  date: string
  total: number
  high: number
}

export interface RiskTopLicense {
  license_id: string
  status: string
  product_name?: string
  plan_name?: string
  risk_score: number
  risk_state: RiskState
  open_events: number
  last_risk_at?: string
}

export interface RiskTopRule {
  rule_key: string
  count: number
}

export interface RiskOverview {
  high_risk_licenses: number
  open_events: number
  open_cases: number
  active_restrictions: number
  blocked_24h: number
  throttled_24h: number
  trend: RiskTrendPoint[]
  top_licenses: RiskTopLicense[]
  top_ips: RiskIPProfile[]
  top_rules: RiskTopRule[]
  recent_events: RiskEvent[]
  escalation_summary?: RiskEscalationSummary
}

export interface RiskOperationsSummary {
  escalation_transitions: number
  escalation_guardrail_downgrades: number
  escalation_guardrail_downgrade_rate: number
  auto_restrictions_created: number
  auto_restrictions_expired: number
  auto_restrictions_revoked: number
  auto_restrictions_active: number
  auto_restrictions_recovered: number
  auto_restriction_recovery_rate: number
  events_created: number
  events_open: number
  events_acknowledged: number
  events_resolved: number
  events_dismissed: number
  events_triaged: number
  events_closed: number
  event_triage_rate: number
  event_dismissal_rate: number
  cases_opened: number
  cases_assigned: number
  cases_open: number
  cases_investigating: number
  cases_closed: number
  case_assignment_rate: number
  case_closure_rate: number
}

export interface RiskTierDistribution {
  tier: number
  transitions: number
  guardrail_downgrades: number
}

export interface RiskOperationsReport {
  range: { from: string; to: string }
  summary: RiskOperationsSummary
  tiers: RiskTierDistribution[]
}

export interface RiskRuleMatch {
  rule: {
    rule: RiskRule
    mode: RiskMode
    policy_id: string
    policy_version_id: string
    policy_name: string
    scope_type: RiskScopeType
    scope_id: string
    scope_rank: number
    priority: number
  }
  decision: RiskDecision
  actions: string[]
  score_delta: number
  reason: string
}

export interface RiskSimulateResult {
  evaluation: {
    matches: RiskRuleMatch[]
    decision: RiskDecision
    actions: string[]
    score_delta: number
    reason: string
  }
  effective_rules: Array<{
    rule: RiskRule
    mode: RiskMode
    policy_id: string
    policy_version_id: string
    policy_name: string
    scope_type: RiskScopeType
    scope_id: string
    scope_rank: number
    priority: number
  }>
  metrics: Record<string, Record<string, unknown>>
  is_trusted_egress: boolean
  is_shared_network: boolean
}

export interface LicenseBatchCreateRequest {
  product_id: string
  plan_id: string
  count: number
  key_mode: "random" | "exact" | "template"
  key_value?: string
  key_template?: string
  email_mode: "none" | "random"
  email_domain?: string
  notes?: string
  external_customer_id?: string
  external_workspace_id?: string
  valid_until?: string
  send_email: false
}

export interface LicenseBatchItem extends License {
  license_key: string
}

export interface LicenseBatchResult {
  batch_id: string
  requested_count: number
  created_count: number
  missing_count: number
  licenses: LicenseBatchItem[]
}

export type LicenseCleanupReason =
  | "still_active"
  | "suspended"
  | "payment_record"
  | "subscription_record"
  | "invalid_status"
  | "not_found"
  | "out_of_scope"

export interface LicenseCleanupAssessment {
  deletable: boolean
  reason?: LicenseCleanupReason
}

export type LicenseCleanupType = "revoked" | "expired" | "canceled" | "stale_expired"
export type LicenseCleanupActivationState = "activated" | "unactivated"

export interface LicenseCleanupFilter {
  product_id: string
  plan_id?: string
  batch_id?: string
  notes?: string
  created_from?: string
  created_to?: string
  invalidated_from?: string
  invalidated_to?: string
  types?: LicenseCleanupType[]
  activation_state?: LicenseCleanupActivationState
  min_device_seats?: number
  max_device_seats?: number
  limit?: number
  offset?: number
}

export interface LicenseCleanupPreviewItem {
  id: string
  product_id: string
  product_name: string
  plan_id: string
  plan_name: string
  batch_id?: string
  email: string
  status: string
  cleanup_type: LicenseCleanupType
  valid_until?: string
  invalidated_at?: string
  created_at: string
  notes?: string
  activation_count: number
  device_seat_count: number
  active_session_count: number
  deletable: boolean
  reason?: LicenseCleanupReason
  license_key_prefix?: string
  license_key_hint?: string
  license_key_masked: string
}

export interface LicenseCleanupPreview {
  items: LicenseCleanupPreviewItem[]
  total: number
  eligible: number
  protected: number
  released_device_seats: number
  by_status: Record<string, number>
  by_type: Partial<Record<LicenseCleanupType, number>>
  by_reason: Partial<Record<LicenseCleanupReason, number>>
  selection_token: string
  limit: number
  offset: number
}

export interface LicenseCleanupBulkRequest extends LicenseCleanupFilter {
  selection_mode: "selected" | "all"
  license_ids?: string[]
  selection_token: string
  confirm_count: number
  reason?: string
}

export interface LicenseCleanupBulkSkippedItem {
  license_id: string
  reason: LicenseCleanupReason
}

export interface LicenseCleanupBulkResult {
  batch_operation_id: string
  requested_count: number
  deleted_count: number
  skipped_count: number
  released_device_seats: number
  deleted_license_ids: string[]
  skipped_items: LicenseCleanupBulkSkippedItem[]
  completed_at: string
}

export interface LicenseDeletionResult {
  license_id: string
  product_id: string
  plan_id: string
  batch_id?: string
  email: string
  status_before: string
  valid_until?: string
  created_at: string
  activation_count: number
  released_device_seats: number
  license_key_prefix?: string
  license_key_hint?: string
  license_key_masked: string
  deleted_at: string
}

// The portal always receives the key: it is the customer's own
// credential and also names the license in the activation and seat
// endpoints. Admin payloads never carry it.
export interface PortalLicense extends License {
  license_key: string
  // The owner can upgrade it to a paid plan now, keeping the key.
  upgradable?: boolean
  // For a member: their seat is paused (over the seat limit).
  key_paused?: boolean
  // Its subscription ends at the period end rather than renews (owner only).
  cancel_scheduled?: boolean
  // What the license grants: the plan's features with its addons applied.
  features?: Entitlement[]
}

export interface Activation {
  id: string
  license_id: string
  identifier: string
  identifier_type: string
  label?: string
  ip_address?: string
  last_verified: string
  created_at: string
  // The member whose own key activated the device; absent for the
  // owner's key.
  seat_id?: string
  member_email?: string
}

export interface APIKey {
  id: string
  product_id: string
  name: string
  prefix: string
  scopes: string[]
  last_used?: string
  last_used_ip?: string
  created_at: string
  product?: Product
}

export interface AuditLog {
  id: string
  entity: string
  entity_id: string
  action: string
  actor_id?: string
  actor_type?: string
  changes?: Record<string, unknown>
  ip_address?: string
  created_at: string
}

export interface Stats {
  total_licenses: number
  active_licenses: number
  total_activations: number
  total_products: number
  total_seats: number
  total_usage_events: number
  total_webhooks: number
  by_status: Record<string, number>
  recent_licenses: License[]
}

export interface Seat {
  id: string
  license_id: string
  email: string
  role: string
  user_id?: string
  invited_at: string
  invite_expires_at?: string
  // Over the licence's seat limit: joined after the places ran out, so
  // their own key may not be used until a place is free.
  paused?: boolean
  accepted_at?: string
  removed_at?: string
  created_at: string
}

// A seat as the admin's seat list gives it: the member's own key by its
// prefix and last four characters, absent until they have one.
export interface AdminSeat extends Seat {
  key_prefix?: string
  key_hint?: string
  device_count: number
}

export interface UsageEvent {
  id: string
  license_id: string
  feature: string
  quantity: number
  metadata?: Record<string, unknown>
  ip_address?: string
  recorded_at: string
}

export interface UsageCounter {
  id: string
  license_id: string
  feature: string
  period: string
  period_key: string
  used: number
  updated_at: string
}

export interface WebhookConfig {
  id: string
  product_id: string
  url: string
  events: string[]
  active: boolean
  created_at: string
  updated_at: string
  product?: Product
}

export interface WebhookDeliveryLog {
  id: string
  webhook_id: string
  event: string
  payload?: Record<string, unknown>
  response_code?: number
  response_body?: string
  status: string
  attempts: number
  created_at: string
  delivered_at?: string
}

export interface AnalyticsSnapshot {
  id: string
  date: string
  product_id: string
  total_licenses: number
  active_licenses: number
  new_licenses: number
  churned: number
  total_activations: number
  total_seats: number
  total_usage: number
}

export interface AnalyticsSummary {
  total_licenses: number
  active_licenses: number
  trialing_licenses: number
  expired_licenses: number
  canceled_licenses: number
  suspended_licenses: number
  revoked_licenses: number
  past_due_licenses: number
  total_activations: number
  total_seats: number
  avg_activations_per_license: number
}

export interface BreakdownItem {
  key: string
  label: string
  count: number
}

export interface FeatureUsageItem {
  feature: string
  total_usage: number
  unique_users: number
}

export interface TrendPoint {
  date: string
  count: number
}

export interface AggregatedSnapshot {
  period: string
  total_licenses: number
  active_licenses: number
  new_licenses: number
  churned: number
  total_activations: number
  total_seats: number
  total_usage: number
}

export interface FloatingSession {
  id: string
  license_id: string
  identifier: string
  label?: string
  ip_address?: string
  checked_out: string
  expires_at: string
  heartbeat: string
}

export interface Addon {
  id: string
  product_id: string
  name: string
  slug: string
  description?: string
  feature: string
  value_type: string
  value: string
  quota_period?: string
  quota_unit?: string
  active: boolean
  sort_order: number
  created_at: string
  product?: Product
}

export interface LicenseAddon {
  id: string
  license_id: string
  addon_id: string
  enabled: boolean
  created_at: string
  addon?: Addon
}

export interface MeteredBilling {
  id: string
  license_id: string
  feature: string
  quantity: number
  period_key: string
  synced: boolean
  created_at: string
}

export interface Subscription {
  id: string
  license_id: string
  user_id?: string
  plan_id: string
  status: string
  payment_provider?: string
  external_id?: string
  current_period_start?: string
  current_period_end?: string
  cancel_at_period_end: boolean
  canceled_at?: string
  trial_start?: string
  trial_end?: string
  metadata?: Record<string, unknown>
  created_at: string
  updated_at: string
  license?: License
  plan?: Plan
}

export interface GrowthMetrics {
  net_growth_rate: number
  trial_conversion: number
  avg_license_age_days: number
  median_license_age_days: number
  total_trials: number
  converted_trials: number
  new_last_30d: number
  churned_last_30d: number
}

export interface RetentionData {
  period: string
  start_count: number
  end_count: number
  retention_pct: number
  churn_pct: number
}

export interface LicenseAgeDistribution {
  bucket: string
  count: number
}

export interface RecentActivity {
  id: string
  entity: string
  entity_id: string
  action: string
  actor_type: string
  created_at: string
}

export interface TopUser {
  email: string
  user_id: string
  license_count: number
  active_count: number
  total_usage: number
  activation_count: number
}

export interface AnalyticsInsights {
  growth: GrowthMetrics
  age_distribution: LicenseAgeDistribution[]
  top_users: TopUser[]
  retention: RetentionData[]
  recent_activity: RecentActivity[]
}

export interface Invoice {
  id: string
  number: string
  status: string
  amount_due: number
  amount_paid: number
  // What the invoice billed, after discounts and tax. Not what was paid:
  // amount_paid is 0 for one settled outside Stripe or from the balance.
  total: number
  currency: string
  created: number
  period_start: number
  period_end: number
  invoice_pdf: string
  hosted_url: string
}

export interface UserDetail {
  user: User
  licenses: License[]
  // Seats the customer holds on other people's licences, each with it.
  memberships: (Seat & { license?: License })[]
  subscriptions: Subscription[]
  total_usage: number
  active_seats: number
  activations: number
  recent_audit_logs: AuditLog[]
}

// Release: a logical version event for a product. Contains many platform
// artifacts. Lifecycle status is on the release; yank affects all artifacts.
export interface Release {
  id: string
  product_id: string
  version: string
  channel: "stable" | "beta" | "alpha" | "dev"
  name: string
  release_notes: string
  status: "draft" | "published" | "yanked"
  yanked_reason?: string
  published_at?: string
  yanked_at?: string
  created_at: string
  updated_at: string
  product?: Product
  artifacts?: ReleaseArtifact[]
}

// ReleaseArtifact: per-platform binary inside a Release.
export interface ReleaseArtifact {
  id: string
  release_id: string
  platform: string
  /** Name the file had when uploaded; empty for older artifacts. */
  filename?: string
  file_key: string
  file_size: number
  sha256: string
  ed25519_sig: string
  content_type: string
  signing_key_id?: string
  created_at: string
  updated_at: string
}

export interface ReleaseSigningKey {
  id: string
  product_id: string
  public_key: string
  active: boolean
  note?: string
  created_at: string
  rotated_at?: string
}

export const RELEASE_PLATFORMS = [
  "darwin-arm64",
  "darwin-x64",
  "windows-arm64",
  "windows-x64",
  "linux-arm64",
  "linux-x64",
  "linux-armhf",
] as const

export const RELEASE_CHANNELS = ["stable", "beta", "alpha", "dev"] as const
