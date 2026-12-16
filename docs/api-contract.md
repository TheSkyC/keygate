# API contract

The rules an SDK can build on. Deliberately small: only what holds
across endpoints and is covered by a test. Anything specific to one
endpoint belongs in `openapi.yaml` or in the response itself, not here.

## The envelope

Every response under `/api/` is the same shape, success or failure,
apart from the raw-body routes listed below.

```json
{ "success": true,  "data": { ... } }
{ "success": false, "error": { "code": "LICENSE_NOT_FOUND", "message": "...", "details": {} } }
```

- `data` and `error` are mutually exclusive; exactly one is present.
- `error.code` is `SCREAMING_SNAKE_CASE`, and **a given code always
  arrives with the same HTTP status**, so a client can branch on the
  code and decide retries from the status. Enforced by
  `TestErrorCodeMapsToExactlyOneStatus`.
- `error.details` is optional and carried by only a few codes, for
  example `ACTIVATION_LIMIT`:
  `{"code":"ACTIVATION_LIMIT","message":"...","details":{"current":1,"max":1}}`.
  Treat it as absent unless a code documents it.
- `204 No Content` is the only success with no body.
- An unmatched path or a wrong method answers with the same envelope
  (`404 NOT_FOUND`), so a decoder needs one path, not a second one for
  "the URL was wrong".

### Raw-body routes

These are read by something that is not our SDK, so their bodies are
whatever that consumer requires. They are the only exceptions above.

| Route | Body |
|---|---|
| `GET /releases/:slug/feed.xml` | RSS/Sparkle XML |
| `GET /releases/:slug/feed.json` | a Velopack asset feed, `{"Assets": [...]}` |
| `GET /releases/:slug/velopack/[:platform/]:file` | the same feed at the URL Velopack builds, or a `302` to a package |
| `GET /releases/:slug/upgrade.json` | a bare Tauri manifest, or `204` when there is no update |
| `GET /admin/products/:id/signing-key/public.pem` | the PEM itself (`?format=raw` default, `?format=spki` for a standard SubjectPublicKeyInfo block) |
| `GET /admin/licenses/export` | a CSV file, or a bare JSON array with `format=json`, as an attachment |
| `GET /admin/risk/export` | a CSV file, or a bare JSON array with `format=json`, as an attachment |
| `POST /webhook/stripe` | `{"received": …}`, for Stripe; **errors are not the envelope either** |
| `GET /pay/:checkout_id` | a 302 to Stripe, plain text on error; outside `/api/` |

The read routes still answer *errors* with the envelope: ask
`feed.xml` for a product that does not exist and you get `404
NOT_FOUND` as JSON. So check the status first and decode the route's
own format only on success. The two write routes do not.

## Naming and types

- `snake_case` throughout.
- A field ending in `_at` is an RFC3339 timestamp. It carries its UTC
  offset, which is not always `Z`: parse the offset rather than assume
  UTC.
- A chart bucket (`date`, `period`) is a plain `YYYY-MM-DD` date, not a
  timestamp. Do not hand both to the same parser.
- An empty collection is `[]`, never `null`.

## Pagination

```
GET /api/v1/admin/licenses?limit=50&offset=0

{ "success": true, "data": {
    "licenses": [ ... ],   // named after the resource, not a fixed "items"
    "total": 1234,         // rows matching the filter, not rows in this page
    "limit": 50,           // the limit actually applied
    "offset": 0
} }
```

**Lists are paginated, and the default is 50.** A client that reads the
collection and assumes it received everything will silently see only
the first page. This changed: these lists used to return every row.

- The cap is 200, and asking for more is **clamped, not refused**: ask
  for 1000 and you get 200, with `limit: 200` in the response. Compute
  page counts from the response, never from the request.
- `limit < 1`, a negative `offset`, or anything unparseable reads as
  "not asked for" and takes the default. `limit=0` does not mean
  "everything".
- Every paginated list orders by a unique tiebreaker (`, id`) and sorts
  `NULL` last, so tied rows cannot repeat or vanish across pages.

Paginated resource keys: `addons`, `api_keys`, `audit_logs`, `cases`,
`deliveries`, `events`, `labels`, `licenses`, `members`, `plans`,
`policies`, `products`, `releases`, `restrictions`, `seats`,
`sessions`, `users`, `webhooks`. The license IP endpoints
(`/admin/licenses/{id}/ip-activity` and `/ip-events`) use `items`, as
shown in `openapi.yaml`.

Some endpoints answer with a bounded collection and no paging at all:
`/portal/licenses`, `/products/:slug/plans`, `/admin/system/migrations`
and the `/admin/analytics*` and `/admin/stats` aggregates. Do not wrap
those in a paging loop; it would spin on the same page.

### Sorting

Only `GET /admin/licenses` reads `?sort=` and `?order=`. Columns are an
allowlist: an unknown one is `400 INVALID_SORT` and the message lists
what is accepted, and `order` takes `asc` or `desc` else `400
INVALID_ORDER`.

Every other list has a fixed order and **ignores `sort` and `order`
silently**. Do not write one sorting helper and point it at every list.

For `GET /admin/licenses?sort=email`, comparison is case-insensitive
and an empty email (`""`) is treated as absent: it sorts **last** for
both `asc` and `desc`, matching the list UI.

## License email

A license does not require an email address. Email is contact and
customer-portal ownership information, not part of the license identity.

- Storage and payloads: `licenses.email` remains `NOT NULL`; no email is
  stored as the empty string `""`, never `NULL`. API responses keep the
  `email` field and return `""`.
- Creation: `POST /admin/licenses` accepts an omitted `email` (also
  `null`, `""`, or whitespace) and stores `""`; a non-empty address is
  trimmed and must be valid. `POST /admin/licenses/batch` uses
  `email_mode: none` (all empty,
  `email_domain` forbidden) or `email_mode: random` (valid
  `email_domain` required, generated `kg-*@domain` placeholders). Omitting
  `email_mode` infers `random` when a domain is present and `none`
  otherwise for compatibility.
- Without email: activation, verification, SDK calls, usage, IP policy,
  device seats, downloads and webhooks continue to work. Webhooks keep
  the `email` field with value `""`. Delivery and automatic notification
  mail is skipped and no `email_queue` row with an empty `to_addr` is
  written. Portal ownership cannot match a signed-in customer because
  customer accounts always have a non-empty email.
- Backfill: `PATCH /admin/licenses/{id}/email` fills only an empty email.
  The request requires a non-empty valid bare address, success returns
  the refreshed admin license detail and writes an `email_filled` audit
  entry, and it does not send mail automatically. `POST
  /admin/licenses/{id}/resend-email` is the separate explicit send path.
  An existing email cannot be changed or cleared here and answers `409
  EMAIL_ALREADY_SET`.

## Authentication

- `/license/*` and the public feeds need no API key: the `license_key`
  in the body is the credential.
- `/admin/*` takes `Authorization: Bearer kg_live_…` or a session
  cookie. A key's scopes decide which routes it reaches: `admin` all
  of `/admin/*`, `licenses:write` the license routes, `releases:write`
  the release routes, and the risk center scopes `risk:read`,
  `risk:evidence:read`, `risk:write`, `risk:policy:write`,
  `risk:signal:write` and `risk:export`. A route
  outside a key's scopes answers `403 INSUFFICIENT_SCOPE`. Any
  non-`admin` scoped key may be bound to one product: it gets `403
  PRODUCT_SCOPE_MISMATCH` when reaching for another product's
  resources or naming another `product_id`, and its lists and exports
  narrow to that product. A product-bound key cannot create a global
  IP restriction or a system-scope risk policy. An `admin` key cannot
  be bound.
- `/portal/*` is a customer session.
  `/portal/licenses/:license_key/activations` carries the key in the path;
  the server redacts that segment before logging and an SDK's own
  logging should too.

## License IP policy and audit

IP policy, IP activity, and the new per-activation recent-IP fields are
administrator-only features. They are not exposed through the customer
portal, and their contents never appear in public SDK responses. The
pre-existing activation `ip_address` field remains in portal payloads
for compatibility.

### IP allowlist

- Each license has an `ip_whitelist_enabled` switch, off by default. The
  allowlist is IPv4/IPv6 addresses and CIDRs only; there is no blacklist.
  Single addresses are normalized to `/32` or `/128`.
- While enabled, the allowlist applies to public SDK calls that use a
  license: activate, verify, entitlements, usage, usage status, floating
  checkout, floating heartbeat, license-gated downloads, and license-key
  update feeds.
- `POST /license/deactivate` and `POST /license/floating/checkin` are
  exempt so a customer can always release a device or session. Admin
  routes, portal routes, and public catalogue metadata are also exempt.
- Enabling the allowlist with no entries is `400 IP_ALLOWLIST_EMPTY`.
  Deleting the last entry while the allowlist is enabled is also
  `400 IP_ALLOWLIST_EMPTY`; disable the allowlist first.
- A request from a non-matching IP answers `403 IP_NOT_ALLOWED`. If the
  allowlist is enabled but no usable effective client IP is available,
  the request fails closed with `403 IP_UNAVAILABLE`.
- Public errors never include the allowlist or the matching CIDR.

### One device seat per IP

- Each license has a `device_seat_ip_limit_enabled` switch, off by
  default. It applies to device-scoped licenses.
- When creating a **new** device seat, if the license already has a
  non-revoked seat whose `claim_ip` matches the current effective client
  IP, the request answers `409 DEVICE_SEAT_IP_LIMIT`.
- Repeat activations and verifications of an existing seat are not
  checked against `claim_ip`. Revoked seats stop occupying their IP.
  Expired but non-revoked seats keep occupying it. Restoring a revoked
  seat rechecks the IP under the same per-license lock.
- Enabling the switch does not retroactively revoke historical seats.
  Historical duplicate IP groups and non-revoked seats missing a claim
  IP are reported in the admin policy response.

### IP usage audit

- The server records the trusted-proxy-aware effective client IP from
  `TRUSTED_PROXIES` and keeps the direct peer address separately where
  available. IP usage does not replace rate limiting or brute-force
  protection.
- Per-license, per-IP `use_count`, `blocked_count`, first/last seen, and
  last action/outcome are kept for the lifetime of the license.
- Detail events are append-only and sampled: repeated polling on a known
  IP writes at most one detail row per 24 hours, while first-seen IPs,
  IP changes, lifecycle actions, policy blocks, and explicit policy
  decisions write immediately. Detail events are retained for 90 days.
- Admin IP endpoints support `from` (inclusive) and `to` (exclusive),
  RFC3339 or `YYYY-MM-DD`, plus IP, action, and outcome filters.
- `GET /admin/audit-logs` also accepts an exact `ip` filter. Policy and
  allowlist changes write `ip_policy_updated`, `ip_allowlist_added`, and
  `ip_allowlist_removed` entries.
- IP event rows do not contain a full license key, signing token, full
  device fingerprint, or allowlist contents. IP history is not sent in
  webhooks by default. Customer portal payloads omit `last_ip` and
  `last_seen_at`; the legacy activation `ip_address` field stays for
  compatibility.

| Code | Status | Meaning |
|---|---|---|
| `IP_NOT_ALLOWED` | 403 | Effective client IP is not in the license allowlist |
| `IP_UNAVAILABLE` | 403 | Allowlist is enabled but no usable effective client IP is available |
| `DEVICE_SEAT_IP_LIMIT` | 409 | Current IP already claims a non-revoked device seat on the license |
| `IP_ALLOWLIST_EMPTY` | 400 | Enable or last-entry deletion would leave an enabled allowlist empty |
| `IP_ALLOWLIST_INVALID_CIDR` | 400 | Admin allowlist entry is not a valid IPv4/IPv6 address or CIDR |
| `IP_ALLOWLIST_CONFLICT` | 409 | Admin allowlist entry already exists after normalization |
| `INVALID_IP` | 400 | An IP filter is not a valid IPv4/IPv6 address |

## IP / device risk center

The risk center is an **administrator-only** layer over the existing
license IP audit, CIDR allowlist, device-seat single-IP switch and
license lifecycle. Risk scores, rules, events, evidence, IP and device
profiles, cases and investigation notes never appear in the customer
portal or public SDK responses. The routes are under `/admin/risk/*`
and `/admin/licenses/{id}/risk*`; see `openapi.yaml` for the exact scope
each route requires.

### Visibility and product isolation

- Admin sessions expose `is_system_admin` and `admin_role`. `owner` and
  `admin` resolve to `system_admin`; delegated roles are `risk_viewer`,
  `risk_analyst`, `risk_operator` and `risk_policy_admin`. Role changes
  take effect on the next request without waiting for the JWT to expire.
- `risk_viewer` gets overview and redacted events only. `risk_analyst`
  adds raw evidence and event/case triage. `risk_operator` adds
  time-bounded restrictions and escalation resets. `risk_policy_admin`
  adds policy, guardrail, network-label and device-transfer policy
  writes without raw-evidence or disposition authority. Export and
  emergency switches remain system-admin only.
- All risk reads and writes require an admin session or an API key with
  a matching `risk:*` scope. `risk:read` covers overview, redacted
  events, rules, guardrail reads, device-transfer policy reads and
  network-label reads; `risk:evidence:read` covers raw IP/device
  evidence, cases, profiles, restrictions, escalations, transfer history
  and license risk views; `risk:write` covers triage, cases,
  restrictions, escalation resets and license recheck;
  `risk:policy:write` covers policy, network-label, guardrail and
  device-transfer policy writes or reads where the route accepts it;
  `risk:signal:write` covers customer-backend signal ingestion;
  `risk:export` covers raw event exports. Emergency switches are always
  `admin` only.
- Callers without raw-evidence access receive redacted event payloads
  (`redacted: true`, empty evidence fields and `context: {}`) and cannot
  filter by `ip`, `device_ref` or `license_id`. Product binding still
  narrows every read and write and returns `403 PRODUCT_SCOPE_MISMATCH`
  across products.
- A product-bound key is narrowed to its product on every risk read and
  write. Listing and export silently narrow to the bound product; a
  request naming another product's resource or `product_id` answers
  `403 PRODUCT_SCOPE_MISMATCH`.
- A product-bound key cannot create a global IP restriction or a
  system-scope policy. Such a request also answers `403
  PRODUCT_SCOPE_MISMATCH`; it cannot be used to affect every product.

### Dynamic evaluation and hard controls

- Policies are immutable, versioned rule sets with `observe`, `alert`
  or `enforce` mode. The default mode is `observe`: matching rules
  create explainable events without changing the request. `alert`
  notifies without blocking, and `enforce` applies only allowlisted
  actions valid for the current operation (`throttle`,
  `require_review`, `block_activation`, `block_seat_claim`,
  `block_verify`, `block_download`).
- Rules use typed, bounded conditions over an allowlisted catalog of
  metrics and network context. SQL, scripts, regular expressions and
  arbitrary expressions are rejected. A policy version is immutable
  and carries a checksum; metadata-only edits do not create a version,
  while changes to `mode`, `rules` or `note` do.
- `GET /admin/risk/policy-templates` lists static scenario presets for
  verification failures, activation bursts, new-license multipoint use,
  device-transfer bursts, shared NAT compatibility, geo changes and
  client version drift. `POST /admin/risk/policies/from-template` creates
  an ordinary versioned policy from one and always starts in `observe`
  mode; the template ID is audited, and the policy can then be previewed,
  simulated or edited like any other. Templates do not add a parallel
  rule system or auto-enable enforcement.
- The dynamic risk engine **fails open** if its policy cache, rule
  compilation, metric query or restriction lookup fails. This does not
  weaken the existing hard controls: an enabled CIDR allowlist still
  fails closed (`IP_UNAVAILABLE` when no usable IP is available,
  `IP_NOT_ALLOWED` on a miss), and the per-license device-seat single-IP
  check remains transactional and exact.
- Local IP enrichment is optional and never calls an external service.
  `RISK_ENRICHMENT_PROVIDER=mmdb` loads one `.mmdb` file or the `.mmdb`
  files in `RISK_GEOLITE2_DB_PATH` (for example City plus ASN). The
  background worker writes country, region, ASN, organization and local
  network flags to the IP profile; its source is recorded as
  `mmdb:<sha256>`. Missing databases, unreadable records and addresses
  without a record leave fields empty and fail open. `country_code`, `asn`,
  `organization`, `region` and the shared/trusted network flags are
  available to `network.geo_context` and `license.geo_change`; neither is
  a hard geo-block or a replacement for the CIDR allowlist.
- Clients may send an optional `X-Keygate-Client-Version` header on
  `/trial/start` and the risk-evaluated `/license/*` calls (`activate`,
  `verify`, `entitlements`, `usage`, `usage/status`, `floating/checkout`,
  `floating/heartbeat`, `download`). A valid plain or `v`-prefixed
  semantic version is normalized; missing or invalid values are ignored
  and never block a request. The rules `client.outdated_version` and
  `client.unsupported_version` expose advisory metrics such as
  `client_version_known`, `client_below_supported` and `client_outdated`.
  This signal does not replace the product's `minimum_supported_version`
  gate or the release feed; all matching actions still follow the
  policy's `observe` / `alert` / `enforce` mode.
- `POST /license/deactivate` and `POST /license/floating/checkin` are
  exempt from dynamic restrictions so the risk engine cannot trap a
  customer's cleanup path. Device activation releases are still subject
  to the explicit device-transfer policy below. Admin, customer portal,
  public catalogue and public release-feed metadata are also outside the
  dynamic engine.
- The risk center never changes `licenses.status`. It does not
  automatically suspend, revoke or permanently ban a license. Manual
  restrictions are time-bounded (1 minute to 90 days), require a
  reason, can be revoked with an audited reason, and allow only one
  active restriction per subject and action.
- A derived license risk score is in `0..100`, with states `normal`
  (`0..29`), `watch` (`30..59`), `review` (`60..79`) and `restricted`
  (`80..100`). It is separate from the license lifecycle status and
  consideration of resolved or dismissed events follows the event
  rules below.

### Guardrails, ladders and emergency pauses

- A guardrail is an inheriting policy scoped `system -> product -> plan
  -> license`; the narrowest row replaces the broader row and the safe
  built-in default remains when no row exists. `protect_inactive`
  prevents new blocking restrictions for expired, revoked or suspended
  licences. `new_license_protection_minutes` downgrades automatic
  blocking during early activation, `max_auto_duration_minutes` caps
  automatic restrictions, and `allow_manual_override` permits an
  audited, reason-bearing manual override. Dynamic guardrail failures
  fail open and never change `licenses.status`.
- Progressive escalation buckets are isolated by `(subject, rule,
  operation)`. Each hit advances or refreshes the tier inside the
  policy's reset period; inactivity clears the bucket. Results can
  return `Retry-After` and `details.retry_after` for throttled responses.
  `POST /admin/risk/escalations/reset` requires a reason, is audited and
  can optionally revoke the automatic restriction created by the bucket.
  Resetting never changes licence lifecycle state.
- Emergency switches are a separate system-admin-only control plane for
  one allowlisted operation domain (`activate`, `verify`, `seat_claim`,
  `usage`, `entitlement`, `floating_checkout`, `floating_heartbeat`,
  `download`, `feed` or `signup`). A switch requires a reason,
  `confirm: true` and a 1-1440 minute expiry; at most one active switch
  exists per operation. While active, the matching public route returns
  `503 SERVICE_PAUSED` with `Retry-After` and `details.retry_after`.
  Before the first successful snapshot load the plane stays open; refresh
  failures keep the previous snapshot.

### Device-transfer policies

- Device-transfer policies are explicit commercial/lifecycle controls
  scoped `system -> product -> plan -> license`. The narrowest configured
  row replaces broader rows; absent rows default to allowing transfers
  with no cooldown or quota. Every policy write and delete is audited.
- The policy applies only to `identifier_type=device` releases through
  `POST /license/deactivate`; user identifiers keep the legacy behaviour.
  The store serializes each licence's release evaluation in one
  transaction. A denied or review-required attempt records the event and
  leaves the activation intact. An allowed attempt deletes the activation
  in the same transaction and makes subsequent online verification fail
  immediately. Offline signed tokens remain bounded by their existing TTL.
- `allow_transfer=false` answers `403 DEVICE_TRANSFER_DISABLED`. A
  positive `cooldown_seconds` is measured from the last allowed transfer
  and answers `429 DEVICE_TRANSFER_COOLDOWN` with `Retry-After`. The
  optional quota counts allowed transfers in a rolling
  `quota_window_minutes`; exhaustion answers `429 DEVICE_TRANSFER_LIMIT`
  when `over_limit_action=deny`, or `403 DEVICE_TRANSFER_REVIEW_REQUIRED`
  when it is `review`. All refusals keep the activation active.
- Every attempt is written to the admin-only `device_transfer_events`
  journal with the normalised IP, the non-reversible device reference,
  effective policy scope and decision. The journal drives the
  `seat.transfer_burst`, `ip.seat_transfer_burst`,
  `license.device_churn` and `device.multi_license_transfer` risk rules
  when those rules are referenced. Transfers never modify licence expiry,
  licence status or billing entitlement, and the existing per-licence
  single-IP seat limit keeps its fail-closed transaction semantics.

### Operational reports

- `GET /admin/risk/reports/operations` returns aggregate-only metrics for
  a UTC range and optional `product_id`. It requires `risk:read`; a
  product-bound API key is narrowed to its product and cannot request
  another one. The response contains no raw IP, device reference, license
  identifier, rule evidence or case note.
- `from` and `to` accept RFC3339 timestamps or `YYYY-MM-DD` dates. A
  date-only `to` includes the whole selected UTC day; an RFC3339 `to` is
  exclusive. The default range is the previous 30 days and the maximum is
  366 days.
- Event and case outcomes are cohorts opened in the selected range, with
  their current status. Event triage coverage is acknowledged, resolved
  or dismissed divided by created events. Closed-event dismissal is
  dismissed divided by resolved plus dismissed; it is an **outcome proxy,
  not a false-positive rate**. Automatic-restriction recovery is expired
  or revoked divided by automatic (`source=rule`) restrictions created in
  the range. Case assignment and closure rates use cases opened in the
  range.
- Ladder tiers count recorded transitions by `to_tier`: first trigger,
  tier changes and guardrail downgrades. They do not claim every repeated
  rule hit; the deduplicated event and decision tables remain the source
  for those details.

### Online invalidation and offline-token boundary

- Device-seat revoke/restore, activation deletion, license key rotation and
  active risk restrictions are read from shared PostgreSQL on the next
  online check. The matching online operation fails immediately on any
  instance serving that request: a revoked seat, deleted activation or
  rotated-out key answers `LICENSE_NOT_FOUND`, while a matching active
  restriction returns its documented `403` or `429` risk error. Restriction
  actions only affect their documented operations (`block_activation`,
  `block_seat_claim`, `block_verify` and `block_download`); deactivate and
  floating check-in remain exempt.
- Risk policies, guardrails, IP labels and emergency switches are held in
  per-process snapshots. A local write invalidates the local risk snapshot,
  while other instances refresh on their configured interval (risk
  snapshots default to 5 seconds, emergency switches to 2 seconds) and keep
  the previous snapshot if refresh fails. Cross-instance propagation is
  therefore **eventually consistent**, not a strongly real-time guarantee.
- A signed offline token verifies locally and cannot be recalled by the
  server before its signed `exp`. Short TTLs and deadline clamping are the
  server-side control; online checks remain the only way to enforce an
  activation, seat or restriction change immediately.

### Events, cases and restrictions

- Risk events are deduplicated by rule, target and dedupe window. They
  move from `open` to `acknowledged` and then `resolved` or `dismissed`.
  Resolve and dismiss require a reason; dismissed and resolved events
  stop contributing to the derived risk score. An invalid transition
  answers `409 RISK_EVENT_STATE`.
- Investigation cases group related events and move through `open`,
  `investigating` and `closed`. Closing a case requires a non-empty
  resolution. Case notes and case updates are admin-only and audited.
- Restrictions are separate from license lifecycle state. They have a
  start time, expiry, action, subject (`license`, `ip`, `device` or
  `activation`), source and status (`active`, `expired`, `revoked`). A
  duplicate active subject/action answers `409
  RISK_RESTRICTION_CONFLICT`; revoking an inactive one answers `409
  RISK_RESTRICTION_INACTIVE`.

### Privacy, exports and webhooks

- Raw IPs and device references are admin-only. Device profiles use the
  existing non-reversible device reference, never a raw hardware serial
  or fingerprint.
- `GET /admin/risk/export` is a raw-body attachment with
  `Cache-Control: no-store`, in CSV (default) or bare JSON array
  (`format=json`), capped at 10,000 events. It contains admin-visible
  event fields including raw IP and device reference, but never License
  Keys, signing tokens, passwords, full email addresses, internal
  context or internal reason text. Each export is audited.
- `risk.event.created` webhooks include a truncated `ip_hash` by default
  and include the raw IP only when the operator explicitly sets
  `RISK_RAW_IP_IN_WEBHOOKS=true`. The workflow webhooks
  (`risk.event.acknowledged`, `risk.event.resolved`, `risk.case.opened`,
  `risk.case.closed`, `risk.restriction.applied`,
  `risk.restriction.revoked` and `risk.policy.updated`) never include
  raw IPs, email addresses, credentials, License Keys, subject
  identifiers, free-form reasons, notes, titles, summaries or
  resolutions. Global records with no product do not dispatch
  product-scoped webhooks.
- Risk scores, public decision thresholds and internal reasons are never
  disclosed in an SDK-facing error. Public SDK calls only receive the
  generic code and status documented above.

### Custom signals

`POST /admin/risk/signals` is the customer-backend ingestion endpoint
and requires `risk:signal:write` and an `Idempotency-Key` header:

- `signal_type` must be a `custom.*` key matching the bounded custom
  identifier grammar and at most 64 characters.
- `subject_type` is `license`, `ip` or `device`; a license subject may
  be identified by id, an IP subject must be a normalized IPv4/IPv6
  address, and a device subject is `product_id:device_ref` or a device
  reference plus `product_id`. Product-bound keys cannot name another
  product.
- `value` is optional and finite, within `[-1e9, 1e9]`; `severity`
  defaults to `medium` and takes `info`, `low`, `medium`, `high` or
  `critical`.
- `observed_at` is optional, defaults to now, may be at most 5 minutes
  in the future and no older than 30 days.
- `context` defaults to at most 4096 bytes (`RISK_MAX_CONTEXT_BYTES`),
  has bounded depth and collection size, and rejects keys or values that
  look like License Keys, passwords, tokens, secrets, API keys,
  authorization data or email addresses.

### Risk error codes

| Code | Status | Meaning |
|---|---|---|
| `RISK_THROTTLED` | 429 | A dynamic policy throttled the request; `Retry-After` and `details.retry_after` give the wait in seconds |
| `RISK_GUARDRAIL_BLOCKED` | 409 | A guardrail rejected a new restriction until an explicit audited override is supplied |
| `RISK_GUARDRAIL_NOT_FOUND` | 404 | Guardrail override does not exist |
| `RISK_ESCALATION_NOT_FOUND` | 404 | Escalation bucket does not exist |
| `RISK_REPORT_INVALID_RANGE` | 400 | Report `from` is not before `to` |
| `RISK_REPORT_RANGE_TOO_LARGE` | 400 | Report range exceeds 366 days |
| `EMERGENCY_SWITCH_ACTIVE` | 409 | The operation already has an active emergency pause |
| `EMERGENCY_SWITCH_NOT_FOUND` | 404 | Emergency pause does not exist |
| `EMERGENCY_SWITCH_INACTIVE` | 409 | Emergency pause was already revoked |
| `EMERGENCY_OPERATION_INVALID` | 400 | Operation is not in the emergency allowlist |
| `SERVICE_PAUSED` | 503 | The requested operation is explicitly paused; `Retry-After` and `details.retry_after` give the wait |
| `DEVICE_TRANSFER_DISABLED` | 403 | The effective device-transfer policy disallows this release |
| `DEVICE_TRANSFER_REVIEW_REQUIRED` | 403 | The transfer quota is exhausted and requires administrator review |
| `DEVICE_TRANSFER_BLOCKED` | 403 | A device-transfer policy refused the release without a more specific code |
| `DEVICE_TRANSFER_COOLDOWN` | 429 | The device-transfer cooldown is active; `Retry-After` gives the wait |
| `DEVICE_TRANSFER_LIMIT` | 429 | The device-transfer quota window is exhausted; `Retry-After` gives the wait |
| `DEVICE_TRANSFER_POLICY_NOT_FOUND` | 404 | Device-transfer policy does not exist |
| `LICENSE_RESTRICTED` | 403 | An active block/restrict decision or temporary restriction applies to the operation |
| `LICENSE_UNDER_REVIEW` | 403 | An active review requirement applies to activation or seat claiming |
| `PRODUCT_SCOPE_MISMATCH` | 403 | A product-bound key named another product or tried to create a global/system-scope control |
| `RISK_POLICY_NOT_FOUND` | 404 | Risk policy does not exist |
| `RISK_POLICY_TEMPLATE_NOT_FOUND` | 404 | Risk policy template does not exist |
| `RISK_EVENT_NOT_FOUND` | 404 | Risk event does not exist in the caller's scope |
| `RISK_EVENT_STATE` | 409 | Risk event cannot make the requested transition |
| `RISK_CASE_NOT_FOUND` | 404 | Risk case does not exist in the caller's scope |
| `RISK_LABEL_NOT_FOUND` | 404 | Network label does not exist |
| `RISK_LABEL_CONFLICT` | 409 | A normalized network label already exists |
| `RISK_RESTRICTION_NOT_FOUND` | 404 | Risk restriction does not exist in the caller's scope |
| `RISK_RESTRICTION_INACTIVE` | 409 | Risk restriction is already expired or revoked |
| `RISK_RESTRICTION_CONFLICT` | 409 | An active restriction for the same subject and action already exists |
| `RISK_IP_NOT_FOUND` | 404 | No risk/IP profile exists for the requested IP and product scope |
| `INVALID_RISK_RULE` | 400 | Rule key, condition, operator, field, action or value is outside the allowlisted vocabulary |
| `INVALID_RISK_SCOPE` | 400 | Policy or label scope is invalid or its target does not exist |
| `INVALID_RISK_SIGNAL` | 400 | Custom signal type, subject, value, timestamp, severity or context is invalid |
| `INVALID_IP` | 400 | An IP address or CIDR is not a valid normalized IPv4/IPv6 value |
| `IDEMPOTENCY_KEY_REQUIRED` | 400 | A custom risk signal omitted the required `Idempotency-Key` header |

## Idempotency

The public SDK endpoints and the idempotent risk-center POST routes
accept an `Idempotency-Key` header:

```
POST /license/activate
POST /license/usage
POST /license/floating/checkout
POST /admin/risk/events/{id}/ack
POST /admin/risk/events/{id}/resolve
POST /admin/risk/events/{id}/dismiss
POST /admin/risk/cases
POST /admin/risk/cases/{id}/notes
POST /admin/risk/ips/{ip}/actions
POST /admin/risk/devices/{ref}/actions
POST /admin/risk/policies
POST /admin/risk/policies/from-template
POST /admin/risk/policies/simulate
POST /admin/risk/escalations/reset
POST /admin/risk/network-labels
POST /admin/risk/signals
POST /admin/licenses/{id}/risk/recheck
POST /admin/licenses/{id}/risk/restrictions
```

The header is optional on the three public SDK routes and on the
risk-center routes **except** `POST /admin/risk/signals`, where it is
required (`400 IDEMPOTENCY_KEY_REQUIRED` when omitted). A replay
returns the first response and carries `Idempotent-Replayed: true`.
Keys live 24h. The middleware answers before the handler runs:

| Code | Status |
|---|---|
| `INVALID_IDEMPOTENCY_KEY` | 400 |
| `IDEMPOTENCY_KEY_REQUIRED` | 400 |
| `BODY_TOO_LARGE` | 413 (over 256 KiB) |
| `IDEMPOTENCY_KEY_CONFLICT` | 422 (same key, different body) |
| `IDEMPOTENCY_IN_FLIGHT` | 409 (`Retry-After: 1`) |

Keys are stored per endpoint, not per caller: use random keys. 4xx
answers are replayed too, including a `429 LOCKED_OUT` on the request
that tripped the lockout; retry that with a new key once it has passed.

The other `POST /license/*` routes are idempotent by nature and ignore
the header.

## Retrying

Decide from the status, not the code:

- **429** back off. `QUOTA_EXCEEDED` is the exception: a spent usage
  quota does not refill by waiting.
- **502 / 503** back off, except `*_NOT_CONFIGURED` and `*_DISABLED`,
  which mean the feature is off for this install and will answer the
  same way forever.
- **500** `INTERNAL_ERROR`, always the same opaque message; the detail
  goes to the server log. Worth one retry.
- **4xx otherwise** the request is the problem; retrying it unchanged
  will not help.
