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

Paginated resource keys: `addons`, `api_keys`, `audit_logs`,
`deliveries`, `events`, `licenses`, `members`, `plans`, `products`,
`releases`, `seats`, `sessions`, `users`, `webhooks`. The license IP
endpoints (`/admin/licenses/{id}/ip-activity` and `/ip-events`) use
`items`, as shown in `openapi.yaml`.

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
  the release routes; a route outside them is `403
  INSUFFICIENT_SCOPE`. A `licenses:write` or `releases:write` key may be
  bound to one product: it gets `403 PRODUCT_SCOPE_MISMATCH` reaching
  for another product's resources, and its lists and the license export
  narrow to its product. An `admin` key cannot be bound.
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

## Idempotency

Three endpoints accept an `Idempotency-Key` header:

```
POST /license/activate
POST /license/usage
POST /license/floating/checkout
```

A replay returns the first response and carries
`Idempotent-Replayed: true`. Keys live 24h. The middleware answers
before the handler runs:

| Code | Status |
|---|---|
| `INVALID_IDEMPOTENCY_KEY` | 400 |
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
