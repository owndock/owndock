# Browser API error-code catalog

OwnDock API clients branch on `error.code`; they never parse `error.message`. The stable code catalog is the set of keys under `api_errors` in:

- `internal/platform/localization/locales/en-US.json`
- `internal/platform/localization/locales/zh-CN.json`

Those checked-in files are the published bilingual catalog. Codes use lower snake case and are append-only within an API contract major. A code may be deprecated when an operation disappears, but changing the meaning of an existing code or removing it requires an API contract-major review.

Every JSON error follows the OpenAPI `ErrorResponse` schema. `error.message` is safe localized display copy selected from `Accept-Language`; `error.request_id` is correlation metadata; `error.details` is operation-specific additive context and must never contain secrets. Rate-limited responses additionally use the standard `Retry-After` header. Clients must fall back to a generic localized message when they receive a code introduced by a newer compatible server.

The localization tests enforce three release invariants:

1. `en-US` and `zh-CN` contain the same non-empty keys.
2. Every static code passed to the HTTP error writer anywhere under `internal/` exists in both catalogs.
3. Unknown internal codes render only the safe localized `request_failed` fallback.

The current categories are authentication/session, authorization and browser ingress; identity and membership; Projects and delivery resources; Build and Webhook admission; Artifact/evidence/signature/vulnerability policy; Deployment and managed ingress; Managed Host/Agent/runtime inventory; terminal policy/session/WSS; monitoring/logs/alerts/service overview; diagnostics; concurrency/idempotency; and shared validation/provider availability. The machine-readable source remains the two locale catalogs so prose cannot silently drift from runtime behavior.
