# Adaptive AI Shield v2.0 — Phase 2 Security Audit

- **Date (UTC)**: `2026-12-01`
- **Branch**: `v2-development`
- **Scope**: `gateway_api.py`, `gateway_console.py`, `gateway_models.py`, `gateway_policy.py`, `gateway_providers.py`, `protected_chatbot.py`, and `app.py` gateway mounting.

## 1. Verified Security Controls
- **Authentication & Authorization**:
  - Admin endpoints require `X-Shield-Admin-Key` verified with constant-time comparison.
  - Application endpoints require Bearer API keys (`Authorization: Bearer ...`) with SHA-256/HMAC key storage, expiry, rotation, revocation, and per-key permission checks (`scan`, `chat`, `review`, `usage`, `events`), plus strict cross-tenant isolation (`test_tenant_isolation`, `test_authentication_and_permission`).
- **Pre-Dispatch Enforcement (`ALLOW` / `REVIEW` / `BLOCK`)**:
  - All messages across roles and cross-message context are inspected before provider dispatch (`test_inspects_every_role_and_cross_message_context`).
  - `BLOCK` and unapproved `REVIEW` requests never invoke the upstream provider (`test_all_threat_types_block_before_provider`, `test_authorized_review_releases_once`).
  - Bound `REVIEW` tokens cannot be replayed concurrently, used across tenants, or reused after policy changes (`test_review_concurrent_replay`, `test_review_policy_change_original_revocation_and_expiry`).
- **Fail-Closed & Input Validation**:
  - Gateway boundary middleware enforces 64 KB max body, rejects duplicate JSON keys, masks validation errors, and returns `REVIEW`/`BLOCK` on PostgreSQL, Redis, classifier, or upstream failures (`test_postgres_outage_fails_closed`, `test_redis_outage_fails_closed`, `test_upstream_timeout_and_failure`).
  - SSRF/client provider overrides are rejected (`test_ssrf_client_policy_and_provider_override_rejected`).
- **Console CSP & Privacy**:
  - `/gateway/console` enforces `Cache-Control: no-store` and nonce-based CSP (`default-src 'none'; connect-src 'self'; script-src 'nonce-...'; frame-ancestors 'self'`).
  - No raw prompt content or credentials are stored in PostgreSQL or exported (`test_no_raw_content_or_credentials_in_storage_and_exports`).

## 2. Remaining Limitations
- All Phase 2 gateway tests ran against the **mocked** upstream provider (`SHIELD_GATEWAY_PROVIDER=mock`); live upstream gateway dispatch was intentionally not exercised to avoid consuming API credits.
- `v2-development` is local-only and has not been pushed or deployed to Render.
