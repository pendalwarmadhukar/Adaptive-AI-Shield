# Adaptive AI Shield v2.0 — Phase 1 database architecture

Implemented on `v2-development`, 1 December 2026. This is local development infrastructure; no deployment or live AI inference is required.

## Services and isolation

| Service | Host binding | Dedicated network | Persistent volume |
| --- | --- | --- | --- |
| PostgreSQL 16 Alpine (`shield-postgres`) | `127.0.0.1:5433` → `5432` | `adaptive-ai-shield-v2_shield_database` | `adaptive-ai-shield-v2_shield_pgdata` |
| Redis 7 Alpine (`shield-redis`) | `127.0.0.1:6380` → `6379` | `adaptive-ai-shield-v2_shield_cache` | `adaptive-ai-shield-v2_shield_redisdata` |

Compose project: `adaptive-ai-shield-v2`. Each service has its own bridge network and a health check. Neither joins networks belonging to n8n or omniroute. Dedicated bridges allow the Windows-hosted application to use published localhost ports. Docker's `internal` network flag was tested and removed because this engine did not publish the requested ports with that flag. Network isolation here means separate bridges and localhost publication, not an outbound network firewall.

Redis requires authentication, uses AOF with `appendfsync always`, and has `maxmemory-policy noeviction`. PostgreSQL uses its normal WAL-backed persistence. Container restarts preserve both named volumes. Do not use `docker compose down -v` if you intend to retain data.

## Local setup and operation

Use the project Python environment containing `requirements.txt` dependencies. The commands below use the tested `.venv-test` environment on this machine.

```powershell
git switch v2-development
# Once on a new checkout; refuses to overwrite existing configuration:
.\.venv-test\Scripts\python.exe shield_local.py init
docker compose up -d --wait shield-postgres shield-redis
.\.venv-test\Scripts\python.exe shield_local.py migrate
.\.venv-test\Scripts\python.exe shield_local.py run
```

Initialization checks branch and both host ports, generates independent random database/Redis passwords and a stable HMAC key, and writes ignored `.env` and `.shield-secrets/` files. Compose mounts the PostgreSQL password and Redis configuration as secrets; credentials are absent from Compose command arguments. The launcher loads `.env` only when explicitly invoked. Preserve the HMAC key across restarts. Protect local configuration with OS file permissions and exclude it from source control, shared archives and logs. Compose file-backed secrets are local files, not an encrypted secret vault.

`SHIELD_STORAGE=postgres` enables v2. Providing either backend URL also selects v2 and requires complete configuration. Missing dependencies/configuration cause failure rather than fallback. Unsupported storage-mode values are rejected. Without v2 configuration, existing single-process behavior remains available for backwards-compatible regression tests. Use `shield_local.py run` for the implemented v2 application; plain `python app.py` does not automatically load `.env`.

AI access remains disabled unless `AI_ACCESS_PASSWORD` is supplied. The generated configuration contains no AI API key or access password. Running the local application does not make a model call. Real inference still requires the existing authenticated, explicitly selected AI flow and an API key.

## PostgreSQL schema and transactions

`storage.py` defines SQLAlchemy 2 models and a bounded connection pool with pre-ping, connection timeout, and hidden SQL parameters. Alembic revision `0001` creates `scan_history` and its `(owner, created_at)` index. Startup and scans check the migration revision. Migrations run explicitly, never through `create_all()` at application startup.

| Column | Meaning |
| --- | --- |
| `id` | Server-generated UUID |
| `owner` | HMAC-SHA256 of the session token, or NULL for a public demo |
| `created_at` | Server-generated UTC timestamp |
| `category`, `risk`, `action` | Values selected from fixed allowlists |
| `mode`, `status` | Fixed mode and result-status values |

No columns exist for prompts, explanations, model output, retrieved documents, source text, API keys, access passwords or raw session tokens. Unknown free-form classification values become fixed safe defaults. Each insert/delete has a transaction; errors are rolled back and surfaced through fixed messages without DSNs or SQL parameters.

Normal single/batch dashboard scans pass through `detect()` and write metadata after classification. Database unavailability rejects the scan with `REVIEW`, `status=error`, and `recorded=false`; no successful result is claimed. The database check occurs before classification, including before AI inference. A failure after an AI attempt cannot undo the attempted call or refund its quota.

## Session management and quotas

`redis_security.py` replaces the in-memory controller in v2. Random 256-bit bearer tokens stay in HttpOnly cookies; only HMAC identifiers are stored server-side. Redis stores a keyed password fingerprint, not the access password. Existing Secure-on-HTTPS/hosted and SameSite=Strict cookie behavior and same-origin checks are preserved. Changing the configured access password invalidates prior sessions while the new password is active.

The Redis Lua script uses Redis TIME and atomically handles shared state across workers:

- Sessions expire after one hour; repeated login with a valid token does not renew the session or reset its quota.
- At most 1,000 unexpired sessions; at most 20 sign-in attempts per rolling minute globally.
- Five charged AI attempts per rolling minute per session.
- 100 charged AI attempts per UTC day across sessions/workers.
- Errors and timeouts consume reserved quota, as before. Reservation occurs before AI network I/O.
- Expiring sorted sets implement rolling windows; daily counters expire shortly after the UTC day boundary.

Redis failure denies authentication, session checks and inference reservations. Status appears locked; logout reports failure if revocation cannot be completed. There is no in-memory security fallback when v2 is configured. Redis is standalone; the Lua key layout is not a Redis Cluster implementation.

## History access, privacy and UI

`GET /ai/history` requires the existing session cookie and returns only its latest 200 metadata records with `Cache-Control: no-store`. `DELETE /ai/history` requires the same session and same-origin validation. The dashboard's **Restore saved scan metadata** button reloads these records after a restart; **Clear session history** also removes that authenticated session's database records.

History ownership is session-scoped, not account-scoped. The existing application uses a shared access password and has no user-account model. A new login after logout/expiry does not gain access to the old session's records. Anonymous demo metadata has no retrievable owner. Metadata remains in PostgreSQL until deleted by the owning session or by a future administrative retention process; only the read/UI window is capped at 200, not table size.

In v2, file-upload routes are rejected and the batch file input is removed. Users paste batch prompts instead, avoiding Gradio upload-cache persistence. V2 CSV/JSON exports contain allowlisted metadata only. Raw text still exists transiently in request/response memory and the browser to display scan results. Configuration credentials necessarily live in the ignored local operational secret files; they are never copied into scan records, Redis session values, exports or application logs by this integration.

## Verification and operational limits

See `PHASE1_TEST_REPORT.md` for actual test results. Tests cover real backend connections, authentication, atomic quotas, privacy, ownership, application restart, both container restarts, and actual backend outages. No production deployment, HA/failover, host power-loss test, backup restore, account identity migration, distributed duplicate-submission lock, or automatic retention job is included in Phase 1. The existing duplicate-submission UI guard remains process-local; distributed AI quota enforcement is atomic in Redis. Local PostgreSQL uses the Compose initialization role; a separately provisioned least-privilege application role and external secret manager remain production-hardening work.
