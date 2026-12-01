# Adaptive AI Shield v2.0 — Phase 1 test report

Date: 1 December 2026 (Asia/Calcutta). Branch: `v2-development`.

## Outcome

Implemented and exercised real local PostgreSQL/Redis integration, Alembic migration, metadata-only scan history, distributed session/quota enforcement, history restore/delete, and fail-closed backend handling. The dedicated services are running on localhost. No push, deployment, paid service purchase, or live AI inference was performed.

| Verification | Actual result |
| --- | --- |
| Existing offline suites (`test_inference`, `test_security`, `test_dashboard`) | **69 executed unittest cases passed**, final run 5.909 s |
| New real database suite (`test_database`) | **13 tests passed**, final run 31.681 s |
| Existing live HTTP runtime regression (`test_runtime.py`, temporary offline server) | **7 reported groups passed** |
| Real application process restart | **Passed**: same authenticated history and remaining minute quota recovered |
| PostgreSQL and Redis container restarts | **Passed**: history, session and charged daily quota retained |
| Actual Redis outage | **Passed**: authentication/history/AI requests denied; logout reports unsuccessful revocation |
| Actual PostgreSQL outage | **Passed**: scan returns REVIEW/error and `recorded=false` |
| Existing-container preservation | **Passed**: IDs, start times and restart counts unchanged |
| Source hygiene | `git diff --check` passed; generated credentials/secret files are ignored |

The 69-case count is unittest's executed count, including security tests imported/reused by existing suites. It is not a claim of 69 distinct new tests.

## Infrastructure observed

- Docker Engine **29.7.2**, Compose **5.4.0**.
- PostgreSQL: `shield-postgres`, image `postgres:16-alpine`, healthy, `127.0.0.1:5433->5432/tcp`.
- Redis: `shield-redis`, image `redis:7-alpine`, healthy, `127.0.0.1:6380->6379/tcp`.
- Dedicated networks: `adaptive-ai-shield-v2_shield_database` and `adaptive-ai-shield-v2_shield_cache`.
- Dedicated persistent volumes: `adaptive-ai-shield-v2_shield_pgdata` and `adaptive-ai-shield-v2_shield_redisdata`.
- Redis authentication enforced; AOF enabled; `appendfsync=always`; `maxmemory-policy=noeviction` verified through Redis.
- Alembic revision `0001` applied to PostgreSQL and checked through the application.
- Tested Python packages: SQLAlchemy **2.1.9**, Alembic **1.20.1**, psycopg **3.3.9**, redis-py **5.3.1**, Gradio **6.32.0**.

Host ports were checked before creation with Windows listener inspection and socket binds. Neither requested port was in use. The Docker/Python installations were inaccessible from the restricted shell, so authorized host execution was used for local runtime checks.

## Coverage of new tests

The 13 integration tests verify migration/schema shape; strict metadata allowlists; privacy canaries; per-session history isolation and deletion; unauthenticated Redis rejection; durability configuration; atomic concurrent quotas across independent controller instances; global daily quota and simulated day-boundary behavior; expiry, password rotation, forged tokens and logout; login throttling; rolling-window expiration; fail-closed Redis and PostgreSQL connections; recovery in a fresh Python process; authenticated HTTP history, CSRF rejection, upload blocking and private exports; configuration validation and session capacity.

Concurrent tests accepted exactly **5 of 50** attempts for one session and exactly **2 additional attempts** when the shared daily counter was seeded to 98. The UTC day-boundary test manipulates isolated test counters; it does not wait for actual midnight. TTL expiration is exercised by expiring the test session key; the test does not wait one hour.

The restart script launched a temporary real localhost application, signed in, submitted a demo scan through the Gradio HTTP endpoint, reserved a synthetic quota unit, and then terminated/restarted the application process. It recovered the same record and session. It subsequently restarted both dedicated containers and verified persistence. Finally, it separately stopped each Shield backend to exercise live outage behavior and restored both. Synthetic quota reservations test accounting and do not invoke any AI provider.

The existing HTTP runtime suite checks categories, risks/actions, session accumulation, pasted batches, legacy CSV upload parsing, client isolation, export/download round trips, formula escaping, clear-history behavior, history limits, and invalid input handling. That suite runs in legacy memory mode to preserve its existing contract. V2 intentionally disables uploaded files and raw-content exports; its privacy contract is tested separately.

## Existing services remained untouched

| Container | ID | Recorded start time (UTC), unchanged | Restart count, unchanged |
| --- | --- | --- | --- |
| n8n | `343ae110d42f49c2c0d955c47c8a010bcb053e690ea1e442d0130e9e7f59e3cd` | `2026-12-01T07:02:45.976503016Z` | 0 |
| omniroute-redis | `60e437dad42bc23ea18c1b407de56a53c99b078e6d3f95ab887ac763f3e64620` | `2026-12-01T07:02:45.971497644Z` | 0 |

Their original localhost bindings, 5678 and 6379 respectively, remain intact. All container stop/restart operations named only `shield-postgres` or `shield-redis`.

## Issues encountered and resolved

Initial `internal: true` networks did not publish the localhost ports on this Docker engine, causing the first migration attempt to time out. Dedicated bridge networks resolved this without attaching to any existing service network. Windows CRLF in the generated Redis configuration caused the first health-check password extraction to include a carriage return; generation now writes LF explicitly. Both services became healthy and all subsequent migration/integration runs passed.

Some Gradio integration tests emitted Windows asyncio unclosed-event-loop ResourceWarnings. They did not cause assertions to fail; this report does not claim the upstream warning was fixed. Git emitted expected LF/CRLF conversion notices; no whitespace errors were reported.

A repeat outage run also encountered an HTTP `RemoteProtocolError` during the PostgreSQL-stop check. The restart harness now opens fresh HTTP connections during disruptive Docker operations and captures server diagnostics in `phase1-restart-app.log`. The complete restart/outage run then passed, including failed-logout reporting during a Redis outage. No application workaround or request retry was added to turn a failed scan into a success.

## Reproduce

Run against the configured dedicated local services from `v2-development`:

```powershell
.\.venv-test\Scripts\python.exe shield_local.py migrate
.\.venv-test\Scripts\python.exe -m unittest -v test_inference test_security test_dashboard
.\.venv-test\Scripts\python.exe shield_local.py integration
.\.venv-test\Scripts\python.exe test_runtime_server.py
# Explicitly permits restart/outage testing of only the two Shield containers:
.\.venv-test\Scripts\python.exe test_phase1_restarts.py --allow-shield-restarts
```

Local ignored evidence logs: `phase1-regression.log`, `phase1-integration.log`, `phase1-runtime.log`, and `phase1-restarts.log`. Tests use mocks for AI SDK paths or disable the API key and exercise demo scans. The manual live-inference `test_adaption.py` and provider evaluation scripts were intentionally not executed because they can consume inference credits.

## Limits and final state

History is durable metadata owned by the existing authenticated session, not an account-level archive. A new login after session expiration cannot recover an older session's records. Anonymous metadata has no public retrieval endpoint. Production HA, host-power-loss recovery, backup restoration, load benchmarking, automatic retention and account identity are not claimed. See `DATABASE_ARCHITECTURE.md` for these boundaries and local startup instructions.

The two dedicated database containers remain running. Temporary test application processes were stopped. Local initialization, secret files and test logs remain ignored; source changes and this report remain uncommitted on `v2-development`. Existing unrelated `install_local.py` and `publish_space.py` files were left unchanged.
