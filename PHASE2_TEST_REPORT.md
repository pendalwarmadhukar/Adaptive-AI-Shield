# Adaptive AI Shield v2.0 — Phase 2 Test Report

- **Date (UTC)**: `2026-12-01`
- **Branch**: `v2-development`
- **Upstream Provider**: Mocked (`SHIELD_GATEWAY_PROVIDER=mock`, `SHIELD_ENABLE_LIVE_GATEWAY=0`; zero live inference credits consumed)

## 1. Root Cause of Prior HTTP 404 Failures
In `app.py` (`create_server()`), `install_auth_routes(server)` was called before `gr.mount_gradio_app(...)`, but `gateway_api.install(server)` and `gateway_console.install(server)` were omitted. As a result, all `/api/v1/*` and `/gateway/console` requests fell through to Gradio's `/` mount and returned HTTP `404`. Registering `gateway_api.install(server)` and `gateway_console.install(server)` inside `app.create_server()` before `gr.mount_gradio_app(...)` resolved all 32 failures.

## 2. Actual Test Results (All Suites)

| Suite | Command | Passed | Failed | Skipped | Duration |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Gateway Integration (`test_gateway.py`)** | `.\.venv-test\Scripts\python.exe shield_local.py gateway-tests` | **32** | 0 | 0 | 34.063 s |
| **Database & Redis (`test_database.py`)** | `.\.venv-test\Scripts\python.exe shield_local.py integration` | **13** | 0 | 0 | 19.247 s |
| **Offline Regression (`test_inference`, `test_security`, `test_dashboard`)** | `.\.venv-test\Scripts\python.exe -m unittest -v test_inference test_security test_dashboard` | **69** | 0 | 0 | 4.418 s |
| **Total** | — | **114** | **0** | **0** | **57.728 s** |

## 3. Verified Phase 2 Capabilities
- **Gateway Endpoints**: `/api/v1/admin/applications`, `/api/v1/admin/applications/{app_id}/keys` (create/list/rotate/revoke), `/api/v1/admin/applications/{app_id}/policy`, `/api/v1/scan`, `/api/v1/gateway/chat`, `/api/v1/gateway/review`, `/api/v1/health`, `/api/v1/usage`, `/api/v1/security/events`, `/api/v1/admin/overview`, `/api/v1/admin/export`.
- **Policy Enforcement**: Automatic `ALLOW` (dispatched to mocked upstream), `REVIEW` (HTTP `202`, held in Redis without calling upstream until bound single-use review approval), and `BLOCK` (HTTP `403`, rejected before upstream dispatch).
- **Protected Chatbot & Gateway Console**: `test_external_chatbot_no_bypass_and_safe_errors` and `test_health_openapi_console_and_dashboard` verified `/gateway/console` (strict nonce CSP) and `protected_chatbot.py` integration without gateway bypass.
- **Preserved Phase 1 & Existing Controls**: Existing `n8n` and `omniroute-redis` containers were untouched; persistent volumes were preserved.

## 4. Application URLs (Local Development)
- **Dashboard**: `http://127.0.0.1:7860/`
- **Gateway Console**: `http://127.0.0.1:7860/gateway/console`
- **Gateway Health**: `http://127.0.0.1:7860/api/v1/health`
- **OpenAPI Docs**: `http://127.0.0.1:7860/docs`
