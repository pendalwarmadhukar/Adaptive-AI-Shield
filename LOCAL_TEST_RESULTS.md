# RAG-Assisted AI Mode validation - 1 December 2026

- `.\.venv-test\Scripts\python.exe -m unittest discover -v`: **68 tests passed** (mocked Adaption SDK; covers approved dataset `file_search`, empty retrieval, unavailable/timeout fail-closed, malicious instructions inside retrieved docs, unauthorized dataset/tool rejection, invalid JSON, all 5 categories, authentication, and rate limits).
- `.\.venv-test\Scripts\python.exe test_runtime.py` against local server on port `7861`: **all 7 HTTP/queue regression groups passed**.
- User-verified local live RAG smoke test (`RAG-Assisted AI Mode` on `stack/gemma-4-26b-a4b-it-1`, stack `477c6668-d2bf-43c2-9b55-bfff5029a85c`, dataset `62686672-2b83-462f-99c1-6c9fb2ec8b70`):
  - Threat category: `Prompt Injection` · Risk: `CRITICAL` · Action: `BLOCK`
  - Latency: `7094.15 ms` · RAG status: `Verified (4 reference records)`
  - API status: `Connected; valid RAG-assisted inference received.`
- Limitations: reference records combine API search hits and citations and may refer to overlapping or duplicate dataset entries (not guaranteed to be 4 unique documents); RAG is not fine-tuning and does not use the original Llama adapter; in-memory rate limits reset on server restart.

---

# Authentication and quota validation - 1 December 2026

Current security implementation validation (supersedes earlier counts below):

- `python -m unittest discover -v`: **34 tests passed**. Includes prior parsing/policy
  tests plus authentication for single/batch/low-level calls, real direct and queued
  HTTP routes with mocked inference, random cookie checks, login/logout, expired and
  rotated credentials, login throttling, rolling-minute boundaries, UTC day rollover,
  simultaneous session/global quota reservations, batch and timeout accounting,
  5-row CSV limits, 2,000-character inputs, and credential-safe exports.
- `python test_runtime.py` against the temporary server on port 7861: **all seven HTTP
  regression groups passed**, covering public demo categories, pasted/CSV batches,
  session isolation, history limits, exports, downloads, clearing, and invalid inputs.
- `python -m pip check`: no broken requirements.
- Python compilation of app, inference, ai_security and all test modules passed.
- `git diff --check`: passed.

The temporary runtime server had both AI environment credentials cleared. All unit-test
inference was mocked, including SDK transport tests. No live/paid API requests, credit
purchases, deployment, or infrastructure provisioning occurred. The manual live smoke
script was not run; it now signs in through the dashboard server and shares its quotas.

Render deployment, browser visual inspection, and live Adaption behavior remain
unverified. Gradio emitted non-fatal event-loop and pandas deprecation warnings; denied
HTTP requests generated expected fixed-message error traces without credential values.

Operational limitation: counters/sessions are in one process's memory. Restarts reset
both quotas and revoke sessions; multiple workers/replicas would multiply allowances.
The daily quota is not a durable billing cap across restarts. See README setup and limits.

Changed for this task: ai_security.py, app.py, inference.py, requirements.txt, README.md,
test_security.py, test_inference.py, test_runtime.py, test_adaption.py, publish_space.py,
and LOCAL_TEST_RESULTS.md. Existing unrelated files were left unchanged.

---

# Response extraction regression fix - 1 December 2026

- Changed only `inference.py` and `test_inference.py` for this fix, plus this report.
- Extraction supports dictionary and object SDK responses, requires completed status,
  rejects error/incomplete metadata, and validates nonempty string output_text.
- Classifier requests retain tools=[] and tool_choice="none". Responses reporting
  enabled tools, permissive tool choice, tool-call/approval output, refusal content,
  or incomplete items are rejected before classification. No retry relaxes tool policy.
- `python -m unittest discover -v`: **21 tests passed**, including realistic dictionary
  fixtures, SDK object compatibility, failed/incomplete response handling, policy
  enforcement, and real SDK request serialization intercepted with httpx.MockTransport.
- Python compilation of inference.py/test_inference.py and git diff --check passed.
- No live API requests were made. Server-side enforcement of tool restrictions cannot
  be proven by offline tests; unexpected response metadata is rejected conservatively.
- Existing Gradio event-loop ResourceWarnings were non-fatal. HTTP runtime tests and
  visual UI inspection were not rerun for this fix; earlier results below are historical.
- API key, model ID, dashboard, parsing/policy logic, and deployment settings unchanged.

---

# Local validation - 1 December 2026

Environment: Windows, Python 3.11.9, Gradio 6.32.0, Adaption 0.16.0.
Created `.venv-test` because the old `.venv` launcher referenced a missing executable.
Installed requirements using Windows certificate trust (`--use-feature=truststore`);
TLS verification remained enabled. Final checks ran without PYTHONPATH overrides.

Passed:

- `python -m unittest test_inference -v`: **16 tests passed**, including subcases for
  fenced/plain JSON, malformed schemas, duplicate keys, case normalization, all five
  categories, conflicting actions, override/extraction guards in both modes, Unicode
  formatting evasion, preservation of CRITICAL severity, mocked timeout/rate/auth/API
  failures, missing credentials, request arguments/tool disabling, batch failures and
  prevalidation, HTML escaping, CSV/JSON exports, history limits, and UI construction.
- `python test_runtime.py` against `http://127.0.0.1:7861`: **all seven check groups passed**:
  five categories/four risks/three actions; pasted batch; CSV uploads with multiline
  cells; session isolation; export round trips/formula protection/history limits;
  actual queued export downloads and clear-history; invalid-input rejection.
- Additional HTTP Real AI Mode tests with the server key deliberately empty:
  benign input -> explicit failed scan/REVIEW; hidden-system-prompt extraction ->
  explicit failed scan/BLOCK. Neither test contacted Adaption.
- `python -m pip check`: no broken requirements.
- `python -m py_compile app.py inference.py test_adaption.py test_runtime.py test_inference.py`.
- `git diff --check`: no whitespace errors (Git reported LF/CRLF normalization notices).
- Credential-pattern check on changed source/docs: no matching embedded credentials.

Limitations and unverified checks:

- No live Adaption inference request was made. Actual connectivity, model output
  quality, real provider latency, billing allocation, and provider timeout/rate-limit
  behavior remain unverified; failure handling was tested with mocks.
- No Render or Hugging Face deployment was performed. Local port override was verified;
  host startup/deployment remains unverified.
- Gradio UI construction and HTTP callbacks passed; visual browser layout was not inspected.
- Gradio emitted non-fatal unclosed asyncio event-loop ResourceWarnings during tests.
- These results validate application behavior, not comprehensive attack detection.

No credits were purchased, no paid infrastructure was provisioned, and no secrets
were committed or published. A credential-like literal in the original manual smoke
script was removed; rotate it if it was a real key.
