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
