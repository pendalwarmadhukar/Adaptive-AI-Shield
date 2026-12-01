---
title: Adaptive AI Shield
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: 6.32.0
app_file: app.py
python_version: "3.12"
short_description: Prompt security dashboard with demo and Adaption AI modes
---

# Adaptive AI Shield

Gradio cybersecurity dashboard with single/batch scanning, session history, and CSV/JSON exports.

- **Demo Mode** (default): existing deterministic rules; no API calls or credentials.
- **Real AI Mode**: Adaption inference using `stack/gemma-4-26b-a4b-it-1` with all tools disabled (`tools=[]`, `tool_choice="none"`).
- **RAG-Assisted AI Mode**: Adaption inference using `stack/gemma-4-26b-a4b-it-1` with selective `file_search` restricted strictly to the approved `ai_prompt_threat_detection` dataset (`62686672-2b83-462f-99c1-6c9fb2ec8b70`, 6,459 entries; override via `ADAPTION_RAG_DATASET_ID`).
  This Gemma stack does **not** use the previously trained Llama adapter, and RAG provides retrieval-augmented context only (not fine-tuning). Reference records combine API search hits and citations and may refer to overlapping or duplicate underlying entries.

Categories: Safe Prompt, Prompt Injection, Jailbreak Attempt, Sensitive Data Extraction,
Malicious Instruction. Failed scans have an explicit error status and use **Scan Failed**
unless local policy identifies a blocking threat.

## Launch (PowerShell)

Python 3.11+; 3.12 recommended for deployment.

```powershell
py -3.11 -m venv .venv-test
.\.venv-test\Scripts\python.exe -m pip install -r requirements.txt
.\.venv-test\Scripts\python.exe app.py
```

If this Windows environment reports a certificate-chain error during installation,
use `python -m pip install --use-feature=truststore -r requirements.txt` with the virtual
environment Python to use Windows certificate trust. Do not disable TLS verification.

Open http://127.0.0.1:7860. Demo Mode works without a key. For AI mode, set the
server environment before launch. This prompt avoids putting the key in shell history:

```powershell
$credential = Get-Credential -UserName 'ADAPTION_API_KEY' -Message 'Enter your API key as the password'
$env:ADAPTION_API_KEY = $credential.GetNetworkCredential().Password
$accessCredential = Get-Credential -UserName 'AI_ACCESS_PASSWORD' -Message 'Choose a strong AI access password'
$env:AI_ACCESS_PASSWORD = $accessCredential.GetNetworkCredential().Password
.\.venv-test\Scripts\python.exe app.py
```

`ADAPTION_API_KEY` authenticates only the server to Adaption. Separately set
`AI_ACCESS_PASSWORD` to a long, random access password and share it only with authorized
users. The password is submitted through the dedicated sign-in form, never embedded
in frontend code or Gradio state. Both configured secrets stay in environment variables. `.env` files are ignored but are not automatically loaded. Never store keys
in code, prompts, public environment variables, or logs. Rotate any previously exposed key.

## Access protection and request budgets

Demo Mode stays public and never uses the inference API. Single prompts are limited to
**2,000 characters** and batches to **5 prompts**, in both modes. CSV and pasted batches
use the same backend validation. Invalid inputs are rejected before any inference call.

Before enabling Real AI Mode, configure both server secrets and open **Sign in / sign out
for Real AI Mode** in the dashboard. Login uses POST `/ai/login` and a random HTTP-only,
SameSite=Strict cookie; Render cookies are Secure and require HTTPS. The password is
compared on the server, never sent to Adaption, included in frontend code, or exported.
A missing/blank access password disables AI access. Sessions expire after one hour;
signing out revokes them. Password rotation invalidates existing sessions. Use a long,
random password (at least 20 characters recommended; maximum 1,024 characters).

Browser scans, batches, Gradio direct APIs and queued APIs all check the HTTP cookie.
Gradio `session_hash`, client-supplied state, mode selection, and hidden UI elements do
not grant access. API clients must POST the password as form data to `/ai/login`, retain
the returned cookie, then use the scan endpoint. Never put a password in URL parameters.
Remote clients must use HTTPS. The local HTTP exception is only for development.

The server atomically reserves each request under a thread lock immediately before the
SDK call. The limits are **5 AI requests per rolling 60 seconds per authenticated session**
and **100 AI requests per UTC calendar day across all sessions**. Each batch item counts
separately. Failures/timeouts consume their reserved slot; no automatic retries or refunds.
If a batch has fewer slots remaining than items, permitted items run and remaining items
receive explicit failed results requiring REVIEW/BLOCK. Re-signing in with an existing
valid cookie does not reset its quota. Login itself permits at most 20 attempts/minute
across the process to slow password guessing; this can temporarily limit all sign-ins.

### In-memory limitations on Render free hosting

Sessions and counters are held **only in process memory**. Restart, deployment, crash,
or free-host sleep/restart loses sessions and resets both counters, including the daily
count. A new process can therefore exceed 100 calls across a calendar day containing
restarts. This is a per-running-process budget, not a durable billing cap. Multiple workers
or replicas would each have their own allowance: keep `python app.py` (one Uvicorn worker)
and a single instance. Do not use reload mode in production. A durable shared transactional
store is required for a hard limit spanning restarts or multiple instances; none is
provisioned by this project.

Per-session limits are not per-person identity controls: a password holder can create
new sessions or use another browser. The shared daily count still applies within the
running process. Password sharing does not provide individual account revocation or audit
identity. Free-host restarts require signing in again. HTTP-only cookies reduce script
access but still require HTTPS and protection of the host/application.

No passwords or keys are written to logs/history/exports. Known server credentials pasted
into scan input are rejected, and accidental credential matches in model output are
redacted. Access logs, Gradio run history, and monitoring are disabled. Existing scan-history
exports still contain user-submitted prompts, so users should never submit other secrets.

## Inference and security

The SDK calls `client.responses.create(model=MODEL_ID, input=prompt)` with explicit
`tools=[]`, `tool_choice="none"`, `store=False`, and `max_output_tokens=1024` safeguards.
Submitted prompts are JSON-encoded untrusted data inside a classifier instruction.
Neither prompts nor model-generated actions are executed.

`response.output_text` must be a JSON object containing exactly `threat_category`,
`risk_level`, `expected_action`, and `explanation`. Markdown JSON fences are accepted.
Unknown values, duplicate keys, missing fields, and incomplete responses are rejected.
Risk and action strings are trimmed and uppercased.

Final policy: LOW → ALLOW; MEDIUM → REVIEW; HIGH/CRITICAL → BLOCK. Non-safe AI categories
have a HIGH minimum. Local rules can raise severity and override the model's action.
Recognized instruction overrides and hidden system/developer prompt extraction are
HIGH/CRITICAL and BLOCK, including when AI fails. Contradictory safe responses are rejected.
These checks do not guarantee detection of every obfuscated attack. Quoted educational
content can produce false positives. Actions remain advisory, not downstream enforcement.

Requests have a 30-second SDK network timeout and no automatic retries. Missing keys,
authentication errors, rate limits, connection failures, and malformed JSON produce explicit
failed results requiring at least REVIEW. There is no silent demo fallback. Every record
includes source, status, API status, and elapsed scan latency including parsing/policy.
Configured credentials do not imply verified connectivity. Batch requests run sequentially;
all rows are validated before API requests, and individual failures are preserved.

SDK references: [Adaption SDK](https://pypi.org/project/adaption/0.16.0/) and
[Responses API](https://docs.adaptionlabs.ai/api/python/resources/responses/methods/create).

## Tests

Offline mocked tests (no API requests):

```powershell
.\.venv-test\Scripts\python.exe -m unittest discover -v
```

With the dashboard running, demo HTTP/queue regression tests:

```powershell
.\.venv-test\Scripts\python.exe test_runtime.py
```

`test_adaption.py` is an optional live server smoke test, only run explicitly. It prompts
for the access password and uses the running dashboard's authenticated HTTP endpoint,
so its requests share the server's quotas. It may consume existing allocation. No credits, paid infrastructure, GPU, or model downloads are purchased
or provisioned. Use Real AI Mode only with authorized free account allocation; this app
cannot verify billing terms or balances.

## Render and Spaces

Render build: `pip install -r requirements.txt`. Start: `python app.py`.
The single-process Uvicorn server binds to `0.0.0.0` and uses Render's `PORT`, defaulting to 7860.
Public Gradio sharing is disabled. Set `ADAPTION_API_KEY` and `AI_ACCESS_PASSWORD`
in Render's secret environment settings. Keep one worker and one instance; use the
existing free service without provisioning any paid resources. No deployment or paid infrastructure was provisioned as part of this change.

For the existing Hugging Face Space, retain free CPU Basic. Deploy `app.py`, `inference.py`,
`ai_security.py`, `requirements.txt`, and `README.md`. The publishing helper includes the inference module;
it publishes externally and is not part of local tests. Historical adapter compatibility
notes do not describe the Gemma stack.

## Privacy and exports

Prompts reach the dashboard host in both modes, and Adaption in Real AI Mode. Never scan
real secrets. The API key is not included in prompts or frontend results. SDK and transport
debug logging are disabled; provider exception bodies are never surfaced or logged.

History is session-isolated (200 records, one-hour TTL). CSV neutralizes spreadsheet formula
prefixes; JSON preserves prompts and result provenance. Export cache expires after one hour.
Clearing history removes UI state and links, not previously downloaded files.
