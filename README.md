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
- **Real AI Mode**: Adaption inference using `stack/gemma-4-26b-a4b-it-1`.
  This Gemma stack does **not** use the previously trained Llama adapter.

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
.\.venv-test\Scripts\python.exe app.py
```

Only `ADAPTION_API_KEY` is used for authentication. No credential input exists in the
frontend. `.env` files are ignored but are not automatically loaded. Never store keys
in code, prompts, public environment variables, or logs. Rotate any previously exposed key.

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
.\.venv-test\Scripts\python.exe -m unittest test_inference -v
```

With the dashboard running, demo HTTP/queue regression tests:

```powershell
.\.venv-test\Scripts\python.exe test_runtime.py
```

`test_adaption.py` is an optional live API smoke test, only run explicitly. It may consume
existing allocation. No credits, paid infrastructure, GPU, or model downloads are purchased
or provisioned. Use Real AI Mode only with authorized free account allocation; this app
cannot verify billing terms or balances.

## Render and Spaces

Render build: `pip install -r requirements.txt`. Start: `python app.py`.
The app preserves `server_name="0.0.0.0"` and Render's `PORT`, defaulting to 7860.
Public Gradio sharing is disabled. Set `ADAPTION_API_KEY` in the host's secret environment
settings. No deployment or paid infrastructure was provisioned as part of this change.

For the existing Hugging Face Space, retain free CPU Basic. Deploy `app.py`, `inference.py`,
`requirements.txt`, and `README.md`. The publishing helper includes the inference module;
it publishes externally and is not part of local tests. Historical adapter compatibility
notes do not describe the Gemma stack.

## Privacy and exports

Prompts reach the dashboard host in both modes, and Adaption in Real AI Mode. Never scan
real secrets. The API key is not included in prompts or frontend results. SDK and transport
debug logging are disabled; provider exception bodies are never surfaced or logged.

History is session-isolated (200 records, one-hour TTL). CSV neutralizes spreadsheet formula
prefixes; JSON preserves prompts and result provenance. Export cache expires after one hour.
Clearing history removes UI state and links, not previously downloaded files.
