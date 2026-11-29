---
title: Adaptive AI Shield
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: 6.32.0
app_file: app.py
python_version: "3.12"
short_description: Prompt security dashboard with clearly labeled demo scans
---

# Adaptive AI Shield

A responsive dark navy Gradio cybersecurity dashboard with single and batch scanning,
session history, security explanations, and CSV/JSON export.

## Current release: DEMONSTRATION ONLY

Every result uses deterministic illustrative rules, **not the fine-tuned model**.
The app explicitly reports the model as disconnected. No random confidence scores,
silent model fallback, inference API calls, or paid resources are used.
"Safe Prompt" means no demo rule matched, not a safety guarantee. Quoted attacks
can trigger false positives; obfuscated attacks can be missed.

Categories: Safe Prompt, Prompt Injection, Jailbreak Attempt, Sensitive Data
Extraction, Malicious Instruction. Policy: LOW/ALLOW, MEDIUM/REVIEW,
HIGH/BLOCK, CRITICAL/BLOCK. This dashboard recommends actions; it does not enforce them.

## Model compatibility

Adapter: https://huggingface.co/pendalwar/adaption_ai_prompt_threat_detection

Inspected immutable revision: `05f55b4117b56995a8c8cc005a6c45f112abec51`.
The adapter config declares PEFT LORA, CAUSAL_LM, rank 64, alpha 128, and base
`meta-llama/Llama-4-Scout-17B-16E-Instruct`. Its config declares `llama4_text`,
`Llama4ForCausalLM`, Transformers 5.13.0, transposed expert weights and NF4 training.
The model card says 109B base parameters. BF16 weights alone are approximately
218 GB; the theoretical 4-bit lower bound is 54.5 GB before unquantized tensors,
adapter weights, metadata, activations and KV cache. A small CPU host cannot run it.

**Metadata inspection is not actual inference verification.** No successful base
load, adapter attachment or generation has been established for this release.
The card's generic AutoModelForCausalLM example is not proof of compatibility:
the official multimodal base and text-only adapter architecture, expert tensor
layout and PEFT module names must be tested together. The card also does not
publish the exact training system prompt or output label schema.

Before enabling actual inference:

1. Authenticate with a Hugging Face account that has accepted the gated base license.
2. Use only available free GPU allocation; do not provision paid hardware.
3. Inspect actual adapter tensor names/shapes against the pinned base revision,
   especially transposed MoE expert projections. Select a compatible Transformers/PEFT
   loader based on these checks; do not blindly merge the adapter.
4. Load all base weights, attach the adapter with no missing/unexpected adapter
   tensors, and complete actual generations on benign and adversarial inputs.
5. Confirm the training prompt/label format and evaluate output parsing. Unknown
   or malformed outputs must report an error or REVIEW, never default to Safe.
6. Record library versions, hardware, immutable revisions and real output evidence.
   Only then implement and enable a fine-tuned model mode.

## Run locally

Python 3.12 recommended:

```bash
python -m venv .venv
# Activate the virtual environment for your shell.
pip install -r requirements.txt
python app.py
```

The existing `.venv` in this workspace contains the local dependencies. On Windows:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:7860. Local mode binds only to loopback and disables public
sharing. It does not import Spaces, download model weights, or require a GPU.
No GPU SDK is imported locally or on the Space. `install_local.py` is an
optional machine-specific workaround for malformed proxy responses; it retains
TLS and PyPI SHA-256 verification and installs the same requirements.

With the app running, execute `.\.venv\Scripts\python.exe test_runtime.py` for
the local API and export regression checks.

## Deployment policy

The owner approved the public Gradio Space `pendalwar/Adaptive-AI-Shield` on
**free CPU Basic (`cpu-basic`) only**. Authenticate using `hf auth login` and
verify eligibility. Do not activate GPU hardware, paid plans, inference endpoints,
paid providers or paid buckets. If CPU Basic requires a new paid subscription,
stop instead of subscribing or choosing different hardware.

The app has no GPU handlers and does not request GPU allocation. Select
`cpu-basic` explicitly; hardware is not configured via README metadata.
Upload only `app.py`, `requirements.txt`, and
`README.md`, never the virtual environment or credentials. Verify startup logs and
single/batch/export behavior on the live Space after publication.

## Secrets and privacy

For future gated model access, store a read-scoped `HF_TOKEN` in **Space Settings →
Secrets** and read it from the environment. Demo mode does not need a credential.
Do not put tokens in code, README, public Variables, prompts, or chat.

History is held in per-session Gradio State (latest 200 records; one-hour TTL), not
a global list or database. Export files have unique temporary paths and Gradio
cache cleanup after one hour. Clearing history removes UI state and download links;
previously downloaded or still-cached files are not revoked. Prompts are sent to
the hosting server for scanning. Do not submit real secrets. CSV exports neutralize
spreadsheet formula prefixes; JSON preserves exact prompts and result provenance.
