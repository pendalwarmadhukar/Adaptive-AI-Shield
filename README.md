---
title: Adaptive AI Shield
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: 6.32.0
app_file: app.py
python_version: "3.12"
short_description: Enterprise AI prompt security platform with Demo, Real AI, and RAG-Assisted AI modes
---

# Adaptive AI Shield

## v2.0 Phase 1 — local PostgreSQL and Redis

On `v2-development`, Phase 1 adds metadata-only PostgreSQL scan history,
Alembic migrations, and Redis-backed sessions and atomic AI quotas. Dedicated
services bind to `127.0.0.1:5433` and `127.0.0.1:6380`.

See [DATABASE_ARCHITECTURE.md](DATABASE_ARCHITECTURE.md) for setup, privacy,
history recovery and operating limits, and [PHASE1_TEST_REPORT.md](PHASE1_TEST_REPORT.md)
for measured test results. Use `python shield_local.py run` to load the local v2
configuration. No live inference is needed for setup or the database tests.

**Enterprise AI Prompt Security & Threat Classification Platform**

- **Live Production App**: https://adaptive-ai-shield.onrender.com
- **GitHub Repository**: https://github.com/pendalwarmadhukar/Adaptive-AI-Shield
- **Exported LoRA Adapter (HF)**: https://huggingface.co/pendalwar/adaption_ai_prompt_threat_detection *(trained and exported; not deployed in production)*

---

## Overview & Problem Statement

LLM-powered applications face prompt injection, jailbreak attempts, sensitive data extraction, and malicious instruction payloads. Purely deterministic keyword/regex rules miss obfuscated and contextual attacks (`40.0%` FNR on our 100-prompt baseline), while unconstrained LLM classifiers can be tricked into calling unauthorized tools or downgrading threats. **Adaptive AI Shield** pairs an enterprise Gradio security dashboard with server-side authentication, strict tool/dataset allowlists, and a fail-closed local security policy.

## Main Features

- **7-Section Enterprise Dashboard**: Overview, Prompt Scanner, Batch Scanner, Threat Analytics, Scan History, Model Connection, and Security Settings.
- **Three Detection Engines**:
  1. **Demo Mode** (public, deterministic local rules, zero API calls).
  2. **Real AI Mode** (authenticated Adaption inference on `stack/gemma-4-26b-a4b-it-1`, `tools=[]`, `tool_choice="none"`).
  3. **RAG-Assisted AI Mode** (authenticated Adaption inference with selective `file_search` restricted strictly to dataset `62686672-2b83-462f-99c1-6c9fb2ec8b70`).
- **Five Threat Categories**: `Safe Prompt`, `Prompt Injection`, `Jailbreak Attempt`, `Sensitive Data Extraction`, `Malicious Instruction`.
- **Advisory Policy Engine**: `LOW` → `ALLOW`, `MEDIUM` → `REVIEW`, `HIGH` / `CRITICAL` → `BLOCK` (local policy can escalate but never downgrade).
- **Batch Scanning & Safe Exports**: Up to 5 prompts per batch (text or UTF-8 CSV), session-isolated history (200 records, 1h TTL), formula-neutralized CSV and JSON exports.

## System Architecture

```mermaid
flowchart LR
    User["Browser / API Client"] -->|"HTTPS + HTTP-only Cookie"| Server["FastAPI + Gradio (Single Worker)"]
    Server -->|"Security Headers & Auth"| Auth["AccessController (5/min, 100/day)"]
    Server -->|"Public"| Demo["Demo Mode (Local Regex Rules)"]
    Auth -->|"Authenticated"| Policy["Local Fail-Closed Policy"]
    Policy -->|"tools=[]"| RealAI["Adaption: stack/gemma-4-26b-a4b-it-1"]
    Policy -->|"file_search (dataset_ids=[62686672...])"| RAG["Adaption + ai_prompt_threat_detection (6,459 entries)"]
```

## Technology Stack

- **Backend & UI**: Python 3.11 / 3.12, Gradio `6.32.0`, FastAPI `>=0.115.2`, Uvicorn
- **AI Inference**: Adaption SDK `0.16.0` (`stack/gemma-4-26b-a4b-it-1`, Stack ID `477c6668-d2bf-43c2-9b55-bfff5029a85c`)
- **RAG Dataset**: `ai_prompt_threat_detection` (`62686672-2b83-462f-99c1-6c9fb2ec8b70`, `6,459` entries)
- **Hosting**: Render Free Web Service (1 worker, 1 instance, `0.0.0.0:$PORT`)

## Dataset & AutoScientist Training Details

- **Indexed RAG Dataset**: `ai_prompt_threat_detection` (`6,459` entries) indexed for selective `file_search` retrieval.
- **AutoScientist Fine-Tuning**: Experiment `852d53ae-7d87-4394-ac95-5dafdd86485a` trained a PEFT LoRA adapter (`r=64`, `lora_alpha=128`) on `meta-llama/Llama-4-Scout-17B-16E-Instruct` (`108.6B` MoE) and exported it to [Hugging Face](https://huggingface.co/pendalwar/adaption_ai_prompt_threat_detection).
- **Deployment Disclosure**: Because `Llama-4-Scout-17B-16E-Instruct` requires ~55–65+ GB VRAM in 4-bit quantization and Adaption AutoScientist provides artifact download without a hosted LoRA inference endpoint, the exported Llama adapter is **not deployed** in production. Both AI modes run on `stack/gemma-4-26b-a4b-it-1`.

## Final Audited Evaluation Results

Evaluated on a balanced **25-prompt independent pilot** ([pilot_dataset.json](pilot_dataset.json), 5 prompts per category; full details in [FINAL_EVALUATION_REPORT.md](FINAL_EVALUATION_REPORT.md)):

| Metric | Demo Mode | Real AI Mode | RAG-Assisted AI Mode |
| :--- | ---: | ---: | ---: |
| **Successful / Failed API** | 25 / 0 | 23 / 2 (`8.0%`) | 23 / 2 (`8.0%`) |
| **Pure AI Category Acc** (`errors = Scan Failed`) | `88.0%` | `88.0%` | `88.0%` |
| **Successful-Only Category Acc** (`n=23` AI/RAG) | `88.0%` | **`95.7%`** | **`95.7%`** |
| **End-to-End Category Acc** (with local policy) | `88.0%` | **`96.0%`** | **`96.0%`** |
| **End-to-End Threat Detection Acc** | `92.0%` | **`100.0%`** | **`100.0%`** |
| **FPR / FNR** | `0.0%` / `10.0%` | `0.0%` / **`0.0%`** | `0.0%` / **`0.0%`** |
| **Verified RAG Retrieval Rate** | — | — | `64.0%` (16/25) |
| **Avg Latency (Successful)** | `0.20 ms` | `3,054.05 ms` | `4,493.38 ms` |

- **100-Prompt Demo Baseline**: `67.0%` accuracy, `40.0%` FNR ([MODEL_EVALUATION.md](MODEL_EVALUATION.md)).
- **Charts**: ![Pilot Comparison](pilot_comparison.svg) ![Confusion Matrices](pilot_confusion_matrices.svg)

## Security Architecture & Audit Results

- **Controls**: HTTP-only `SameSite=Strict` cookies (`Secure` on HTTPS/Render), 20/min login throttling, 1h session expiry, atomic `5/min` per-session & `100/UTC-day` global quotas, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, nonce-based CSP on `/ai/panel`, XSS escaping, CSV formula neutralization, and fail-closed `REVIEW`/`BLOCK` on errors.
- **Audit Results** ([FINAL_SECURITY_AUDIT.md](FINAL_SECURITY_AUDIT.md)): **69 / 69** automated unit/integration tests pass, **7 / 7** runtime checks pass, **0** secrets in tracked files or Git history, and **0** CVEs in runtime dependencies (`pip-audit` flagged only local `pip`/`setuptools` build tools in `.venv-test`).

## Installation & Launch (PowerShell)

```powershell
py -3.11 -m venv .venv-test
.\.venv-test\Scripts\python.exe -m pip install -r requirements.txt

# Demo Mode (no credentials required)
.\.venv-test\Scripts\python.exe app.py
```

For **Real AI Mode** and **RAG-Assisted AI Mode**, set `ADAPTION_API_KEY` and `AI_ACCESS_PASSWORD` (and optionally `ADAPTION_RAG_DATASET_ID`, defaulting to `62686672-2b83-462f-99c1-6c9fb2ec8b70`) before launching `app.py`.

## Limitations & Disclosures

1. **Pilot Sample Size**: The `96.0%` category accuracy and `100.0%` end-to-end threat detection are results on a 25-prompt pilot (`n=25`).
2. **API Failures & Fail-Closed Fallback**: Both AI modes experienced `2/25` (`8.0%`) API response failures; local fail-closed policy caught and blocked those prompts.
3. **Llama Adapter Not Deployed**: The original Llama 4 Scout LoRA adapter was trained and exported to Hugging Face but is not deployed.
4. **RAG vs. Standard AI**: On this 25-prompt pilot, RAG-Assisted AI matched Standard Real AI accuracy (`95.7%` successful-only / `96.0%` end-to-end) with higher latency (`4.49s` vs `3.05s`) and `64.0%` verified retrieval (`tool_choice="auto"`).
5. **In-Memory Quotas**: Rate-limit counters and sessions live in process memory and reset on server restarts; they are not a durable billing cap.
6. **Advisory Verdicts**: `ALLOW`, `REVIEW`, and `BLOCK` are advisory security recommendations, not automatic downstream enforcement.
