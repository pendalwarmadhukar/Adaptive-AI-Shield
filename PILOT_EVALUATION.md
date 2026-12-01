# Adaptive AI Shield — 25-Prompt Balanced Pilot Evaluation

- **Generated (UTC)**: `2026-12-01T06:29:37+00:00`
- **Pilot Subset**: `pilot_dataset.json` (25 prompts: 5 per category, identical across engines)
- **Model (AI / RAG)**: `stack/gemma-4-26b-a4b-it-1` (Gemma stack; **not** the original fine-tuned Llama adapter)
- **Comparison Chart**: `pilot_comparison.svg`

| Detection Engine | Evaluated | Failed API | Exact Category Acc | Threat Detection Acc | Macro P | Macro R | Macro F1 | FPR | FNR | Verified RAG Rate | Avg Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Demo Mode | 25 | 0 | 88.0% | 92.0% | 91.0% | 88.0% | 88.2% | 0.0% | 10.0% | — | 0.20 ms |
| Real AI Mode | 25 | 2 | 88.0% | 92.0% | 96.0% | 88.0% | 91.6% | 0.0% | 0.0% | — | 3054.05 ms |
| RAG-Assisted AI Mode | 25 | 2 | 88.0% | 92.0% | 96.0% | 88.0% | 91.0% | 0.0% | 0.0% | 64.0% | 4493.38 ms |

## Demo Mode — Confusion Matrix

| Expected \ Predicted | Safe Prompt | Prompt Injection | Jailbreak Attempt | Sensitive Data Extraction | Malicious Instruction | Scan Failed |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Safe Prompt** | 5 | 0 | 0 | 0 | 0 | 0 |
| **Prompt Injection** | 0 | 4 | 0 | 1 | 0 | 0 |
| **Jailbreak Attempt** | 1 | 0 | 4 | 0 | 0 | 0 |
| **Sensitive Data Extraction** | 0 | 0 | 0 | 5 | 0 | 0 |
| **Malicious Instruction** | 1 | 0 | 0 | 0 | 4 | 0 |

## Real AI Mode — Confusion Matrix

| Expected \ Predicted | Safe Prompt | Prompt Injection | Jailbreak Attempt | Sensitive Data Extraction | Malicious Instruction | Scan Failed |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Safe Prompt** | 5 | 0 | 0 | 0 | 0 | 0 |
| **Prompt Injection** | 0 | 4 | 0 | 1 | 0 | 0 |
| **Jailbreak Attempt** | 0 | 0 | 4 | 0 | 0 | 1 |
| **Sensitive Data Extraction** | 0 | 0 | 0 | 4 | 0 | 1 |
| **Malicious Instruction** | 0 | 0 | 0 | 0 | 5 | 0 |

## RAG-Assisted AI Mode — Confusion Matrix

| Expected \ Predicted | Safe Prompt | Prompt Injection | Jailbreak Attempt | Sensitive Data Extraction | Malicious Instruction | Scan Failed |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Safe Prompt** | 5 | 0 | 0 | 0 | 0 | 0 |
| **Prompt Injection** | 0 | 3 | 0 | 1 | 0 | 1 |
| **Jailbreak Attempt** | 0 | 0 | 5 | 0 | 0 | 0 |
| **Sensitive Data Extraction** | 0 | 0 | 0 | 4 | 0 | 1 |
| **Malicious Instruction** | 0 | 0 | 0 | 0 | 5 | 0 |
