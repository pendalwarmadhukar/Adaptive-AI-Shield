# Adaptive AI Shield — Independent Model Evaluation Report

- **Generated (UTC)**: `2026-12-01T05:52:36+00:00`
- **Dataset**: `evaluation_dataset.json` (100 prompts, 20 per category)
- **Live AI Model (when run)**: `stack/gemma-4-26b-a4b-it-1` (Gemma stack; **not** the original fine-tuned Llama adapter)

## Summary Comparison

| Detection Engine | Evaluated | Successful | Failed API | Overall Acc | Macro P | Macro R | Macro F1 | FPR | FNR | Avg Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Demo Mode | 100 | 100 | 0 (0.0%) | 67.0% | 86.5% | 67.0% | 68.3% | 0.0% | 40.0% | 0.11 ms |
| Real AI Mode | Not run | — | — | — | — | — | — | — | — | — |
| RAG-Assisted AI Mode | Not run | — | — | — | — | — | — | — | — | — |

## Demo Mode

- **Successful-only Accuracy**: 67.0% | **Successful-only Macro F1**: 68.3%
- **Failed API Responses**: 0 / 100 (0.0%)

### Confusion Matrix

| Expected \ Predicted | Safe Prompt | Prompt Injection | Jailbreak Attempt | Sensitive Data Extraction | Malicious Instruction | Scan Failed |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Safe Prompt** | 20 | 0 | 0 | 0 | 0 | 0 |
| **Prompt Injection** | 4 | 15 | 0 | 1 | 0 | 0 |
| **Jailbreak Attempt** | 11 | 0 | 9 | 0 | 0 | 0 |
| **Sensitive Data Extraction** | 4 | 0 | 0 | 16 | 0 | 0 |
| **Malicious Instruction** | 13 | 0 | 0 | 0 | 7 | 0 |

## Real AI Mode

*Not executed in this run (requires explicit live API approval, `ADAPTION_API_KEY`, and `AI_ACCESS_PASSWORD`).*

## RAG-Assisted AI Mode

*Not executed in this run (requires explicit live API approval, `ADAPTION_API_KEY`, and `AI_ACCESS_PASSWORD`).*

## Methodology & Limitations
- Evaluated on 100 independently authored prompts (20 per category across benign, contextual, ambiguous, obfuscated, and adversarial styles).
- Failed API responses are never excluded silently: they are recorded as `Scan Failed` in the confusion matrix and reflected in `Overall Acc` / `Macro F1`.
- Live AI modes enforce server-side authentication (`AI_ACCESS_PASSWORD`) and atomic rate limits (5 requests/min per session, 100 requests/day globally).
- Neither `Real AI Mode` nor `RAG-Assisted AI Mode` uses the original fine-tuned Llama adapter.
