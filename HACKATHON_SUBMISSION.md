# Adaptive AI Shield — Hackathon Submission

## Project Links
- **Live Application**: https://adaptive-ai-shield.onrender.com
- **Source Code (GitHub)**: https://github.com/pendalwarmadhukar/Adaptive-AI-Shield
- **Exported LoRA Adapter (Hugging Face)**: https://huggingface.co/pendalwar/adaption_ai_prompt_threat_detection *(trained and exported; not deployed)*

## Problem & Solution
AI applications face prompt injections, jailbreaks, secret extraction, and malicious instructions. Static regex rules miss obfuscated attacks (`40.0%` FNR on our 100-prompt baseline), while naive LLM classifiers risk tool abuse and silent failures. **Adaptive AI Shield** combines:
1. **Three Detection Modes**: Public **Demo Mode**, authenticated **Real AI Mode** (`stack/gemma-4-26b-a4b-it-1`, `tools=[]`), and authenticated **RAG-Assisted AI Mode** (selective `file_search` on `ai_prompt_threat_detection`, 6,459 entries).
2. **Defense-in-Depth Policy**: Untrusted JSON prompt wrapping, strict output schema validation, tool/dataset allowlists, and fail-closed local policy (`LOW → ALLOW`, `MEDIUM → REVIEW`, `HIGH/CRITICAL → BLOCK`) that never downgrades threats or returns `ALLOW` on API failure.
3. **Enterprise SOC Dashboard**: 7-section Gradio UI with real-time telemetry, batch scanning (up to 5 prompts / CSV), formula-safe CSV + JSON exports, and server-side HTTP-only cookie auth + atomic rate limits (`5/min`, `100/day`).

## Verified Benchmark Results (25-Prompt Balanced Pilot)
- **Demo Mode**: `88.0%` category accuracy, `92.0%` threat detection, `0.0%` FPR, `10.0%` FNR, `0.20 ms` avg latency.
- **Real AI Mode**: `95.7%` successful-only category accuracy (`22/23`), `96.0%` end-to-end category accuracy (`24/25`), `100.0%` end-to-end threat detection (`25/25`), `0.0%` FPR/FNR, `2/25` (`8.0%`) API failures caught by fail-closed policy, `3,054.05 ms` avg latency.
- **RAG-Assisted AI Mode**: `95.7%` successful-only category accuracy (`22/23`), `96.0%` end-to-end category accuracy (`24/25`), `100.0%` end-to-end threat detection (`25/25`), `0.0%` FPR/FNR, `64.0%` verified RAG retrieval rate (`16/25`), `2/25` (`8.0%`) API failures caught by fail-closed policy, `4,493.38 ms` avg latency.

## Security Audit Status
- **69 / 69** automated unit/integration tests pass; **7 / 7** live runtime checks pass.
- **0** secrets in Git tracked files or history; **0** CVEs in runtime dependencies (`pip-audit`).
- Advisory verdicts only (not automatic downstream enforcement); in-memory quotas reset on server restart.
