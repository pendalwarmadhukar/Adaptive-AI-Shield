# Adaptive AI Shield — Release Notes

## Release Highlights (Hackathon Release)

### Enterprise Dashboard & UX
- Rebuilt the Gradio workspace into a 7-section enterprise SOC interface (**Overview**, **Prompt Scanner**, **Batch Scanner**, **Threat Analytics**, **Scan History**, **Model Connection**, **Security Settings**).
- Added 7 live session metric cards, distribution charts, history search/filters, confirmation-gated history clearing, and a Show/Hide password toggle in `/ai/panel`.
- Eliminated `gr.Error` popups via inline `rejected_result` verdicts and safe DataFrame normalization.

### Detection Engines & Selective RAG
- **Demo Mode**: Public deterministic rule engine (`0.20 ms` avg pilot latency, `0%` FPR).
- **Real AI Mode**: Authenticated Adaption inference on `stack/gemma-4-26b-a4b-it-1` with all tools disabled (`tools=[]`, `tool_choice="none"`).
- **RAG-Assisted AI Mode**: Authenticated Adaption inference with selective `file_search` restricted strictly to `ai_prompt_threat_detection` (`62686672-2b83-462f-99c1-6c9fb2ec8b70`, `6,459` entries, `max_tool_calls=2`), displaying verified reference records and retrieval status.

### Security & Verification
- Added FastAPI middleware setting `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin` across all routes while preserving CSP, `Cache-Control: no-store`, and HTTP-only `SameSite=Strict` cookies.
- Verified **69 / 69** unit/integration tests, **7 / 7** runtime checks, **0** secrets in tracked files or Git history, and **0** CVEs in runtime dependencies (`pip-audit`).

### Known Limitations
- End-to-end `96.0%` category accuracy and `100.0%` threat detection are from a 25-prompt balanced pilot (`2/25` AI API failures handled by fail-closed local policy).
- Exported Llama 4 Scout LoRA adapter (`pendalwar/adaption_ai_prompt_threat_detection`) is not deployed in production.
- Rate limits (`5/min`, `100/day`) are in-memory and reset on server restarts; verdicts are advisory only.
