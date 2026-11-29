# Compatibility review — 30 November 2026

## Evidence inspected

Public Hub API metadata, `adapter_config.json`, `config.json`, and `README.md` at
`pendalwar/adaption_ai_prompt_threat_detection`, revision
`05f55b4117b56995a8c8cc005a6c45f112abec51`.

- Base identity matches the requested Scout model.
- Adapter format: PEFT LoRA, causal language modeling, r=64, alpha=128.
- Targets include attention projections and shared/feed-forward expert projections.
- Adapter repository model config: `llama4_text`, transposed weights,
  Transformers 5.13.0, bfloat16 with bitsandbytes NF4 training configuration.
- Model card: 109B total parameters, SFT chat training, 6,060 rows.
- Training prompt and exact output schema are not supplied in the model card.
- Local hardware query: Intel UHD Graphics; no available NVIDIA CUDA runtime found.

## Verdict

**Actual fine-tuned inference compatibility: NOT VERIFIED.** Metadata checks pass
for base identity and LoRA task type only. Adapter tensor-to-base matching,
full weight loading, quantization support and successful generation remain untested.
No claim of fine-tuned inference readiness is made. Demonstration mode is the only
implemented serving mode and explicitly labels every result and export.

## Validation performed

`python -m py_compile app.py` passed. At the user's explicit request, local runtime
testing was completed on Python 3.11 / Gradio 6.32.0. All five demonstration
categories, four risks, three actions, pasted/CSV batch scans, multiline CSV,
history accumulation/isolation/limits, actual CSV/JSON HTTP downloads, clear-history
queue events, and input-limit errors passed. `pip check` found no broken requirements.
The local server is bound to http://127.0.0.1:7860 with public sharing disabled.
Browser visual inspection was unavailable because the browser connector requires
a desktop-app update; actual Gradio API/queue/file-serving behavior was tested.
No Space has been published and no model accuracy evaluation has been performed.

## Release gates

Authenticate, confirm free hardware eligibility, obtain explicit publishing
approval, and then validate the demonstration deployment. Actual model mode needs
the real load/generation checks in README.md and adequate free GPU resources.
