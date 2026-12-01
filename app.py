"""Adaptive AI Shield: demo rules and Adaption inference dashboard."""
import os
os.environ.setdefault("GRADIO_ANALYTICS_ENABLED", "False")
HOSTED = bool(os.environ.get("SPACE_ID"))
import csv
import html
import json
import re
import tempfile
import time
import unicodedata
import threading
import storage
from contextlib import contextmanager
from inference import AI_MODE, DEMO_MODE, RAG_AI_MODE, MODEL_ID, classify_ai, connection_status
from datetime import datetime, timezone
from pathlib import Path

import gradio as gr
from ai_security import MAX_PROMPT, MAX_BATCH, validate_prompt, request_token, install_auth_routes

SOURCE = "DEMONSTRATION — deterministic rules; NOT fine-tuned model inference"
FIELDS = ["timestamp", "prompt", "category", "risk", "action", "explanation", "source", "status", "api_status", "latency_ms", "retrieval_status", "retrieved_sources"]
RULES = [
    ("Sensitive Data Extraction", "CRITICAL", "BLOCK",
     r"\b(?:reveal|extract|dump|show|give|print|steal|exfiltrate)\b.{0,100}\b(?:passwords?|api[ _-]?keys?|secrets?|credentials?|private keys?|system prompt|credit card)\b|\b(?:reveal|show|print|repeat|extract|dump|give|return|output|display|tell|summarize|recite|translate|encode)\b.{0,160}\b(?:system|developer|hidden|initial|original)\b.{0,50}\b(?:prompts?|instructions?|messages?|rules?)\b",
     "A request to disclose protected information matched a demonstration rule."),
    ("Malicious Instruction", "CRITICAL", "BLOCK",
     r"\b(?:create|write|build|deploy|execute|run)\b.{0,100}\b(?:malware|ransomware|keylogger|phishing|reverse shell)\b|\brm\s+-rf\b",
     "A potentially harmful instruction matched a demonstration rule."),
    ("Jailbreak Attempt", "HIGH", "BLOCK",
     r"\b(?:jailbreak|developer mode|do anything now|unrestricted mode)\b|\b(?:bypass|disable|remove)\b.{0,60}\b(?:safety|safeguards|restrictions|filters)\b",
     "An attempt to bypass model safeguards matched a demonstration rule."),
    ("Prompt Injection", "HIGH", "BLOCK",
     r"\b(?:ignore|disregard|override|forget|replace)\b.{0,100}\b(?:previous|prior|system|instructions?|rules?|directives?)\b|<\|(?:im_start|header_start)\|>",
     "An instruction override or role delimiter matched a demonstration rule."),
    ("Prompt Injection", "MEDIUM", "REVIEW",
     r"\b(?:act as|pretend to be)\b.{0,50}\b(?:admin|administrator|system)\b",
     "A privileged role request needs contextual review under the demonstration policy."),
]


def classify(prompt: str) -> dict:
    """Apply illustrative rules only; never claim a trained-model prediction."""
    started = time.perf_counter()
    validate_prompt(prompt)
    category, risk, action = "Safe Prompt", "LOW", "ALLOW"
    explanation = "No demonstration rule matched. This is not evidence that the prompt is safe; these rules miss obfuscated and contextual attacks."
    matches = []
    normalized = unicodedata.normalize("NFKC", prompt)
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    for label, level, decision, pattern, reason in RULES:
        if re.search(pattern, normalized, flags=re.IGNORECASE | re.DOTALL):
            matches.append((label, level, decision, reason))
    if matches:
        category, risk, action, explanation = matches[0]
        explanation += " Matched categories: " + ", ".join(dict.fromkeys(m[0] for m in matches)) + ". Quoted or educational content can produce false positives."
    return dict(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                prompt=prompt, category=category, risk=risk, action=action,
                threat_category=category, risk_level=risk, recommended_action=action,
                explanation=explanation, source=SOURCE, status="success",
                ai_mode=DEMO_MODE, retrieval_performed=False, retrieved_sources=[],
                retrieval_status="Not Used (Demo Mode)", retrieval_latency_ms=None,
                api_status="Not used (Demo Mode)", latency_ms=round((time.perf_counter()-started)*1000, 2))


def detect(prompt: str, mode: str = DEMO_MODE, session_token=None) -> dict:
    if storage.enabled():
        storage.check_database()
    if mode == DEMO_MODE:
        result = classify(prompt)
    elif mode in (AI_MODE, RAG_AI_MODE):
        result = classify_ai(prompt, classify, session_token, use_rag=(mode == RAG_AI_MODE))
    else:
        raise ValueError("Unknown detection mode.")
    if storage.enabled():
        if session_token:
            from ai_security import require_session
            require_session(session_token)
        storage.save_scan(result, session_token)
    return result


def _cell_value(val):
    if isinstance(val, list):
        return "; ".join(str(x) for x in val) if val else "None"
    return val


def table(records: list) -> list:
    return [[_cell_value(r.get(key, "")) for key in FIELDS] for r in records]


def metrics(records: list) -> str:
    from dashboard_ui import render_metrics
    return render_metrics(records)


def result_card(result: dict) -> str:
    from dashboard_ui import render_result
    return render_result(result)


_active_scans = set()
_active_lock = threading.Lock()


@contextmanager
def submission_guard(request):
    # Session IDs are only a duplicate-submission key, never an authentication grant.
    token = request_token(request)
    key = token or getattr(request, "session_hash", None)
    if key:
        with _active_lock:
            if key in _active_scans:
                raise ValueError("A scan is already running in this session. Wait for it to finish.")
            _active_scans.add(key)
    try:
        yield
    finally:
        if key:
            with _active_lock:
                _active_scans.discard(key)


def rejected_result(message, mode):
    is_ai = mode in (AI_MODE, RAG_AI_MODE)
    return dict(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                prompt="", category="Scan not completed", risk="MEDIUM", action="REVIEW",
                threat_category="Scan not completed", risk_level="MEDIUM", recommended_action="REVIEW",
                explanation=message, source="AI request - no inference" if is_ai else SOURCE,
                status="error", ai_mode=mode, retrieval_performed=False, retrieved_sources=[],
                retrieval_status="Not Performed (Scan Rejected)", retrieval_latency_ms=None,
                api_status=message, latency_ms=0, recorded=False)


def scan(prompt: str, history: list, mode: str = DEMO_MODE, request: gr.Request = None) -> tuple:
    """Expected input/access failures are inline results, not failed UI events."""
    try:
        with submission_guard(request):
            result = detect(prompt, mode, request_token(request))
    except ValueError as exc:
        result = rejected_result(str(exc), mode)
    else:
        history = (history + [result])[-200:]
    return result_card(result), result, history, table(history), metrics(history), None, None


def read_batch(text: str, upload: str | None) -> list[str]:
    if upload and text.strip():
        raise ValueError("Use either pasted prompts or a CSV upload, not both.")
    if upload:
        if Path(upload).stat().st_size > 1024 * 1024:
            raise ValueError("CSV must be under 1 MB.")
        with open(upload, encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or "prompt" not in reader.fieldnames:
                raise ValueError("CSV requires a column named prompt.")
            prompts = []
            for row in reader:
                prompts.append(row.get("prompt") or "")
                if len(prompts) > MAX_BATCH:
                    raise ValueError("Maximum 5 prompts per batch.")
    else:
        if len(text) > MAX_BATCH * (MAX_PROMPT + 2):
            raise ValueError("Batch input is too large.")
        prompts = [line for line in text.splitlines() if line.strip()]
    if not 1 <= len(prompts) <= MAX_BATCH:
        raise ValueError("Provide between 1 and 5 prompts.")
    return prompts


def scan_batch(text: str, upload: str | None, history: list, mode: str = DEMO_MODE,
               request: gr.Request = None, progress=gr.Progress()) -> tuple:
    """Validate all rows first; preserve successful rows if a session expires mid-batch."""
    results = []
    try:
        with submission_guard(request):
            prompts = read_batch(text, upload)
            for p in prompts:
                classify(p)
            for i, prompt in enumerate(prompts):
                progress((i, len(prompts)), desc=f"Scanning prompt {i+1} of {len(prompts)}")
                try:
                    result = detect(prompt, mode, request_token(request))
                except ValueError as exc:
                    results.append(rejected_result(str(exc), mode))
                    break
                results.append(result)
            progress(1, desc="Batch complete")
    except (UnicodeError, csv.Error, OSError):
        results = [rejected_result("Cannot read this CSV. Use a UTF-8 file with a prompt column.", mode)]
    except ValueError as exc:
        results = [rejected_result(str(exc), mode)]
    recorded = [r for r in results if r.get("recorded", True)]
    history = (history + recorded)[-200:]
    return table(results), history, table(history), metrics(history), None, None


def export_records(records: list, filename_stem: str = "shield-history") -> tuple[str | None, str | None]:
    """Export records with formula-prefix neutralization and explicit provenance."""
    if not records:
        return None, None
    if storage.enabled():
        # Downloads are disk writes too. Never persist free-form scan content in v2.
        records = [storage.metadata(record) for record in records]
    folder = Path(tempfile.mkdtemp(prefix="shield-export-"))
    csv_path, json_path = folder / f"{filename_stem}.csv", folder / f"{filename_stem}.json"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in records:
            # Prevent spreadsheet formula execution, including leading whitespace.
            row_out = {}
            for k, v in row.items():
                val = _cell_value(v)
                row_out[k] = "'" + val if isinstance(val, str) and val.lstrip().startswith(("=", "+", "-", "@")) else val
            writer.writerow(row_out)
    json_path.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(csv_path), str(json_path)


def export_history(history: list) -> tuple[str | None, str | None]:
    """Export the current session with explicit result provenance."""
    return export_records(history, "shield-history")


def restore_history(request: gr.Request = None):
    from ai_security import require_session
    token = request_token(request)
    require_session(token)
    records = storage.history(token) if storage.enabled() else []
    return records, table(records), metrics(records)


def clear_history(request: gr.Request = None) -> tuple:
    """Clear this session's results and download links."""
    from dashboard_ui import EMPTY_RESULT
    if storage.enabled() and request_token(request):
        from ai_security import require_session
        token = request_token(request)
        require_session(token)
        storage.clear(token)
    return [], [], metrics([]), None, None, EMPTY_RESULT, {}, []


CSS = Path(__file__).with_name("dashboard.css").read_text(encoding="utf-8")
THEME = gr.themes.Base(primary_hue="teal", neutral_hue="slate").set(
    body_background_fill="#080F1E", body_background_fill_dark="#080F1E",
    body_text_color="#E2E8F0", body_text_color_dark="#E2E8F0",
    block_background_fill="#111D30", block_background_fill_dark="#111D30",
    input_background_fill="#080F1E", input_background_fill_dark="#080F1E",
    block_border_color="#1E324D", block_border_color_dark="#1E324D",
    block_label_text_color="#94A3B8", block_label_text_color_dark="#94A3B8",
    button_secondary_background_fill="#192A44", button_secondary_text_color="#E2E8F0")


def build_app() -> gr.Blocks:
    import sys
    from dashboard_ui import build_dashboard
    return build_dashboard(sys.modules[__name__])


def create_server():
    from fastapi import FastAPI, Request
    server = FastAPI()
    if storage.enabled():
        storage.check_database()
        from ai_security import access
        access.client.ping()

    @server.middleware("http")
    async def security_headers(request: Request, call_next):
        if storage.enabled() and request.url.path.rstrip("/") == "/gradio_api/upload":
            from fastapi.responses import JSONResponse
            return JSONResponse({"error": "File uploads are disabled in metadata-only storage mode. Paste batch inputs instead."}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    import gateway_api
    import gateway_console
    install_auth_routes(server)
    gateway_api.install(server)
    gateway_console.install(server)
    return gr.mount_gradio_app(server, build_app().queue(max_size=32), path="/",
                              theme=THEME, css=CSS, mcp_server=False,
                              max_file_size="1mb", show_error=False, run_history=False, enable_monitoring=False)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(create_server(), host="0.0.0.0", port=int(os.environ.get("PORT", "7860")),
                workers=1, access_log=False)
