"""Independent localhost chatbot application; every message goes through the Shield API."""
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="Shield Protected Demo Chatbot")


class Chat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=8000)


@app.get("/", response_class=HTMLResponse)
def index():
    nonce = secrets.token_urlsafe(24)
    html = Path(__file__).with_name("protected_chatbot.html").read_text(encoding="utf-8")
    html = html.replace("<style>", f'<style nonce="{nonce}">').replace("<script>", f'<script nonce="{nonce}">')
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": f"default-src 'none'; connect-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'"})


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({"error": "Invalid chat request."}, status_code=422)


@app.post("/chat")
def chat(body: Chat, request: Request):
    base = os.environ.get("SHIELD_GATEWAY_URL", "http://127.0.0.1:7860")
    url = urlsplit(base)
    if url.scheme != "http" or url.hostname != "127.0.0.1" or url.port != 7860 or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment:
        return JSONResponse({"error": "Local gateway URL is not allowed."}, status_code=503)
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc != request.headers.get("host"):
        return JSONResponse({"error": "Invalid origin."}, status_code=403)
    key = request.headers.get("authorization", "")
    try:
        response = httpx.post(base.rstrip("/") + "/api/v1/gateway/chat", timeout=20, follow_redirects=False,
                              headers={"Authorization": key}, json={"messages": [{"role": "user", "content": body.message}]})
        return JSONResponse(response.json(), status_code=response.status_code, headers={"Cache-Control": "no-store"})
    except (httpx.HTTPError, ValueError):
        return JSONResponse({"decision": "REVIEW", "forwarded": False, "error": "Gateway unavailable."}, status_code=503)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=7861, access_log=False)
