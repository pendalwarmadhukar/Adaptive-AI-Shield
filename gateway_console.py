"""Local, same-origin gateway management UI; no credentials embedded in HTML."""
from pathlib import Path
import secrets
from fastapi.responses import HTMLResponse


def install(server):
    @server.get("/gateway/console", response_class=HTMLResponse, include_in_schema=False)
    def console():
        nonce = secrets.token_urlsafe(24)
        content = Path(__file__).with_name("gateway_console.html").read_text(encoding="utf-8")
        return HTMLResponse(content.replace("__NONCE__", nonce), headers={"Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; connect-src 'self'; "
                f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"})
