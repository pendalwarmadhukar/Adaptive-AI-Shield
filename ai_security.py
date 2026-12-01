"""Single-process, server-owned authentication and atomic inference quotas."""
from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
import os
import secrets
import threading
import time

COOKIE_NAME = "shield_ai_session"
MAX_PROMPT = 2000
MAX_BATCH = 5
SESSION_SECONDS = 3600


class AccessError(ValueError):
    """Safe, fixed messages suitable for the dashboard; never credential details."""


def validate_prompt(prompt):
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("Enter a non-empty prompt.")
    if len(prompt) > MAX_PROMPT:
        raise ValueError(f"Each prompt must be at most {MAX_PROMPT:,} characters; no text is truncated.")
    for name in ("AI_ACCESS_PASSWORD", "ADAPTION_API_KEY"):
        secret = os.environ.get(name)
        if secret and secret in prompt:
            raise ValueError("Do not submit server credentials as scan input.")


def redact_credentials(text):
    for name in ("AI_ACCESS_PASSWORD", "ADAPTION_API_KEY"):
        secret = os.environ.get(name)
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


class AccessController:
    def __init__(self, monotonic=time.monotonic, utcnow=lambda: datetime.now(timezone.utc)):
        self._clock = monotonic
        self._utcnow = utcnow
        self._lock = threading.Lock()
        self._sessions = {}
        self._login_attempts = deque()
        self._day = None
        self._daily_count = 0

    @staticmethod
    def _digest(text):
        return hashlib.sha256(text.encode("utf-8")).digest()

    def _configured_password(self):
        value = os.environ.get("AI_ACCESS_PASSWORD", "")
        if not value.strip():
            raise AccessError("Real AI access is disabled until AI_ACCESS_PASSWORD is configured.")
        return value

    def _session(self, token, now):
        password_digest = self._digest(self._configured_password())
        if not isinstance(token, str) or not 20 <= len(token) <= 128:
            raise AccessError("Sign in to use Real AI Mode.")
        key = self._digest(token)
        session = self._sessions.get(key)
        if (session is None or now >= session["expires"]
                or not hmac.compare_digest(session["password_digest"], password_digest)):
            self._sessions.pop(key, None)
            raise AccessError("AI session is missing or expired. Sign in again.")
        return session

    def login(self, password, existing_token=None):
        with self._lock:
            now = self._clock()
            expected = self._configured_password()
            while self._login_attempts and self._login_attempts[0] <= now - 60:
                self._login_attempts.popleft()
            if len(self._login_attempts) >= 20:
                raise AccessError("Too many sign-in attempts. Try again in one minute.")
            self._login_attempts.append(now)
            if (not isinstance(password, str) or len(password) > 1024
                    or not hmac.compare_digest(self._digest(password), self._digest(expected))):
                raise AccessError("Invalid AI access password.")
            if existing_token:
                try:
                    self._session(existing_token, now)
                    return existing_token  # Signing in again cannot reset this session's quota.
                except AccessError:
                    pass
            self._sessions = {k: v for k, v in self._sessions.items() if v["expires"] > now}
            if len(self._sessions) >= 1000:
                raise AccessError("Session capacity reached. Try again later.")
            token = secrets.token_urlsafe(32)
            self._sessions[self._digest(token)] = {
                "expires": now + SESSION_SECONDS,
                "password_digest": self._digest(expected), "requests": deque()}
            return token

    def require_session(self, token):
        with self._lock:
            self._session(token, self._clock())

    def reserve_request(self, token):
        """Charge attempts before network I/O; never refund errors or timeouts."""
        with self._lock:
            now = self._clock()
            session = self._session(token, now)
            day = self._utcnow().date()
            if day != self._day:
                self._day, self._daily_count = day, 0
            recent = session["requests"]
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= 5:
                raise AccessError("AI request limit reached: 5 requests per rolling minute per session.")
            if self._daily_count >= 100:
                raise AccessError("Daily AI request limit reached: 100 requests per UTC day.")
            recent.append(now)
            self._daily_count += 1

    def logout(self, token):
        with self._lock:
            if isinstance(token, str):
                self._sessions.pop(self._digest(token), None)

    def snapshot(self, token):
        """Return display-only state; never return tokens, hashes, or passwords."""
        with self._lock:
            now = self._clock()
            try:
                session = self._session(token, now)
            except AccessError:
                return {"state": "Session Expired" if token else "Locked", "authenticated": False,
                        "minute_remaining": None, "daily_remaining": None, "expires_in": 0}
            recent = sum(t > now - 60 for t in session["requests"])
            used = self._daily_count if self._day == self._utcnow().date() else 0
            return {"state": "Authenticated", "authenticated": True,
                    "minute_remaining": max(0, 5-recent), "daily_remaining": max(0, 100-used),
                    "expires_in": max(0, int(session["expires"]-now))}


import storage
if storage.enabled():
    from redis_security import RedisAccessController
    access = RedisAccessController()
else:
    access = AccessController()


def require_session(token):
    access.require_session(token)


def reserve_ai_request(token):
    access.reserve_request(token)


def request_token(request):
    # Use only the real HTTP cookie, never session_hash, gr.State, or request JSON.
    raw = getattr(request, "request", None)
    return raw.cookies.get(COOKIE_NAME) if raw is not None else None


def install_auth_routes(server):
    """Password is submitted via POST over HTTPS, never a URL or Gradio state."""
    from fastapi import Request
    from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
    from pathlib import Path
    from urllib.parse import parse_qs, urlsplit

    def same_origin(request):
        origin = request.headers.get("origin")
        return not origin or urlsplit(origin).netloc == request.headers.get("host")

    @server.get("/ai/history")
    async def persistent_history(request: Request):
        try:
            token = request.cookies.get(COOKIE_NAME)
            access.require_session(token)
            if not storage.enabled():
                return JSONResponse({"records": [], "persistent": False})
            return JSONResponse({"records": storage.history(token), "persistent": True},
                                headers={"Cache-Control": "no-store"})
        except (AccessError, storage.StorageError):
            return JSONResponse({"error": "History unavailable or access denied."}, status_code=403,
                                headers={"Cache-Control": "no-store"})

    @server.delete("/ai/history")
    async def delete_persistent_history(request: Request):
        if not same_origin(request):
            return JSONResponse({"error": "Invalid origin."}, status_code=403)
        try:
            token = request.cookies.get(COOKIE_NAME)
            access.require_session(token)
            if storage.enabled():
                storage.clear(token)
            return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
        except (AccessError, storage.StorageError):
            return JSONResponse({"error": "History unavailable or access denied."}, status_code=403)

    @server.get("/ai/status")
    async def status(request: Request):
        return JSONResponse(access.snapshot(request.cookies.get(COOKIE_NAME)),
                            headers={"Cache-Control": "no-store"})

    @server.get("/ai/panel", response_class=HTMLResponse)
    async def auth_panel():
        nonce = secrets.token_urlsafe(24)
        content = Path(__file__).with_name("auth_panel.html").read_text(encoding="utf-8")
        return HTMLResponse(content.replace("__NONCE__", nonce), headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; connect-src 'self'; "
                f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                "form-action 'self'; frame-ancestors 'self'; base-uri 'none'"})

    @server.get("/ai/login", response_class=HTMLResponse)
    async def login_form():
        return HTMLResponse('''<!doctype html><html><head><title>AI access</title></head>
<body><h1>Real AI Mode access</h1><p>Demo Mode remains public.</p>
<form method="post" action="/ai/login">
<label>AI access password <input type="password" name="password" required maxlength="1024" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form>
<form method="post" action="/ai/logout"><button type="submit">Sign out</button></form>
<a href="/">Return to dashboard</a></body></html>''', headers={"Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'"})

    @server.post("/ai/login")
    async def login(request: Request):
        if not same_origin(request):
            return HTMLResponse("Invalid sign-in origin.", status_code=403)
        if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
            return HTMLResponse("Use the sign-in form.", status_code=400)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 8192:
                return HTMLResponse("Sign-in request too large.", status_code=413)
        try:
            values = parse_qs(body.decode("utf-8"), max_num_fields=2)
            token = access.login(values.get("password", [""])[0], request.cookies.get(COOKIE_NAME))
        except (AccessError, ValueError, UnicodeError) as exc:
            if "application/json" in request.headers.get("accept", ""):
                message = str(exc) if isinstance(exc, AccessError) else "Invalid sign-in request."
                return JSONResponse({"ok": False, "message": message}, status_code=403,
                                    headers={"Cache-Control": "no-store"})
            return HTMLResponse("AI sign-in failed or temporarily limited. Check configuration and try again later.",
                                status_code=403, headers={"Cache-Control": "no-store"})
        response = (JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
                    if "application/json" in request.headers.get("accept", "") else
                    RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"}))
        response.set_cookie(COOKIE_NAME, token, max_age=SESSION_SECONDS, httponly=True,
                            secure=bool(os.environ.get("RENDER")) or request.url.scheme == "https",
                            samesite="strict", path="/")
        return response

    @server.post("/ai/logout")
    async def logout(request: Request):
        if not same_origin(request):
            return HTMLResponse("Invalid sign-out origin.", status_code=403)
        try:
            access.logout(request.cookies.get(COOKIE_NAME))
        except AccessError:
            return JSONResponse({"ok": False, "message": "Security storage is unavailable; sign-out was not completed."},
                                status_code=503, headers={"Cache-Control": "no-store"})
        response = (JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
                    if "application/json" in request.headers.get("accept", "") else
                    RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"}))
        response.delete_cookie(COOKIE_NAME, path="/")
        return response
