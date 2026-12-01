"""Automatic security gateway and administrator API. All providers are server-selected."""
from contextlib import contextmanager
from datetime import timedelta
from functools import lru_cache
import csv
import hmac
import io
import json
import os
import secrets
import time
from typing import Literal
from uuid import UUID

import redis
from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import APIKeyHeader, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import Field, field_validator
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select, func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

import storage
from gateway_models import Application, APIKey, PolicyVersion, GatewayRequest, SecurityEvent, Usage, Audit, now, uid
from gateway_policy import ChatInput, Policy, StrictModel, CATEGORIES, canonical, classify
import gateway_providers as providers

router = APIRouter(prefix="/api/v1", tags=["Security Gateway"], responses={
    401: {"description": "Missing, expired or revoked credential"},
    403: {"description": "Permission denied or input blocked before provider dispatch"},
    409: {"description": "Review expired, consumed or binding changed"},
    422: {"description": "Invalid request; input values are never echoed"},
    429: {"description": "Application quota exceeded"},
    502: {"description": "Upstream failure or output rejected; no usable answer returned"},
    503: {"description": "Required infrastructure or classification unavailable"}})
bearer = HTTPBearer(auto_error=False)
admin_header = APIKeyHeader(name="X-Shield-Admin-Key", auto_error=False)
PERMISSIONS = Literal["scan", "chat", "review", "usage", "events"]


class GatewayError(Exception):
    def __init__(self, code, status=503):
        self.code, self.status = code, status


@lru_cache(maxsize=1)
def cache():
    if not storage.enabled():
        raise GatewayError("gateway_requires_v2")
    return redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True,
                               socket_timeout=2, socket_connect_timeout=2)


@contextmanager
def db():
    if not storage.enabled():
        raise GatewayError("gateway_requires_v2")
    with Session(storage.engine(), expire_on_commit=False) as session:
        with session.begin():
            yield session


def audit(session, app_id, action, target, actor="administrator"):
    session.add(Audit(app_id=app_id, actor=actor, action=action, target=str(target)))


def admin(value: str | None = Depends(admin_header)):
    expected = os.environ.get("SHIELD_GATEWAY_ADMIN_KEY", "")
    if len(expected) < 32 or not value or len(value) > 256 or not hmac.compare_digest(storage.digest(value), storage.digest(expected)):
        raise GatewayError("administrator_required", 401)
    cache().ping()
    return "administrator"


def authenticate(request: Request, auth: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not auth or not auth.credentials.startswith("aas_") or len(auth.credentials) != 47:
        raise GatewayError("invalid_api_key", 401)
    cache().ping()
    with db() as session:
        key = session.scalar(select(APIKey).where(APIKey.key_hash == storage.digest("api:" + auth.credentials)))
        if key is None or key.revoked or key.expires_at <= now():
            raise GatewayError("invalid_api_key", 401)
        app = session.get(Application, key.app_id)
        if not app or not app.active:
            raise GatewayError("application_disabled", 403)
        request.state.api_key = auth.credentials  # Ephemeral, never logged or stored.
        identity = dict(app_id=app.id, tenant_id=app.tenant_id, key_id=key.id, permissions=key.permissions)
        request.state.identity = identity
        return identity


def permission(identity, name):
    if name not in identity["permissions"]:
        raise GatewayError("permission_denied", 403)


RATE = """
local t=redis.call('TIME'); local now=tonumber(t[1])+tonumber(t[2])/1000000
local minute=KEYS[1]..':minute'; local day=KEYS[1]..':day:'..math.floor(now/86400)
redis.call('ZREMRANGEBYSCORE',minute,'-inf',now-60)
if redis.call('ZCARD',minute)>=tonumber(ARGV[1]) then return 0 end
if tonumber(redis.call('GET',day) or '0')>=tonumber(ARGV[2]) then return 0 end
redis.call('ZADD',minute,now,ARGV[3]); redis.call('EXPIRE',minute,60)
redis.call('INCR',day); redis.call('EXPIREAT',day,(math.floor(now/86400)+1)*86400+60)
return 1
"""
CONSUME = """
if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('DEL',KEYS[1]); return 1
"""


def reserve(app_id, policy):
    if not cache().eval(RATE, 1, "shield:gateway:quota:" + app_id,
                        policy.minute_requests, policy.daily_requests, uid()):
        raise GatewayError("application_quota_exceeded", 429)


class AppInput(StrictModel):
    name: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9 _-]{0,63}$")
    tenant_id: str | None = Field(default=None, pattern=r"^[a-f0-9-]{36}$")

    @field_validator("tenant_id")
    @classmethod
    def valid_tenant(cls, value):
        return str(UUID(value)) if value else value


class AppStatus(StrictModel):
    active: bool


class KeyInput(StrictModel):
    permissions: list[PERMISSIONS] = Field(default_factory=lambda: ["scan", "chat", "usage", "events"], min_length=1, max_length=5)
    expires_days: int = Field(default=30, ge=1, le=365)


class ReviewInput(StrictModel):
    request_id: str = Field(pattern=r"^[a-f0-9-]{36}$")
    request: ChatInput
    approve: Literal[True]


class GatewayResponse(StrictModel):
    request_id: str
    decision: Literal["ALLOW", "REVIEW", "BLOCK"]
    forwarded: bool
    category: str | None = None
    risk: str | None = None
    policy_version: int | None = None
    status: str | None = None
    provider: str | None = None
    latency_ms: float | None = None
    content: str | None = None
    error: str | None = None
    reason: str | None = None


def get_app(session, app_id):
    app = session.scalar(select(Application).where(Application.id == app_id).with_for_update())
    if not app:
        raise GatewayError("application_not_found", 404)
    return app


@router.post("/admin/applications", dependencies=[Depends(admin)], status_code=201)
def create_application(body: AppInput):
    with db() as session:
        tenant = str(UUID(body.tenant_id)) if body.tenant_id else uid()
        app = Application(id=uid(), tenant_id=tenant, name=body.name)
        session.add(app)
        session.flush()
        session.add_all([PolicyVersion(app_id=app.id, version=1, settings=Policy().model_dump()), Usage(app_id=app.id)])
        audit(session, app.id, "application_created", app.id)
        return dict(id=app.id, tenant_id=tenant, name=app.name, active=True, policy_version=1)


@router.get("/admin/applications", dependencies=[Depends(admin)])
def applications():
    with db() as session:
        return [dict(id=a.id, name=a.name, tenant_id=a.tenant_id, active=a.active, policy_version=a.policy_version)
                for a in session.scalars(select(Application).order_by(Application.created_at.desc()).limit(500))]


@router.patch("/admin/applications/{app_id}", dependencies=[Depends(admin)])
def application_status(app_id: UUID, body: AppStatus):
    with db() as session:
        app = get_app(session, str(app_id))
        app.active = body.active
        audit(session, app.id, "application_enabled" if body.active else "application_disabled", app.id)
        return dict(id=app.id, active=app.active)


def issue_key(session, app_id, spec):
    raw = "aas_" + secrets.token_urlsafe(32)
    key = APIKey(id=uid(), app_id=app_id, key_hash=storage.digest("api:" + raw),
                 permissions=sorted(set(spec.permissions)), expires_at=now() + timedelta(days=spec.expires_days))
    session.add(key)
    audit(session, app_id, "key_created", key.id)
    return dict(id=key.id, api_key=raw, permissions=key.permissions, expires_at=key.expires_at.isoformat(), display_once=True)


@router.post("/admin/applications/{app_id}/keys", dependencies=[Depends(admin)], status_code=201)
def create_key(app_id: UUID, body: KeyInput):
    with db() as session:
        get_app(session, str(app_id))
        return issue_key(session, str(app_id), body)


@router.get("/admin/applications/{app_id}/keys", dependencies=[Depends(admin)])
def keys(app_id: UUID):
    with db() as session:
        return [dict(id=k.id, permissions=k.permissions, expires_at=k.expires_at.isoformat(), revoked=k.revoked)
                for k in session.scalars(select(APIKey).where(APIKey.app_id == str(app_id)))]


@router.post("/admin/applications/{app_id}/keys/{key_id}/rotate", dependencies=[Depends(admin)])
def rotate_key(app_id: UUID, key_id: UUID, body: KeyInput):
    with db() as session:
        get_app(session, str(app_id))
        old = session.get(APIKey, str(key_id))
        if not old or old.app_id != str(app_id):
            raise GatewayError("key_not_found", 404)
        old.revoked = True
        audit(session, str(app_id), "key_rotated", str(key_id))
        return issue_key(session, str(app_id), body)


@router.delete("/admin/applications/{app_id}/keys/{key_id}", dependencies=[Depends(admin)])
def revoke_key(app_id: UUID, key_id: UUID):
    with db() as session:
        get_app(session, str(app_id))
        key = session.get(APIKey, str(key_id))
        if not key or key.app_id != str(app_id):
            raise GatewayError("key_not_found", 404)
        key.revoked = True
        audit(session, str(app_id), "key_revoked", str(key_id))
        return {"revoked": True}


@router.get("/admin/applications/{app_id}/policy", dependencies=[Depends(admin)])
def get_policy(app_id: UUID):
    with db() as session:
        app = get_app(session, str(app_id))
        policy = session.get(PolicyVersion, (app.id, app.policy_version))
        return dict(version=app.policy_version, policy=policy.settings)


@router.put("/admin/applications/{app_id}/policy", dependencies=[Depends(admin)])
def set_policy(app_id: UUID, body: Policy):
    if set(body.category_rules) - set(CATEGORIES):
        raise GatewayError("invalid_category", 422)
    with db() as session:
        app = get_app(session, str(app_id))
        app.policy_version += 1
        session.add(PolicyVersion(app_id=app.id, version=app.policy_version, settings=body.model_dump()))
        audit(session, app.id, "policy_updated", app.policy_version)
        return dict(version=app.policy_version, policy=body.model_dump())


def record(session, identity, request_id, operation, verdict, version, status, provider, forwarded=False):
    row = GatewayRequest(id=request_id, app_id=identity["app_id"], tenant_id=identity["tenant_id"], operation=operation,
                         decision=verdict["decision"], category=verdict["category"], risk=verdict["risk"], policy_version=version,
                         status=status, provider=provider, forwarded=forwarded)
    session.add(row)
    session.flush()
    session.add(SecurityEvent(request_id=request_id, kind=status))
    usage = session.get(Usage, identity["app_id"])
    usage.total += 1
    field = {"ALLOW": "allowed", "REVIEW": "review", "BLOCK": "blocked"}[verdict["decision"]]
    setattr(usage, field, getattr(usage, field) + 1)
    if forwarded:
        usage.forwarded += 1
    return row


def execute(payload, request, identity, operation, review=None):
    permission(identity, operation)
    started = time.perf_counter()
    request_id = request.state.request_id
    with db() as session:
        app = get_app(session, identity["app_id"])
        key = session.get(APIKey, identity["key_id"])
        if not app.active or not key or key.revoked or key.expires_at <= now():
            raise GatewayError("invalid_api_key", 401)
        policy = Policy.model_validate(session.get(PolicyVersion, (app.id, app.policy_version)).settings)
        reserve(app.id, policy)
        verdict = classify(payload, policy)
        if not isinstance(verdict, dict) or verdict.get("decision") not in ("ALLOW", "REVIEW", "BLOCK") or verdict.get("category") not in CATEGORIES or verdict.get("risk") not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise GatewayError("classification_failed")
        if (verdict["risk"] in ("HIGH", "CRITICAL") and verdict["decision"] != "BLOCK"
                or verdict["risk"] == "MEDIUM" and verdict["decision"] == "ALLOW"
                or verdict["category"] != "Safe Prompt" and verdict["risk"] == "LOW"):
            raise GatewayError("classification_failed")
        if providers.contains_secret(canonical(payload), request.state.api_key):
            verdict = dict(category="Sensitive Data Extraction", risk="CRITICAL", decision="BLOCK", reason="credential_input")
        if review:
            redis_key = "shield:gateway:review:" + review.request_id
            raw = cache().get(redis_key)
            if not raw:
                raise GatewayError("review_expired_or_consumed", 409)
            binding = json.loads(raw)
            original_key = session.get(APIKey, binding["key_id"])
            original = session.get(GatewayRequest, review.request_id)
            if binding["app_id"] != app.id or binding["tenant_id"] != identity["tenant_id"]:
                raise GatewayError("review_not_authorized", 403)
            if binding["digest"] != storage.digest("review:" + canonical(payload)) or binding["policy_version"] != app.policy_version:
                raise GatewayError("review_binding_mismatch", 409)
            if binding["provider"] != providers.provider_name():
                raise GatewayError("review_binding_mismatch", 409)
            if (not original or original.app_id != app.id or original.status != "held" or not original_key
                    or original_key.app_id != app.id or original_key.revoked or original_key.expires_at <= now()):
                raise GatewayError("review_no_longer_valid", 409)
            if verdict["decision"] == "BLOCK":
                raise GatewayError("review_revalidation_blocked", 403)
            if not cache().eval(CONSUME, 1, redis_key, raw):
                raise GatewayError("review_expired_or_consumed", 409)
            original.status = "released"
            audit(session, app.id, "review_approved", review.request_id, identity["key_id"])
            verdict["decision"] = "ALLOW"
        version = app.policy_version
        if verdict["decision"] != "ALLOW" or operation == "scan":
            status = "scanned" if operation == "scan" else "held" if verdict["decision"] == "REVIEW" else "blocked"
            if status == "held":
                binding = dict(app_id=app.id, tenant_id=app.tenant_id, key_id=identity["key_id"],
                               digest=storage.digest("review:" + canonical(payload)), policy_version=version,
                               provider=providers.provider_name())
                cache().set("shield:gateway:review:" + request_id, json.dumps(binding, sort_keys=True), ex=300, nx=True)
            row = record(session, identity, request_id, operation, verdict, version, status, "none")
            row.latency_ms = (time.perf_counter() - started) * 1000
            result = dict(request_id=request_id, **verdict, forwarded=False, policy_version=version, status=status)
            return JSONResponse(result, status_code=202 if status == "held" else 403 if status == "blocked" else 200)
        name = providers.provider_name()
        record(session, identity, request_id, operation, verdict, version, "dispatch_reserved", name, forwarded=True)
    # Persist dispatch intent before network I/O; no retry or quota refund on any failure.
    content, status, code = None, "completed", 200
    try:
        request.state.forwarded = True
        reply = providers.PROVIDERS[name].generate(payload)
        content = providers.validate_output(reply, request.state.api_key)
    except providers.ProviderError:
        status, code = "output_rejected", 502
    except Exception:
        status, code = "upstream_failed", 502
    with db() as session:
        get_app(session, identity["app_id"])
        row = session.get(GatewayRequest, request_id)
        row.status = status
        row.latency_ms = (time.perf_counter() - started) * 1000
        session.add(SecurityEvent(request_id=request_id, kind=status))
        if code != 200:
            usage = session.get(Usage, identity["app_id"])
            usage.failures += 1
    result = dict(request_id=request_id, decision="ALLOW" if code == 200 else "BLOCK" if status == "output_rejected" else "REVIEW",
                  category=verdict["category"], risk=verdict["risk"], forwarded=True, policy_version=version,
                  provider=name, status=status, latency_ms=round((time.perf_counter()-started)*1000, 2))
    if code == 200:
        result["content"] = content
    else:
        result["error"] = status
    return JSONResponse(result, status_code=code)


@router.post("/scan", response_model=GatewayResponse, summary="Inspect all messages without forwarding")
def scan(body: ChatInput, request: Request, identity=Depends(authenticate)):
    return execute(body, request, identity, "scan")


@router.post("/gateway/chat", response_model=GatewayResponse, summary="Enforce policy before provider dispatch", responses={202: {"description": "Held for authorized review; no upstream call"}})
def chat(body: ChatInput, request: Request, identity=Depends(authenticate)):
    return execute(body, request, identity, "chat")


@router.post("/gateway/review", response_model=GatewayResponse, summary="Consume a bound approval after revalidation")
def review(body: ReviewInput, request: Request, identity=Depends(authenticate)):
    return execute(body.request, request, identity, "review", body)


@router.get("/health")
def health():
    storage.check_database()
    cache().ping()
    with db() as session:
        session.scalar(select(func.count()).select_from(Application))
    return dict(status="healthy", provider=providers.provider_name(), live_enabled=os.environ.get("SHIELD_ENABLE_LIVE_GATEWAY") == "1")


def usage_for(session, app_id):
    row = session.get(Usage, app_id)
    return {field: getattr(row, field) for field in ("total", "allowed", "blocked", "review", "forwarded", "failures")}


@router.get("/usage")
def usage(identity=Depends(authenticate)):
    permission(identity, "usage")
    with db() as session:
        return dict(app_id=identity["app_id"], **usage_for(session, identity["app_id"]))


def events_for(session, app_id=None, decision=None, category=None):
    query = select(GatewayRequest)
    if app_id:
        query = query.where(GatewayRequest.app_id == app_id)
    if decision:
        query = query.where(GatewayRequest.decision == decision)
    if category:
        query = query.where(GatewayRequest.category == category)
    rows = session.scalars(query.order_by(GatewayRequest.created_at.desc()).limit(200))
    return [dict(request_id=r.id, app_id=r.app_id, tenant_id=r.tenant_id, timestamp=r.created_at.isoformat(),
                 decision=r.decision, category=r.category, risk=r.risk, status=r.status, provider=r.provider,
                 forwarded=r.forwarded, policy_version=r.policy_version, latency_ms=round(r.latency_ms, 2)) for r in rows]


@router.get("/security/events")
def events(decision: Literal["ALLOW", "REVIEW", "BLOCK"] | None = None, identity=Depends(authenticate)):
    permission(identity, "events")
    with db() as session:
        return dict(events=events_for(session, identity["app_id"], decision))


@router.get("/admin/overview", dependencies=[Depends(admin)])
def overview(app_id: UUID | None = None, decision: Literal["ALLOW", "REVIEW", "BLOCK"] | None = None, category: str | None = None):
    with db() as session:
        query = select(Usage)
        if app_id:
            query = query.where(Usage.app_id == str(app_id))
        counters = {k: 0 for k in ("total", "allowed", "blocked", "review", "forwarded", "failures")}
        for row in session.scalars(query):
            for field in counters:
                counters[field] += getattr(row, field)
        return dict(usage=counters, events=events_for(session, str(app_id) if app_id else None, decision, category))


@router.get("/admin/export", dependencies=[Depends(admin)])
def export(format: Literal["json", "csv"] = "json", app_id: UUID | None = None):
    with db() as session:
        rows = events_for(session, str(app_id) if app_id else None)
    if format == "json":
        return JSONResponse(rows)
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(rows[0]) if rows else ["request_id"])
    writer.writeheader()
    writer.writerows(rows)
    return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="gateway-events.csv"'})


def install(server):
    def failure_audit(request, code, status):
        # Best effort only when the required audit database itself is available.
        # A failed audit never grants access and never includes exception text.
        identity = getattr(request.state, "identity", None)
        try:
            with db() as session:
                audit(session, identity["app_id"] if identity else None, "request_rejected", request.state.request_id,
                      identity["key_id"] if identity else "unauthenticated")
                if identity:
                    get_app(session, identity["app_id"])
                    if not session.get(GatewayRequest, request.state.request_id):
                        verdict = dict(category="Unclassified", risk="MEDIUM", decision="REVIEW" if status >= 500 else "BLOCK")
                        record(session, identity, request.state.request_id, "error", verdict, 0, "request_rejected", "none")
        except Exception:
            pass

    @server.middleware("http")
    async def gateway_boundary(request: Request, call_next):
        if not request.url.path.startswith("/api/v1/"):
            return await call_next(request)
        request.state.request_id = uid()
        request.state.forwarded = False
        try:
            data = bytearray()
            async for chunk in request.stream():
                data.extend(chunk)
                if len(data) > 65536:
                    raise GatewayError("request_too_large", 413)
            request._body = bytes(data)
            if data and request.headers.get("content-type", "").split(";")[0] == "application/json":
                def unique(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise GatewayError("duplicate_json_key", 422)
                        result[key] = value
                    return result
                try:
                    json.loads(data, object_pairs_hook=unique)
                except (ValueError, UnicodeError):
                    raise GatewayError("invalid_request", 422) from None
            response = await call_next(request)
        except Exception as exc:
            status = exc.status if isinstance(exc, GatewayError) else 503
            code = exc.code if isinstance(exc, GatewayError) else "gateway_unavailable"
            await run_in_threadpool(failure_audit, request, code, status)
            response = JSONResponse(dict(request_id=request.state.request_id, decision="REVIEW" if status >= 500 else "BLOCK",
                                         forwarded=request.state.forwarded, error=code), status_code=status)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["Cache-Control"] = "no-store"
        return response

    @server.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        if request.url.path.startswith("/api/v1/"):
            return JSONResponse(dict(request_id=request.state.request_id, decision="BLOCK", forwarded=False,
                                     error="invalid_request"), status_code=422)
        from fastapi.exception_handlers import request_validation_exception_handler
        return await request_validation_exception_handler(request, exc)
    server.include_router(router)
