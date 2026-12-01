"""V2 metadata storage. No prompt, explanation, source text or credential columns."""
import hashlib
import hmac
import os
from datetime import datetime, timezone
from functools import lru_cache
from uuid import uuid4

from sqlalchemy import DateTime, Index, String, create_engine, delete, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session
from sqlalchemy.exc import SQLAlchemyError


class StorageError(ValueError):
    pass


def enabled():
    mode = os.environ.get("SHIELD_STORAGE", "memory")
    if mode not in ("memory", "postgres"):
        raise StorageError("SHIELD_STORAGE must be memory or postgres.")
    return mode == "postgres" or bool(os.environ.get("DATABASE_URL") or os.environ.get("REDIS_URL"))


def secret_key():
    key = os.environ.get("SHIELD_HMAC_KEY", "")
    if len(key) < 32:
        raise StorageError("V2 requires a stable SHIELD_HMAC_KEY of at least 32 characters.")
    return key.encode()


def digest(value):
    return hmac.new(secret_key(), value.encode(), hashlib.sha256).hexdigest()


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scan_history"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    category: Mapped[str] = mapped_column(String(40))
    risk: Mapped[str] = mapped_column(String(8))
    action: Mapped[str] = mapped_column(String(8))
    mode: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(8))
    __table_args__ = (Index("ix_scan_history_owner_created", "owner", "created_at"),)


@lru_cache(maxsize=1)
def engine():
    url = os.environ.get("DATABASE_URL", "")
    if not url.startswith("postgresql+psycopg://"):
        raise StorageError("V2 requires a PostgreSQL connection.")
    return create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5,
                         hide_parameters=True, connect_args={"connect_timeout": 3})


def check_database():
    try:
        with engine().connect() as conn:
            if conn.execute(text("SELECT version_num FROM alembic_version")).scalar() not in ("0001", "0002"):
                raise StorageError("Database migrations are required.")
    except SQLAlchemyError:
        raise StorageError("Scan storage is unavailable.") from None


def metadata(result):
    allowed = {
        "category": ("Safe Prompt", "Prompt Injection", "Jailbreak Attempt", "Sensitive Data Extraction", "Malicious Instruction"),
        "risk": ("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        "action": ("ALLOW", "REVIEW", "BLOCK"),
        "ai_mode": ("Demo Mode", "Real AI Mode", "RAG-Assisted AI Mode"),
        "status": ("success", "error"),
    }
    defaults = {"category": "Scan not completed", "risk": "MEDIUM", "action": "REVIEW", "ai_mode": "Demo Mode", "status": "error"}
    clean = {k: result.get(k) if result.get(k) in values else defaults[k] for k, values in allowed.items()}
    clean["mode"] = clean.pop("ai_mode")
    return clean


def save_scan(result, token=None):
    try:
        with Session(engine()) as session, session.begin():
            session.add(ScanRecord(id=str(uuid4()), owner=digest(token) if token else None,
                                   created_at=datetime.now(timezone.utc), **metadata(result)))
    except SQLAlchemyError:
        raise StorageError("Scan storage is unavailable; scan was not recorded.") from None


def history(token):
    try:
        with Session(engine()) as session:
            rows = session.scalars(select(ScanRecord).where(ScanRecord.owner == digest(token))
                                   .order_by(ScanRecord.created_at.desc(), ScanRecord.id.desc()).limit(200)).all()
            return [dict(id=r.id, timestamp=r.created_at.isoformat(), category=r.category,
                         risk=r.risk, action=r.action, ai_mode=r.mode, status=r.status,
                         prompt="[Not retained]", explanation="Metadata only; original content is not retained.",
                         source="Persistent scan metadata") for r in reversed(rows)]
    except SQLAlchemyError:
        raise StorageError("Scan storage is unavailable.") from None


def clear(token):
    try:
        with Session(engine()) as session, session.begin():
            session.execute(delete(ScanRecord).where(ScanRecord.owner == digest(token)))
    except SQLAlchemyError:
        raise StorageError("Scan storage is unavailable.") from None
