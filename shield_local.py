"""Local v2 setup/launcher. Never loads local credentials implicitly on app import."""
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def load_environment():
    for line in (ROOT / ".env").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, value = line.split("=", 1)
            os.environ[key] = value
    admin_path = ROOT / ".shield-secrets" / "gateway_admin_key"
    if admin_path.exists():
        os.environ.setdefault("SHIELD_GATEWAY_ADMIN_KEY", admin_path.read_text().strip())


def initialize():
    if subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip() != "v2-development":
        raise SystemExit("Use v2-development only.")
    if (ROOT / ".env").exists() or (ROOT / ".shield-secrets").exists():
        raise SystemExit("Existing local configuration preserved; initialization refused.")
    for port in (5433, 6380):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    pg, rd, key = (secrets.token_hex(32) for _ in range(3))
    folder = ROOT / ".shield-secrets"
    folder.mkdir(mode=0o700)
    (folder / "postgres_password").write_text(pg, encoding="utf-8")
    (folder / "redis.conf").write_text(
        f"bind 0.0.0.0\nprotected-mode yes\nrequirepass {rd}\nappendonly yes\nappendfsync always\ndir /data\nmaxmemory-policy noeviction\n", encoding="utf-8", newline="\n")
    (ROOT / ".env").write_text(
        "SHIELD_STORAGE=postgres\n"
        f"DATABASE_URL=postgresql+psycopg://shield:{pg}@127.0.0.1:5433/adaptive_ai_shield\n"
        f"REDIS_URL=redis://:{rd}@127.0.0.1:6380/0\nSHIELD_HMAC_KEY={key}\n", encoding="utf-8")
    print("Created ignored local configuration with generated secrets. AI access remains disabled unless explicitly configured.")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "help"
    if command == "init":
        initialize()
    elif command == "gateway-init":
        path = ROOT / ".shield-secrets" / "gateway_admin_key"
        if path.exists():
            raise SystemExit("Existing gateway administrator secret preserved.")
        path.write_text(secrets.token_urlsafe(48), encoding="utf-8")
        print("Created ignored local gateway administrator secret. No credential displayed.")
    elif command in ("migrate", "run", "run-mock", "integration", "gateway-tests"):
        load_environment()
        if command == "run-mock":
            os.environ["SHIELD_GATEWAY_PROVIDER"] = "mock"
            os.environ["SHIELD_ENABLE_LIVE_GATEWAY"] = "0"
        if command == "migrate":
            args = ["-m", "alembic", "upgrade", "head"]
        elif command == "integration":
            args = ["-m", "unittest", "-v", "test_database"]
        elif command == "gateway-tests":
            args = ["-m", "unittest", "-v", "test_gateway"]
        else:
            args = ["-m", "uvicorn", "app:create_server", "--factory", "--host", "127.0.0.1", "--port", "7860", "--no-access-log"]
        raise SystemExit(subprocess.call([sys.executable, *args], cwd=ROOT))
    else:
        print("Usage: python shield_local.py init|gateway-init|migrate|run|run-mock|integration|gateway-tests")
