"""Opt-in real restart/outage test. Only touches explicitly named Shield containers."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

import httpx


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError("Docker operation failed: " + " ".join(args[:2]))
    return result.stdout


def unaffected():
    return docker("inspect", "--format", "{{.Name}}|{{.Id}}|{{.State.StartedAt}}|{{.RestartCount}}", "n8n", "omniroute-redis")


def main():
    from shield_local import load_environment
    load_environment()
    os.environ["AI_ACCESS_PASSWORD"] = secrets.token_urlsafe(32)
    os.environ["ADAPTION_API_KEY"] = ""  # This test never invokes inference.
    import storage
    from redis_security import RedisAccessController
    controller = RedisAccessController()
    baseline = unaffected()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    process = None
    token = None
    server_log = open(os.environ.get("SHIELD_RESTART_LOG", "phase1-restart-app.log"), "w", encoding="utf-8")
    def start():
        nonlocal process
        process = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:create_server", "--factory",
                                    "--host", "127.0.0.1", "--port", str(port), "--no-access-log"],
                                   stdout=subprocess.DEVNULL, stderr=server_log)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError("Local test app failed to start")
            try:
                if httpx.get(base + "/ai/status", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(.2)
        raise AssertionError("Local test app startup timed out")

    def stop():
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=15)

    try:
        start()
        # Avoid an idle HTTP keep-alive race while synchronous Docker commands run.
        with httpx.Client(base_url=base, timeout=15, limits=httpx.Limits(max_keepalive_connections=0)) as client:
            response = client.post("/ai/login", data={"password": os.environ["AI_ACCESS_PASSWORD"]})
            assert response.status_code == 303
            token = client.cookies.get("shield_ai_session")
            response = client.post("/gradio_api/api/scan", json={"data": ["PRIVATE-RESTART-CANARY", None, "Demo Mode"]})
            assert response.status_code == 200
            assert response.json()["data"][1]["status"] == "success"
            controller.reserve_request(token)
            first = client.get("/ai/history").json()["records"]
            assert len(first) == 1 and "PRIVATE-RESTART-CANARY" not in json.dumps(first)
            stop()
            start()
            assert client.get("/ai/history").json()["records"] == first
            assert client.get("/ai/status").json()["minute_remaining"] == 4
            print("PASS: application process restart preserves authenticated history and quota")

            for container in ("shield-postgres", "shield-redis"):
                docker("restart", container)
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                try:
                    storage.check_database()
                    controller.client.ping()
                    break
                except Exception:
                    time.sleep(.2)
            assert client.get("/ai/history").json()["records"] == first
            assert client.get("/ai/status").json()["authenticated"]
            # A full minute may elapse on a slow host; the UTC day counter must survive regardless.
            assert client.get("/ai/status").json()["daily_remaining"] <= 99
            print("PASS: both database container restarts preserve history, session and daily quota")

            docker("stop", "shield-redis")
            try:
                assert not client.get("/ai/status").json()["authenticated"]
                assert client.get("/ai/history").status_code == 403
                assert client.post("/ai/logout").status_code == 503
                denied = client.post("/gradio_api/api/scan", json={"data": ["Hello", None, "Real AI Mode"]})
                assert denied.json()["data"][1]["action"] == "REVIEW"
                assert denied.json()["data"][1]["status"] == "error"
            finally:
                docker("start", "shield-redis")
            print("PASS: actual Redis outage denies session/history/AI requests")

            docker("stop", "shield-postgres")
            try:
                denied = client.post("/gradio_api/api/scan", json={"data": ["Hello", None, "Demo Mode"]})
                assert denied.json()["data"][1]["action"] == "REVIEW"
                assert not denied.json()["data"][1]["recorded"]
            finally:
                docker("start", "shield-postgres")
            print("PASS: actual PostgreSQL outage rejects scans without a success claim")
        assert unaffected() == baseline
        print("PASS: n8n and omniroute-redis IDs, start times and restart counts unchanged")
    finally:
        stop()
        server_log.close()
        # Restore only our dedicated services even if an assertion fails during an outage.
        docker("start", "shield-postgres", "shield-redis")
        if token:
            for _ in range(30):
                try:
                    storage.clear(token)
                    controller.logout(token)
                    break
                except Exception:
                    time.sleep(.2)


if __name__ == "__main__":
    if sys.argv[1:] != ["--allow-shield-restarts"]:
        raise SystemExit("Explicit opt-in required: --allow-shield-restarts")
    main()
