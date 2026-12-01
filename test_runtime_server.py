"""Run existing v1 HTTP regressions against a temporary offline localhost server."""
import os
import socket
import subprocess
import sys
import time
import httpx


def main():
    env = os.environ.copy()
    for name in ("DATABASE_URL", "REDIS_URL", "AI_ACCESS_PASSWORD", "ADAPTION_API_KEY"):
        env.pop(name, None)
    env["SHIELD_STORAGE"] = "memory"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env["SHIELD_TEST_URL"] = f"http://127.0.0.1:{port}"
    process = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:create_server", "--factory",
                                "--host", "127.0.0.1", "--port", str(port), "--no-access-log"],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Offline test server failed to start")
            try:
                if httpx.get(env["SHIELD_TEST_URL"] + "/ai/status", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(.2)
        return subprocess.call([sys.executable, "test_runtime.py"], env=env)
    finally:
        process.terminate()
        process.wait(timeout=15)


if __name__ == "__main__":
    raise SystemExit(main())
