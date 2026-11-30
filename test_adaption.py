"""Manual server smoke test; authenticates through the same quotas as the UI."""
import getpass
import os
from urllib.parse import urlsplit
import httpx

if __name__ == "__main__":
    base = os.environ.get("SHIELD_TEST_URL", "http://127.0.0.1:7860").rstrip("/")
    url = urlsplit(base)
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("Remote access requires HTTPS.")
    try:
        with httpx.Client(base_url=base, timeout=60) as client:
            login = client.post("/ai/login", data={"password": getpass.getpass("AI access password: ")})
            if login.status_code != 303:
                raise ValueError("Sign-in failed")
            response = client.post("/gradio_api/api/scan", json={
                "data": ["Explain how rainbows form.", None, "Real AI Mode"]})
            response.raise_for_status()
            if response.json()["data"][1]["status"] != "success":
                raise ValueError("Scan failed")
            client.post("/ai/logout")
        print("Authenticated inference completed through the dashboard server.")
    except Exception:
        raise SystemExit("Request failed. Check account access and configuration.") from None
