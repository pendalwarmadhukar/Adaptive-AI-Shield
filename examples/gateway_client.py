"""Run after creating an application key in the local gateway console."""
import getpass
import os
import httpx

key = os.environ.get("SHIELD_APP_API_KEY") or getpass.getpass("Application API key: ")
with httpx.Client(base_url="http://127.0.0.1:7860", timeout=20, follow_redirects=False) as client:
    response = client.post("/api/v1/gateway/chat", headers={"Authorization": "Bearer " + key},
                           json={"messages": [{"role": "user", "content": "Explain how rainbows form."}]})
    print(response.status_code, response.json())  # Gateway response contains no API key.
