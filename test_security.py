"""Offline authentication, quota, concurrency and real HTTP route regressions."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.requests import Request
import gradio as gr
import ai_security as security
import app
import inference
from test_inference import dictionary_response


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.day = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.env = patch.dict(os.environ, {"AI_ACCESS_PASSWORD": "offline-access-password",
                                         "ADAPTION_API_KEY": "offline-api-key"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.controller = security.AccessController(lambda: self.now, lambda: self.day)
        controller_patch = patch.object(security, "access", self.controller)
        controller_patch.start()
        self.addCleanup(controller_patch.stop)
        self.token = self.controller.login("offline-access-password")
        self.sdk_patch = patch("adaption.Adaption")
        sdk = self.sdk_patch.start()
        self.addCleanup(self.sdk_patch.stop)
        self.sdk = sdk
        self.create = sdk.return_value.__enter__.return_value.responses.create
        self.create.return_value = dictionary_response()

    def request(self, token=None):
        cookie = security.COOKIE_NAME + "=" + (token or self.token)
        return gr.Request(Request({"type": "http", "headers": [(b"cookie", cookie.encode())]}))

    def test_demo_public_and_all_ai_entrypoints_require_auth(self):
        self.assertEqual(app.scan("Hello", [])[1]["action"], "ALLOW")
        for call in (lambda: app.detect("Hello", inference.AI_MODE),
                     lambda: inference.classify_ai("Hello", app.classify),
                     lambda: inference.request_inference("Hello")):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(app.scan("Hello", [], inference.AI_MODE)[1]["status"], "error")
        self.assertEqual(app.scan_batch("Hello", None, [], inference.AI_MODE)[0][0][7], "error")
        self.sdk.assert_not_called()

    def test_wrong_missing_expired_rotated_and_forged_credentials(self):
        with self.assertRaises(security.AccessError):
            self.controller.login("wrong")
        for token in (None, "", "x"*43, {"authenticated": True}):
            with self.assertRaises(security.AccessError):
                self.controller.reserve_request(token)
        with patch.dict(os.environ, {"AI_ACCESS_PASSWORD": ""}):
            with self.assertRaises(security.AccessError):
                self.controller.require_session(self.token)
        with patch.dict(os.environ, {"AI_ACCESS_PASSWORD": "rotated-password"}):
            with self.assertRaises(security.AccessError):
                self.controller.require_session(self.token)
        fresh = self.controller.login("offline-access-password")
        self.now += security.SESSION_SECONDS
        with self.assertRaises(security.AccessError):
            self.controller.require_session(fresh)

    def test_rolling_minute_and_relogin_do_not_reset_quota(self):
        for _ in range(5):
            self.controller.reserve_request(self.token)
        self.assertEqual(self.controller.login("offline-access-password", self.token), self.token)
        self.now += 59.999
        with self.assertRaises(security.AccessError):
            self.controller.reserve_request(self.token)
        self.now += .001
        self.controller.reserve_request(self.token)
        self.controller.logout(self.token)
        with self.assertRaises(security.AccessError):
            self.controller.reserve_request(self.token)

    def test_global_day_limit_and_utc_rollover(self):
        for _ in range(20):
            for _ in range(5):
                self.controller.reserve_request(self.token)
            self.now += 61
        second = self.controller.login("offline-access-password")
        with self.assertRaises(security.AccessError):
            self.controller.reserve_request(second)
        self.day += timedelta(days=1)
        self.controller.reserve_request(second)

    def test_concurrent_session_limit(self):
        def attempt(_):
            try:
                self.controller.reserve_request(self.token)
                return 1
            except security.AccessError:
                return 0
        with ThreadPoolExecutor(max_workers=20) as pool:
            self.assertEqual(sum(pool.map(attempt, range(50))), 5)

    def test_concurrent_global_limit_across_sessions(self):
        for _ in range(19):
            for _ in range(5):
                self.controller.reserve_request(self.token)
            self.now += 61
        tokens = [self.controller.login("offline-access-password") for _ in range(10)]
        def attempt(token):
            try:
                self.controller.reserve_request(token)
                return 1
            except security.AccessError:
                return 0
        with ThreadPoolExecutor(max_workers=20) as pool:
            self.assertEqual(sum(pool.map(attempt, tokens*5)), 5)

    def test_batch_items_and_failures_count(self):
        self.create.side_effect = [dictionary_response(), TimeoutError(), dictionary_response(),
                                   dictionary_response(), dictionary_response()]
        result = app.scan_batch("one\ntwo\nthree\nfour\nfive", None, [], inference.AI_MODE, self.request())
        self.assertEqual(self.create.call_count, 5)
        self.assertEqual(result[1][1]["status"], "error")
        denied = app.scan("six", [], inference.AI_MODE, self.request())[1]
        self.assertEqual((denied["status"], denied["action"]), ("error", "REVIEW"))
        self.assertIn("5 requests", denied["explanation"])
        self.assertEqual(self.create.call_count, 5)

    def test_partial_batch_and_direct_sdk_calls_share_limits(self):
        for _ in range(4):
            inference.request_inference("Hello", self.token)
        results = app.scan_batch("one\ntwo", None, [], inference.AI_MODE, self.request())[1]
        self.assertEqual([r["status"] for r in results], ["success", "error"])
        self.assertEqual(self.create.call_count, 5)

    def test_input_limits_and_secret_protection(self):
        for mode in (inference.DEMO_MODE, inference.AI_MODE):
            self.assertEqual(app.scan("x"*2001, [], mode, self.request())[1]["status"], "error")
            self.assertEqual(app.scan_batch("x\n"*6, None, [], mode, self.request())[0][0][7], "error")
            self.assertEqual(app.scan_batch("Hello\n"+"x"*2001, None, [], mode, self.request())[0][0][7], "error")
        for secret in ("offline-access-password", "offline-api-key"):
            rejected = app.scan(secret, [], inference.DEMO_MODE)
            self.assertEqual(rejected[1]["status"], "error")
            self.assertNotIn(secret, str(rejected))
        self.create.assert_not_called()
        self.assertEqual(len(app.classify("x"*2000)["prompt"]), 2000)
        self.assertEqual(security.redact_credentials("offline-access-password offline-api-key"),
                         "[REDACTED] [REDACTED]")

    def test_login_attempt_throttle(self):
        for _ in range(19):
            with self.assertRaises(security.AccessError):
                self.controller.login("wrong")
        with self.assertRaisesRegex(security.AccessError, "Too many"):
            self.controller.login("offline-access-password")
        self.now += 60
        self.controller.login("offline-access-password")

    def test_csv_batch_limits_and_output_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            csv_path = Path(folder) / "prompts.csv"
            csv_path.write_text("prompt\n" + "hello\n"*6, encoding="utf-8")
            self.assertEqual(app.scan_batch("", str(csv_path), [], inference.AI_MODE, self.request())[0][0][7], "error")
            self.create.assert_not_called()
            csv_path.write_text("prompt\n" + "hello\n"*5, encoding="utf-8")
            response = dictionary_response()
            classification = json.loads(response["output_text"])
            classification["explanation"] = "offline-api-key offline-access-password"
            response["output_text"] = json.dumps(classification)
            self.create.return_value = response
            history = app.scan_batch("", str(csv_path), [], inference.AI_MODE, self.request())[1]
            self.assertEqual(self.create.call_count, 5)
            exported = app.export_history(history)
            for path in exported:
                text = Path(path).read_text(encoding="utf-8-sig")
                for credential in ("offline-api-key", "offline-access-password", self.token):
                    self.assertNotIn(credential, text)
                self.assertIn("[REDACTED]", text)


class HTTPTests(unittest.TestCase):
    setUp = SecurityTests.setUp
    def test_queued_api_requires_cookie_and_counts_requests(self):
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            def queued(mode):
                submitted = client.post("/gradio_api/call/scan", json={"data": ["Hello", mode]})
                self.assertEqual(submitted.status_code, 200, submitted.text)
                return client.get("/gradio_api/call/scan/" + submitted.json()["event_id"]).text
            self.assertIn("event: complete", queued(inference.DEMO_MODE))
            denied = queued(inference.AI_MODE)
            self.assertIn("event: complete", denied)
            self.assertIn('"status": "error"', denied)
            self.create.assert_not_called()
            client.post("/ai/login", data={"password": "offline-access-password"}, follow_redirects=False)
            result = queued(inference.AI_MODE)
            self.assertIn("event: complete", result)
            self.assertEqual(self.create.call_count, 1)
            for credential in ("offline-access-password", "offline-api-key", client.cookies.get(security.COOKIE_NAME)):
                self.assertNotIn(credential, result)

    def test_http_login_direct_api_cookie_and_logout(self):
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            config = client.get("/config").text
            self.assertNotIn("offline-access-password", config)
            self.assertNotIn("offline-api-key", config)
            response = client.post("/gradio_api/api/scan", json={"data": ["Hello", None, inference.DEMO_MODE]})
            self.assertEqual(response.status_code, 200, response.text)
            for route, data in (("scan", ["Hello", None, inference.AI_MODE]),
                                ("scan_batch", ["one\ntwo", None, None, inference.AI_MODE])):
                denied = client.post("/gradio_api/api/"+route, json={"data": data,
                                     "session_hash": "forged-authenticated-session"})
                self.assertEqual(denied.status_code, 200)
                data = denied.json()["data"]
                self.assertEqual(data[1]["status"] if route == "scan" else data[0]["data"][0][7], "error")
            self.create.assert_not_called()
            self.assertEqual(client.post("/ai/login", data={"password": "wrong"}).status_code, 403)
            self.assertEqual(client.post("/ai/login", data={"password": "offline-access-password"},
                                         headers={"Origin": "https://evil.example"}).status_code, 403)
            login = client.post("/ai/login", data={"password": "offline-access-password"}, follow_redirects=False)
            self.assertEqual(login.status_code, 303)
            for attribute in ("HttpOnly", "Secure", "SameSite=strict"):
                self.assertIn(attribute, login.headers["set-cookie"])
            response = client.post("/gradio_api/api/scan_batch", json={
                "data": ["one\ntwo\nthree\nfour\nfive", None, None, inference.AI_MODE]})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(self.create.call_count, 5)
            sixth = client.post("/gradio_api/api/scan", json={"data": ["six", None, inference.AI_MODE]})
            self.assertEqual(sixth.json()["data"][1]["status"], "error")
            self.assertEqual(self.create.call_count, 5)
            client.post("/ai/logout", follow_redirects=False)
            denied = client.post("/gradio_api/api/scan", json={"data": ["Hello", None, inference.AI_MODE]})
            self.assertEqual(denied.json()["data"][1]["status"], "error")

    def test_security_headers_present_without_breaking_routes(self):
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            for path in ("/", "/ai/panel", "/ai/status", "/ai/login"):
                resp = client.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(resp.headers.get("referrer-policy"), "strict-origin-when-cross-origin")
            self.assertIn("default-src 'none'", client.get("/ai/panel").headers.get("content-security-policy", ""))
            self.assertEqual(client.get("/ai/status").headers.get("cache-control"), "no-store")


if __name__ == "__main__":
    unittest.main()
