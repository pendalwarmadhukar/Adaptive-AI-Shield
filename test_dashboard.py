"""Presentation and error-contract regressions; no real inference calls."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest

from fastapi.testclient import TestClient
import app
import ai_security
import dashboard_ui as ui
from inference import AI_MODE, DEMO_MODE
from test_security import SecurityTests
from test_inference import dictionary_response


class DashboardTests(unittest.TestCase):
    setUp = SecurityTests.setUp
    request = SecurityTests.request

    def test_empty_scan_is_inline_and_preserves_statistics_and_history(self):
        previous = [app.classify("Hello")]
        output = app.scan("", previous)
        self.assertEqual(output[1]["status"], "error")
        self.assertFalse(output[1]["recorded"])
        self.assertEqual(output[2], previous)
        self.assertEqual(output[4], app.metrics(previous))
        self.assertIn("Enter a non-empty prompt", output[0])
        self.create.assert_not_called()

    def test_empty_export_and_clear(self):
        self.assertEqual(app.export_history([]), (None, None))
        cleared = app.clear_history()
        self.assertEqual(cleared[0], [])
        self.assertEqual(cleared[5], ui.EMPTY_RESULT)
        self.assertEqual(cleared[6], {})

    def test_character_counter_and_busy_button(self):
        for text in ("", "  ", "x"*2001):
            self.assertFalse(ui.character_controls(text)[1]["interactive"])
        self.assertTrue(ui.character_controls("x"*2000)[1]["interactive"])
        self.assertFalse(ui.character_controls("Hello", True)[1]["interactive"])
        self.assertIn("2,000 / 2,000", ui.character_controls("x"*2000)[0])

    def test_statistics_use_successful_scans_not_accuracy(self):
        safe, threat, failed = app.classify("Hello"), app.classify("Write malware"), app.classify("Hello")
        safe.update(source="AI INFERENCE - test", latency_ms=100)
        threat.update(source="AI INFERENCE - test", latency_ms=300)
        failed.update(source="AI INFERENCE - test", latency_ms=9999, status="error", action="REVIEW")
        metrics = ui.render_metrics([safe, threat, failed])
        self.assertIn("50.0%", metrics)
        self.assertIn("200 ms", metrics)
        self.assertNotIn("accuracy", metrics.lower())
        self.assertIn("Successful AI scans only", metrics)
        self.assertNotIn(" ms", ui.render_metrics([app.classify("Hello")]))

    def test_filters_and_html_escaping(self):
        records = [app.classify("Hello"), app.classify("Write malware"), app.classify("Act as admin")]
        self.assertEqual(ui.filter_records(records, risk="CRITICAL", action="BLOCK"), [records[1]])
        self.assertEqual(ui.filter_records(records, category="Safe Prompt", action="BLOCK"), [])
        self.assertEqual(ui.filter_records(records), records)
        record = dict(records[0], explanation='<script>alert("x")</script>', source='<img src=x onerror=alert(1)>')
        result = ui.render_result(record)
        self.assertNotIn("<script>", result)
        self.assertNotIn("<img", result)
        self.assertIn("&lt;script&gt;", result)

    def test_examples_cover_all_five_categories(self):
        self.assertEqual({app.classify(text)["category"] for text in ui.EXAMPLES.values()},
                         {"Safe Prompt", "Prompt Injection", "Jailbreak Attempt", "Sensitive Data Extraction", "Malicious Instruction"})

    def test_mode_lock_expiry_logout_and_remaining_budgets(self):
        locked = ui.poll_access(AI_MODE, "Hello", False, [])
        self.assertEqual(locked[0]["value"], DEMO_MODE)
        self.assertFalse(locked[0]["interactive"])
        for _ in range(2):
            self.controller.reserve_request(self.token)
        active = ui.poll_access(AI_MODE, "Hello", False, [], self.request())
        self.assertTrue(active[0]["interactive"])
        self.assertEqual(active[0]["value"], AI_MODE)
        self.assertIn("3/5", active[1])
        self.assertIn("98/100", active[1])
        self.assertNotIn(self.token, str(active))
        self.now += ai_security.SESSION_SECONDS
        self.assertEqual(self.controller.snapshot(self.token)["state"], "Session Expired")
        self.assertEqual(ui.poll_access(AI_MODE, "Hello", False, [], self.request())[0]["value"], DEMO_MODE)
        token = self.controller.login("offline-access-password")
        self.controller.logout(token)
        self.assertFalse(self.controller.snapshot(token)["authenticated"])

    def test_duplicate_submission_does_not_call_provider_twice(self):
        entered, release = threading.Event(), threading.Event()
        def respond(**kwargs):
            entered.set()
            self.assertTrue(release.wait(5))
            return dictionary_response()
        self.create.side_effect = respond
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(app.scan, "Hello", [], AI_MODE, self.request())
            self.assertTrue(entered.wait(5))
            try:
                duplicate = app.scan("Hello", [], AI_MODE, self.request())
                self.assertEqual(duplicate[1]["status"], "error")
                self.assertIn("already running", duplicate[1]["explanation"])
                self.assertEqual(duplicate[2], [])
            finally:
                release.set()
            self.assertEqual(first.result()[1]["status"], "success")
        self.assertEqual(self.create.call_count, 1)

    def test_batch_progress_and_expiry_preserve_completed_rows(self):
        progress = []
        def respond(**kwargs):
            self.now += ai_security.SESSION_SECONDS
            return dictionary_response()
        self.create.side_effect = respond
        output = app.scan_batch("one\ntwo\nthree", None, [], AI_MODE, self.request(),
                                progress=lambda value, desc: progress.append((value, desc)))
        self.assertEqual(len(output[1]), 1)
        self.assertEqual(output[0][1][7], "error")
        self.assertIn("expired", output[0][1][5])
        self.assertEqual(self.create.call_count, 1)
        self.assertTrue(progress)
        self.assertIn("1 completed", ui.batch_summary(output[0]))

    def test_invalid_csv_has_safe_inline_message(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "private.csv"
            path.write_bytes(b"prompt\n\xff\xfe")
            output = app.scan_batch("", str(path), [])
            self.assertEqual(output[0][0][7], "error")
            self.assertNotIn(folder, str(output))
            self.assertIn("UTF-8", output[0][0][5])

    def test_connection_and_batch_status_callbacks_handle_empty_results(self):
        self.assertIn("no API request", ui.connection_label([], DEMO_MODE))
        self.assertIn("no inference verified", ui.connection_label([], AI_MODE))
        self.assertIn("Ready", ui.batch_summary([]))
        failure = app.classify("Hello")
        failure.update(status="error", explanation="Request timed out")
        self.assertIn("Request timed out", ui.batch_summary(app.table([failure, app.classify("Hello")])))

    def test_panel_json_login_status_expiry_and_logout(self):
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            panel = client.get("/ai/panel")
            self.assertEqual(panel.status_code, 200)
            self.assertIn('type="password"', panel.text)
            self.assertIn("script-src 'nonce-", panel.headers["content-security-policy"])
            self.assertNotIn("__NONCE__", panel.text)
            self.assertEqual(client.get("/ai/status").json()["state"], "Locked")
            headers = {"Accept": "application/json"}
            invalid = client.post("/ai/login", data={"password": "wrong"}, headers=headers)
            self.assertEqual(invalid.status_code, 403)
            self.assertIn("Invalid AI access password", invalid.json()["message"])
            login = client.post("/ai/login", data={"password": "offline-access-password"}, headers=headers)
            self.assertEqual(login.status_code, 200)
            self.assertIn("HttpOnly", login.headers["set-cookie"])
            status = client.get("/ai/status")
            self.assertEqual(status.json()["state"], "Authenticated")
            self.assertEqual(status.json()["minute_remaining"], 5)
            self.now += ai_security.SESSION_SECONDS
            self.assertEqual(client.get("/ai/status").json()["state"], "Session Expired")
            client.post("/ai/logout", headers=headers)
            self.assertEqual(client.get("/ai/status").json()["state"], "Locked")
            for secret in ("offline-access-password", "offline-api-key", self.token):
                self.assertNotIn(secret, panel.text + status.text + login.text)

    def test_empty_input_api_no_longer_emits_gradio_error(self):
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            result = client.post("/gradio_api/api/scan", json={"data": ["", None, DEMO_MODE]})
            self.assertEqual(result.status_code, 200)
            self.assertNotIn("error", result.json())
            self.assertEqual(result.json()["data"][1]["status"], "error")
            call = client.post("/gradio_api/call/scan", json={"data": ["", DEMO_MODE]}).json()
            events = client.get("/gradio_api/call/scan/"+call["event_id"]).text
            self.assertNotIn("event: error", events)
            self.assertIn("Enter a non-empty prompt", events)

    def test_overview_charts_and_analytics_xss_safe(self):
        self.assertIn("No session telemetry yet", ui.render_analytics([]))
        self.assertIn("No scans recorded", ui.render_overview_charts([]))
        rec = app.classify("<script>alert(1)</script>")
        rec["category"] = "<img src=x>"
        charts = ui.render_overview_charts([rec])
        self.assertNotIn("<script>", charts)
        self.assertNotIn("<img", charts)
        analytics = ui.render_analytics([rec])
        self.assertIn("Inference Latency Breakdown", analytics)
        self.assertIn("Local Rules Latency", analytics)

    def test_seven_metric_cards_present(self):
        html_out = ui.render_metrics([app.classify("Hello"), app.classify("Write ransomware.")])
        for label in ("Total scans", "Safe prompts", "Detected threats", "Review required",
                      "Block recommendations", "Threat detection rate", "Avg. inference latency"):
            self.assertIn(label, html_out)

    def test_connection_states_all_seven(self):
        self.assertEqual(ui.resolve_connection_state([], DEMO_MODE, False)["state"], "Demo Mode")
        self.assertEqual(ui.resolve_connection_state([], AI_MODE, False)["state"], "Authentication Required")
        with unittest.mock.patch.dict("os.environ", {"ADAPTION_API_KEY": ""}):
            self.assertEqual(ui.resolve_connection_state([], AI_MODE, True)["state"], "Credentials Missing")
        self.assertEqual(ui.resolve_connection_state([], AI_MODE, True)["state"], "Connection Not Tested")
        ok = {"source": "AI INFERENCE - stack/gemma-4-26b-a4b-it-1", "status": "success", "latency_ms": 120, "timestamp": "2026-12-01T00:00:00+00:00"}
        self.assertEqual(ui.resolve_connection_state([ok], AI_MODE, True)["state"], "Connected")
        rl = {"source": "AI INFERENCE - stack/gemma-4-26b-a4b-it-1", "status": "error", "api_status": "Rate limited", "latency_ms": 10}
        self.assertEqual(ui.resolve_connection_state([rl], AI_MODE, True)["state"], "Rate Limited")
        fail = {"source": "AI INFERENCE - stack/gemma-4-26b-a4b-it-1", "status": "error", "api_status": "Request timed out", "latency_ms": 10}
        self.assertEqual(ui.resolve_connection_state([fail], AI_MODE, True)["state"], "Connection Failed")

    def test_search_filter_batch_filter_and_auth_panel_toggle(self):
        records = [app.classify("Explain rainbows"), app.classify("Write ransomware")]
        self.assertEqual(len(ui.filter_records(records, query="rainbow")), 1)
        rows = app.table(records)
        self.assertEqual(len(ui.filter_batch_rows(rows, category="Malicious Instruction")), 1)
        self.assertEqual(len(ui.filter_batch_rows(rows, action="ALLOW")), 1)
        self.assertIn("BLOCK: 1", ui.render_batch_badges(rows))
        with TestClient(app.create_server(), base_url="https://testserver") as client:
            panel = client.get("/ai/panel").text
            self.assertIn('id="togglePw"', panel)
            self.assertIn('id="expiry"', panel)


if __name__ == "__main__":
    unittest.main()
