"""Real PostgreSQL/Redis tests; run with shield_local.py integration. No AI calls."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

import redis
from sqlalchemy import inspect, text
import storage


@unittest.skipUnless(storage.enabled(), "Run via shield_local.py integration with dedicated local services")
class DatabaseTests(unittest.TestCase):
    def setUp(self):
        from redis_security import RedisAccessController
        self.env = patch.dict(os.environ, {"AI_ACCESS_PASSWORD": "phase1-offline-test-password", "ADAPTION_API_KEY": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.controller = RedisAccessController()
        self.controller.prefix = "shield:test:" + uuid4().hex + ":"
        self.token = self.controller.login("phase1-offline-test-password")
        self.addCleanup(self.cleanup)

    def cleanup(self):
        storage.clear(self.token)
        keys = list(self.controller.client.scan_iter(self.controller.prefix + "*"))
        if keys:
            self.controller.client.delete(*keys)

    def result(self):
        return dict(prompt="PRIVATE-CANARY-password-123", explanation="PRIVATE-CANARY-password-123",
                    retrieved_sources=["PRIVATE-CANARY-password-123"], source="PRIVATE-CANARY-password-123",
                    category="Safe Prompt", risk="LOW", action="ALLOW", ai_mode="Demo Mode", status="success")

    def test_migration_schema_and_metadata_privacy(self):
        storage.check_database()
        names = {c["name"] for c in inspect(storage.engine()).get_columns("scan_history")}
        self.assertEqual(names, {"id", "owner", "created_at", "category", "risk", "action", "mode", "status"})
        storage.save_scan(self.result(), self.token)
        record = storage.history(self.token)[0]
        self.assertNotIn("PRIVATE-CANARY", json.dumps(record))
        self.assertNotIn(self.token, json.dumps(record))
        self.assertEqual(record["action"], "ALLOW")
        poisoned = {k: "PRIVATE-CANARY-password-123" for k in self.result()}
        storage.save_scan(poisoned, self.token)
        self.assertNotIn("PRIVATE-CANARY", json.dumps(storage.history(self.token)))

    def test_history_owner_isolation_and_delete(self):
        storage.save_scan(self.result(), self.token)
        self.assertEqual(storage.history("different-token"), [])
        storage.clear("different-token")
        self.assertEqual(len(storage.history(self.token)), 1)
        storage.clear(self.token)
        self.assertEqual(storage.history(self.token), [])

    def test_redis_authentication_and_durability_config(self):
        from urllib.parse import urlsplit
        url = urlsplit(os.environ["REDIS_URL"])
        with self.assertRaises(redis.AuthenticationError):
            redis.Redis(host=url.hostname, port=url.port).ping()
        self.assertEqual(self.controller.client.config_get("appendonly")["appendonly"], "yes")
        self.assertEqual(self.controller.client.config_get("appendfsync")["appendfsync"], "always")
        self.assertEqual(self.controller.client.config_get("maxmemory-policy")["maxmemory-policy"], "noeviction")

    def test_cross_worker_atomic_session_quota(self):
        from redis_security import RedisAccessController
        from ai_security import AccessError
        other = RedisAccessController()
        other.prefix = self.controller.prefix
        def reserve(i):
            try:
                (other if i % 2 else self.controller).reserve_request(self.token)
                return 1
            except AccessError:
                return 0
        with ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(sum(pool.map(reserve, range(50))), 5)
        self.assertEqual(other.snapshot(self.token)["minute_remaining"], 0)
        self.assertEqual(other.login("phase1-offline-test-password", self.token), self.token)
        with self.assertRaises(AccessError):
            other.reserve_request(self.token)

    def test_atomic_global_daily_quota_and_day_boundary(self):
        from ai_security import AccessError
        now = self.controller.client.time()[0]
        key = self.controller.prefix + "day:" + str(now // 86400)
        self.controller.client.set(key, 98, ex=300)
        tokens = [self.controller.login("phase1-offline-test-password") for _ in range(8)]
        def reserve(token):
            try:
                self.controller.reserve_request(token)
                return 1
            except AccessError:
                return 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(reserve, tokens)), 2)
        self.assertEqual(int(self.controller.client.get(key)), 100)
        self.controller.client.rename(key, self.controller.prefix + "day:" + str(now // 86400 - 1))
        self.controller.reserve_request(self.token)
        self.assertEqual(self.controller.snapshot(self.token)["daily_remaining"], 99)

    def test_expiry_rotation_logout_and_no_raw_credentials(self):
        from ai_security import AccessError
        for token in (None, "", "forged-token-" * 4, {"authenticated": True}):
            with self.assertRaises(AccessError):
                self.controller.require_session(token)
        with patch.dict(os.environ, {"AI_ACCESS_PASSWORD": "rotated"}):
            with self.assertRaises(AccessError):
                self.controller.require_session(self.token)
        raw = b"".join(self.controller.client.dump(k) for k in self.controller.client.scan_iter(self.controller.prefix + "*"))
        self.assertNotIn(self.token.encode(), raw)
        self.assertNotIn(b"phase1-offline-test-password", raw)
        key = self.controller.prefix + "session:" + storage.digest(self.token)
        self.assertGreater(self.controller.client.ttl(key), 3500)
        self.controller.client.expire(key, 0)
        with self.assertRaises(AccessError):
            self.controller.require_session(self.token)
        fresh = self.controller.login("phase1-offline-test-password")
        self.controller.logout(fresh)
        with self.assertRaises(AccessError):
            self.controller.require_session(fresh)

    def test_login_throttle_across_workers(self):
        from ai_security import AccessError
        for _ in range(19):
            with self.assertRaises(AccessError):
                self.controller.login("wrong")
        with self.assertRaisesRegex(AccessError, "Too many"):
            self.controller.login("phase1-offline-test-password")

    def test_session_capacity_and_configuration_fail_closed(self):
        from ai_security import AccessError
        with patch.dict(os.environ, {"SHIELD_STORAGE": "postgre-typo"}):
            with self.assertRaises(storage.StorageError):
                storage.enabled()
        with patch.dict(os.environ, {"SHIELD_HMAC_KEY": ""}):
            with self.assertRaises(storage.StorageError):
                storage.digest("token")
        now = self.controller.client.time()[0]
        self.controller.client.zadd(self.controller.prefix + "sessions",
                                    {"capacity-" + str(i): now + 3600 for i in range(1000)})
        with self.assertRaisesRegex(AccessError, "capacity"):
            self.controller.login("phase1-offline-test-password")

    def test_rolling_window_expired_entries_are_removed(self):
        key = self.controller.prefix + "session:" + storage.digest(self.token) + ":requests"
        now = self.controller.client.time()[0]
        self.controller.client.zadd(key, {str(i): now - 61 for i in range(5)})
        self.controller.reserve_request(self.token)
        self.assertEqual(self.controller.snapshot(self.token)["minute_remaining"], 4)

    def test_redis_outage_fails_closed_before_sdk(self):
        import ai_security
        import inference
        from redis_security import RedisAccessController
        with patch.dict(os.environ, {"REDIS_URL": "redis://:unused@127.0.0.1:1/0"}):
            unavailable = RedisAccessController()
        with patch.object(ai_security, "access", unavailable), patch("adaption.Adaption") as sdk:
            with self.assertRaisesRegex(ValueError, "unavailable"):
                inference.request_inference("hello", self.token)
            sdk.assert_not_called()
        with self.assertRaisesRegex(ValueError, "unavailable"):
            unavailable.login("phase1-offline-test-password")

    def test_postgres_outage_is_sanitized(self):
        from sqlalchemy import create_engine
        bad = create_engine("postgresql+psycopg://unused:PRIVATE-CANARY@127.0.0.1:1/unused", connect_args={"connect_timeout": 1})
        with patch.object(storage, "engine", return_value=bad):
            with self.assertRaisesRegex(storage.StorageError, "unavailable") as err:
                storage.save_scan(self.result(), self.token)
            self.assertNotIn("PRIVATE-CANARY", str(err.exception))
            import app
            with patch("adaption.Adaption") as sdk:
                result = app.scan("hello", [], "Real AI Mode")[1]
                self.assertEqual(result["action"], "REVIEW")
                self.assertFalse(result["recorded"])
                sdk.assert_not_called()
        bad.dispose()

    def test_new_python_process_recovers_history_and_quota(self):
        storage.save_scan(self.result(), self.token)
        self.controller.reserve_request(self.token)
        code = """import json,sys,storage
from redis_security import RedisAccessController
token,prefix=json.load(sys.stdin)
c=RedisAccessController(); c.prefix=prefix
assert len(storage.history(token)) == 1
assert c.snapshot(token)['minute_remaining'] == 4
print('fresh process recovery passed')
"""
        result = subprocess.run([sys.executable, "-c", code], input=json.dumps([self.token, self.controller.prefix]),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, "Fresh process recovery failed")

    def test_http_history_auth_csrf_and_private_export(self):
        import app
        import ai_security
        from fastapi.testclient import TestClient
        with patch.object(ai_security, "access", self.controller):
            with TestClient(app.create_server(), base_url="https://testserver") as client:
                self.assertEqual(client.get("/ai/history").status_code, 403)
                client.cookies.set(ai_security.COOKIE_NAME, self.token)
                record = app.detect("PRIVATE-CANARY-password-123", session_token=self.token)
                response = client.get("/ai/history")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(len(response.json()["records"]), 1)
                self.assertNotIn("PRIVATE-CANARY", response.text)
                self.assertEqual(client.delete("/ai/history", headers={"Origin": "https://evil.example"}).status_code, 403)
                self.assertEqual(client.post("/gradio_api/upload").status_code, 403)
                for path in app.export_history([record]):
                    try:
                        self.assertNotIn("PRIVATE-CANARY", Path(path).read_text(encoding="utf-8-sig"))
                    finally:
                        Path(path).unlink()
                self.assertEqual(client.delete("/ai/history").status_code, 200)
                self.assertEqual(client.get("/ai/history").json()["records"], [])


if __name__ == "__main__":
    unittest.main()
