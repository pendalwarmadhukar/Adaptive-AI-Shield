"""Atomic distributed auth and quotas. Redis TIME is authoritative across workers."""
import hmac
import os
import secrets

import redis
from storage import digest, secret_key, StorageError

# All keys share one namespace; this deployment uses standalone Redis, not Cluster.
SCRIPT = r'''
local prefix, op, token, fingerprint = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
local key = prefix .. 'session:' .. token
local recent = key .. ':requests'
local sessions = prefix .. 'sessions'
local day = prefix .. 'day:' .. math.floor(now / 86400)
redis.call('ZREMRANGEBYSCORE', sessions, '-inf', now)
if op == 'login' then
  local attempts = prefix .. 'login'
  redis.call('ZREMRANGEBYSCORE', attempts, '-inf', now - 60)
  if redis.call('ZCARD', attempts) >= 20 then return {'login_limit'} end
  redis.call('ZADD', attempts, now, ARGV[6])
  redis.call('EXPIRE', attempts, 60)
  if ARGV[5] ~= '1' then return {'password'} end
  if redis.call('GET', key) == fingerprint then return {'existing'} end
  if redis.call('ZCARD', sessions) >= 1000 then return {'capacity'} end
  key = prefix .. 'session:' .. ARGV[7]
  redis.call('SET', key, fingerprint, 'EX', 3600)
  redis.call('ZADD', sessions, now + 3600, ARGV[7])
  return {'created'}
end
if op == 'logout' then
  redis.call('DEL', key, recent)
  redis.call('ZREM', sessions, token)
  return {'ok'}
end
if redis.call('GET', key) ~= fingerprint then return {'session'} end
redis.call('ZREMRANGEBYSCORE', recent, '-inf', now - 60)
local used = redis.call('ZCARD', recent)
local daily = tonumber(redis.call('GET', day) or '0')
if op == 'reserve' then
  if used >= 5 then return {'minute'} end
  if daily >= 100 then return {'daily'} end
  redis.call('ZADD', recent, now, ARGV[6])
  redis.call('EXPIRE', recent, 60)
  redis.call('INCR', day)
  redis.call('EXPIREAT', day, (math.floor(now / 86400) + 1) * 86400 + 60)
end
return {'ok', tostring(5-used), tostring(100-daily), tostring(redis.call('TTL', key))}
'''


class RedisAccessController:
    def __init__(self):
        secret_key()
        url = os.environ.get("REDIS_URL", "")
        from urllib.parse import urlsplit
        if not urlsplit(url).password:
            raise StorageError("V2 requires authenticated Redis.")
        self.client = redis.Redis.from_url(url, decode_responses=True, socket_timeout=3,
                                          socket_connect_timeout=3)
        self.prefix = "shield:v2:"
        self.script = self.client.register_script(SCRIPT)

    def _call(self, op, token=None, valid=False, new_token=""):
        from ai_security import AccessError
        password = os.environ.get("AI_ACCESS_PASSWORD", "")
        if not password.strip() and op != "logout":
            raise AccessError("Real AI access is disabled until AI_ACCESS_PASSWORD is configured.")
        token = token if isinstance(token, str) and 20 <= len(token) <= 128 else ""
        try:
            result = self.script(args=[self.prefix, op, digest(token), digest(password),
                                      "1" if valid else "0", secrets.token_hex(16), digest(new_token)])
        except redis.RedisError:
            raise AccessError("Security storage is unavailable. Access denied.") from None
        errors = {"login_limit": "Too many sign-in attempts. Try again in one minute.",
                  "password": "Invalid AI access password.", "capacity": "Session capacity reached. Try again later.",
                  "session": "AI session is missing or expired. Sign in again.",
                  "minute": "AI request limit reached: 5 requests per rolling minute per session.",
                  "daily": "Daily AI request limit reached: 100 requests per UTC day."}
        if result[0] in errors:
            raise AccessError(errors[result[0]])
        return result

    def login(self, password, existing_token=None):
        expected = os.environ.get("AI_ACCESS_PASSWORD", "")
        valid = isinstance(password, str) and len(password) <= 1024 and hmac.compare_digest(digest(password), digest(expected))
        token = secrets.token_urlsafe(32)
        result = self._call("login", existing_token, valid, token)
        return existing_token if result[0] == "existing" else token

    def require_session(self, token):
        self._call("require", token)

    def reserve_request(self, token):
        self._call("reserve", token)

    def logout(self, token):
        self._call("logout", token)

    def snapshot(self, token):
        from ai_security import AccessError
        try:
            result = self._call("snapshot", token)
        except AccessError:
            return dict(state="Session Expired" if token else "Locked", authenticated=False,
                        minute_remaining=None, daily_remaining=None, expires_in=0)
        return dict(state="Authenticated", authenticated=True, minute_remaining=int(result[1]),
                    daily_remaining=int(result[2]), expires_in=int(result[3]))
