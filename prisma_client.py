"""Client for the Prisma SD-WAN (CloudGenix) REST API. Standard library only.

Endpoint paths and response field names are kept here on purpose: if the
tenant returns something unexpected, this is the only file that needs
adjusting.
"""
import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

LOGIN_PATH = "/v2.0/api/login"
ELEMENTS_PATH = "/v2.0/api/elements"
EVENTS_QUERY_PATH = "/v2.0/api/events/query"

ALARM_SEVERITIES = ("critical", "major", "minor")
ONLINE_STATES = ("up", "online", "connected", "active")

log = logging.getLogger("prisma_snmp.client")


class PrismaError(Exception):
    """The API could not be reached, rejected the request, or returned junk."""


def _first(raw, *keys, default=""):
    for key in keys:
        value = raw.get(key)
        if value not in (None, ""):
            return value
    return default


def _content(payload):
    """List responses wrap their items in `_content`; accept a bare list too."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return payload.get("_content") or payload.get("items") or []
    return []


def _epoch_seconds(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0
    # Some endpoints report milliseconds.
    if number > 1e11:
        number /= 1000
    return int(number)


def normalize_element(raw):
    state = str(_first(raw, "state", "status")).lower()
    return {
        "id": str(_first(raw, "id", "_id")),
        "name": str(_first(raw, "name", "element_name", default="unknown")),
        "model": str(_first(raw, "model_name", "model", "hardware_model")),
        "serial": str(_first(raw, "serial_number", "serial")),
        "online": state in ONLINE_STATES,
    }


def normalize_alarm(raw, element_names):
    element_ref = str(_first(raw, "element_name", "element_id", "element"))
    return {
        "id": str(_first(raw, "id", "event_id")),
        "severity": str(_first(raw, "severity", "event_severity")).lower(),
        "code": str(_first(raw, "event_type", "event_code")),
        "message": str(_first(raw, "message", "description", "text")),
        "timestamp": _epoch_seconds(_first(raw, "event_time", "created_on", "timestamp", default=0)),
        "element": element_names.get(element_ref, element_ref),
    }


class PrismaClient:
    def __init__(self, base_url, token=None, email=None, password=None, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.email = email
        self.password = password
        self.timeout = timeout

    def login(self):
        if not (self.email and self.password):
            raise PrismaError("no valid token and no email/password to log in with")
        result = self._call(
            "POST", LOGIN_PATH, {"email": self.email, "password": self.password}, auth=False
        )
        self.token = result["x_auth_token"]
        if result.get("api_endpoint"):
            self.base_url = result["api_endpoint"].rstrip("/")

    def elements(self):
        payload = self._call("GET", ELEMENTS_PATH)
        return [normalize_element(raw) for raw in _content(payload)]

    def alarms(self, element_names=None, lookback_hours=24, limit=500):
        """Return alarm-severity events from the last `lookback_hours`."""
        element_names = element_names or {}
        now = datetime.now(timezone.utc)
        body = {
            "start_time": int((now - timedelta(hours=lookback_hours)).timestamp()),
            "end_time": int(now.timestamp()),
            "limit": limit,
        }
        payload = self._call("POST", EVENTS_QUERY_PATH, body)
        alarms = [normalize_alarm(raw, element_names) for raw in _content(payload)]
        return [a for a in alarms if a["severity"] in ALARM_SEVERITIES]

    def _call(self, method, path, body=None, auth=True, retry=True):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["x-auth-token"] = self.token

        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            # Tokens expire; log in again once and retry before giving up.
            if exc.code in (401, 403) and auth and retry and self.email:
                log.info("token rejected by %s, logging in again", path)
                self.login()
                return self._call(method, path, body, auth, retry=False)
            raise PrismaError(f"{method} {path} returned HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:
            raise PrismaError(f"{method} {path} failed: {exc}") from exc

        try:
            return json.loads(raw) if raw else None
        except ValueError as exc:
            raise PrismaError(f"{method} {path} returned non-JSON data") from exc
