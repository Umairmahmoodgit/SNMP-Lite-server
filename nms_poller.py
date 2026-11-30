#!/usr/bin/env python3
"""NMS-style SNMP poller: polls targets on a schedule, stores samples in SQLite,
and serves the latest values over a small JSON HTTP API.

Usage: python3 nms_poller.py nms_config.json
"""
import json
import logging
import os
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from snmp_client import SnmpClient, SnmpError

log = logging.getLogger("nms")

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    target     TEXT NOT NULL,
    oid        TEXT NOT NULL,
    ts         REAL NOT NULL,
    value_text TEXT,
    value_num  REAL
);
CREATE INDEX IF NOT EXISTS samples_lookup ON samples (target, oid, ts);
CREATE TABLE IF NOT EXISTS target_status (
    target    TEXT PRIMARY KEY,
    last_poll REAL,
    ok        INTEGER,
    error     TEXT
);
"""


def format_oid(oid):
    return ".".join(str(part) for part in oid)


def parse_oid(text):
    return tuple(int(part) for part in text.strip(".").split("."))


def _as_text(value):
    if isinstance(value, tuple):
        return format_oid(value)
    return "" if value is None else str(value)


def _as_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    def add_samples(self, target, ts, rows):
        """rows: [(oid_text, value)]. Values that are None are skipped."""
        with self.lock:
            self.db.executemany(
                "INSERT INTO samples (target, oid, ts, value_text, value_num) VALUES (?, ?, ?, ?, ?)",
                [
                    (target, oid, ts, _as_text(value), _as_number(value))
                    for oid, value in rows
                    if value is not None
                ],
            )
            self.db.commit()

    def set_status(self, target, ts, ok, error):
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO target_status (target, last_poll, ok, error) VALUES (?, ?, ?, ?)",
                (target, ts, 1 if ok else 0, error),
            )
            self.db.commit()

    def statuses(self):
        with self.lock:
            rows = self.db.execute(
                "SELECT target, last_poll, ok, error FROM target_status ORDER BY target"
            ).fetchall()
        return [
            {"target": t, "last_poll": _iso(ts), "ok": bool(ok), "error": error}
            for t, ts, ok, error in rows
        ]

    def latest(self, target):
        with self.lock:
            rows = self.db.execute(
                """
                SELECT s.oid, s.value_text, s.ts FROM samples s
                JOIN (SELECT oid, MAX(ts) AS ts FROM samples WHERE target = ? GROUP BY oid) m
                  ON s.oid = m.oid AND s.ts = m.ts
                WHERE s.target = ?
                ORDER BY s.oid
                """,
                (target, target),
            ).fetchall()
        return [{"oid": oid, "value": value, "ts": _iso(ts)} for oid, value, ts in rows]

    def history(self, target, oid, limit):
        with self.lock:
            rows = self.db.execute(
                "SELECT ts, value_text FROM samples WHERE target = ? AND oid = ? "
                "ORDER BY ts DESC LIMIT ?",
                (target, oid, limit),
            ).fetchall()
        return [{"ts": _iso(ts), "value": value} for ts, value in rows]


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


class TargetPoller:
    """Polls one device on its own interval. Walks are GETBULK table walks."""

    def __init__(self, target, store, community):
        self.name = target["name"]
        self.store = store
        self.interval = target["interval"]
        self.scalars = [parse_oid(p["oid"]) for p in target["poll"] if not p.get("walk")]
        self.walks = [parse_oid(p["oid"]) for p in target["poll"] if p.get("walk")]
        self.client = SnmpClient(
            target["host"],
            community=community,
            port=target["port"],
            timeout=target["timeout"],
            retries=target["retries"],
        )

    def poll_once(self):
        ts = datetime.now(timezone.utc).timestamp()
        try:
            rows = []
            if self.scalars:
                rows += [(format_oid(oid), v) for oid, v in self.client.get(self.scalars).items()]
            for base in self.walks:
                rows += [(format_oid(oid), v) for oid, v in self.client.walk(base)]
            self.store.add_samples(self.name, ts, rows)
            self.store.set_status(self.name, ts, True, None)
            log.info("%s: stored %d values", self.name, len(rows))
        except SnmpError as exc:
            self.store.set_status(self.name, ts, False, str(exc))
            log.warning("%s: poll failed: %s", self.name, exc)

    def run(self, stop):
        while not stop.is_set():
            self.poll_once()
            stop.wait(self.interval)


def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlparse(self.path)
            parts = [p for p in url.path.split("/") if p]
            query = parse_qs(url.query)
            try:
                if parts == ["api", "targets"]:
                    return self._json(store.statuses())
                if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "latest":
                    return self._json(store.latest(parts[2]))
                if parts == ["api", "samples"]:
                    target = query["target"][0]
                    oid = query["oid"][0]
                    limit = min(int(query.get("limit", ["100"])[0]), 1000)
                    return self._json(store.history(target, oid, limit))
            except (KeyError, ValueError):
                return self._json({"error": "bad request"}, 400)
            self._json({"error": "not found"}, 404)

        def _json(self, payload, code=200):
            body = json.dumps(payload, indent=2).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            log.debug("http: " + fmt, *args)

    return Handler


def make_http_server(host, port, store):
    return ThreadingHTTPServer((host, port), make_handler(store))


def load_config(path):
    with open(path) as f:
        config = json.load(f)
    for target in config["targets"]:
        target.setdefault("port", 161)
        target.setdefault("interval", 60)
        target.setdefault("timeout", 2.0)
        target.setdefault("retries", 1)
        if "community_env" in target:
            target["community"] = os.environ.get(target["community_env"])
            if not target["community"]:
                raise ValueError(f"{target['name']}: env var {target['community_env']} is not set")
        elif "community" not in target:
            raise ValueError(f"{target['name']}: set community or community_env")
        for item in target["poll"]:
            parse_oid(item["oid"])  # fail fast on a bad OID
    return config


def main():
    logging.basicConfig(
        level=os.environ.get("NMS_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if len(sys.argv) != 2:
        sys.exit("usage: nms_poller.py CONFIG.json")
    config = load_config(sys.argv[1])

    store = Store(config.get("database", "nms.db"))
    stop = threading.Event()
    for target in config["targets"]:
        poller = TargetPoller(target, store, target["community"])
        threading.Thread(target=poller.run, args=(stop,), daemon=True).start()
        log.info("polling %s (%s) every %ss", target["name"], target["host"], target["interval"])

    http_cfg = config.get("http", {})
    server = make_http_server(http_cfg.get("host", "127.0.0.1"), http_cfg.get("port", 8080), store)
    log.info("API on http://%s:%d/api/targets", *server.server_address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
