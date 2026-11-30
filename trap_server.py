#!/usr/bin/env python3
"""SNMP NMS web server: connect to a device, poll it, and receive its traps.

- Connect: checks that a device answers SNMP and reads its system group.
- Poll: system info, interfaces (IF-MIB) and the CloudGenix subtree on demand.
- Traps: devices push traps to UDP port 1162 (162 needs root). They are
  stored in SQLite keyed by the sender's IP and listed per device. SNMPv3
  traps are checked against the users in --v3-users.
- Engine IDs: every SNMPv3 engine ID seen, from polling (snmpEngineID or v3
  discovery) and from traps (the sender's engine), is recorded per device so
  the two can be compared.

Usage: python3 trap_server.py [--http-port 8081] [--trap-port 1162]
                              [--device-community public] [--community public]
                              [--db traps.db]
"""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from mib import MibTree
from snmp_client import SnmpClient, SnmpError
from snmp_v3 import SnmpV3Client, TrapUser, TrapUsers, describe_engine_id, engine_hex
from snmp_v2c import (
    TAG_SEQUENCE,
    BerError,
    decode_oid,
    decode_value,
    read_tlv,
)

log = logging.getLogger("nms")

PDU_TRAP_V1 = 0xA4
PDU_TRAP_V2 = 0xA7
PDU_INFORM = 0xA6
SYS_UP_TIME_OID = (1, 3, 6, 1, 2, 1, 1, 3, 0)
SNMP_TRAP_OID = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
SNMP_TRAPS_PREFIX = (1, 3, 6, 1, 6, 3, 1, 1, 5)
ENTERPRISE_SPECIFIC = 6

SYSTEM_OIDS = {
    "sysDescr": (1, 3, 6, 1, 2, 1, 1, 1, 0),
    "sysObjectID": (1, 3, 6, 1, 2, 1, 1, 2, 0),
    "sysUpTime": SYS_UP_TIME_OID,
    "sysName": (1, 3, 6, 1, 2, 1, 1, 5, 0),
    "sysLocation": (1, 3, 6, 1, 2, 1, 1, 6, 0),
    "sysContact": (1, 3, 6, 1, 2, 1, 1, 4, 0),
}
INTERFACE_COLUMNS = [
    ("ifDescr", (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)),
    ("ifSpeed", (1, 3, 6, 1, 2, 1, 2, 2, 1, 5)),
    ("ifAdminStatus", (1, 3, 6, 1, 2, 1, 2, 2, 1, 7)),
    ("ifOperStatus", (1, 3, 6, 1, 2, 1, 2, 2, 1, 8)),
    ("ifInOctets", (1, 3, 6, 1, 2, 1, 2, 2, 1, 10)),
    ("ifOutOctets", (1, 3, 6, 1, 2, 1, 2, 2, 1, 16)),
]
CLOUDGENIX_BASE = (1, 3, 6, 1, 4, 1, 50114)
DEFAULT_MIB_DIR = Path(__file__).parent / "VendorMIB"
DEFAULT_V3_USERS = Path(__file__).parent / "trap_v3_users.json"
# SNMP-FRAMEWORK-MIB snmpEngine group.
ENGINE_ID_OID = (1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)
ENGINE_BOOTS_OID = (1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0)
ENGINE_TIME_OID = (1, 3, 6, 1, 6, 3, 10, 2, 1, 3, 0)

# Vendor MIBs, loaded in main(). Names traps, varbinds and polled OIDs.
MIBS = MibTree()

SCHEMA = """
CREATE TABLE IF NOT EXISTS traps (
    id          INTEGER PRIMARY KEY,
    ts          REAL NOT NULL,
    source_ip   TEXT NOT NULL,
    version     TEXT NOT NULL,
    trap_oid    TEXT NOT NULL,
    agent       TEXT,
    varbinds    TEXT NOT NULL,
    engine_id   TEXT,
    user        TEXT
);
CREATE INDEX IF NOT EXISTS traps_by_source ON traps (source_ip, ts);
CREATE TABLE IF NOT EXISTS engines (
    source_ip   TEXT NOT NULL,
    kind        TEXT NOT NULL,
    engine_id   TEXT NOT NULL,
    user        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    boots       INTEGER,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    count       INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (source_ip, kind, engine_id, user)
);
CREATE TABLE IF NOT EXISTS devices (
    ip            TEXT PRIMARY KEY,
    name          TEXT NOT NULL DEFAULT '',
    added         REAL NOT NULL,
    use_global    INTEGER NOT NULL DEFAULT 1,
    snmp_json     TEXT NOT NULL DEFAULT '{}',
    poll_interval INTEGER NOT NULL DEFAULT 60,
    enabled       INTEGER NOT NULL DEFAULT 1,
    last_poll     REAL,
    last_ok       INTEGER,
    last_error    TEXT,
    sys_name      TEXT NOT NULL DEFAULT '',
    sys_descr     TEXT NOT NULL DEFAULT '',
    sys_uptime    TEXT NOT NULL DEFAULT '',
    vendor_model  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS interface_snapshots (
    ip           TEXT NOT NULL,
    if_index     INTEGER NOT NULL,
    if_descr     TEXT NOT NULL DEFAULT '',
    admin_status INTEGER,
    oper_status  INTEGER,
    in_octets    INTEGER,
    out_octets   INTEGER,
    in_kbps      REAL,
    out_kbps     REAL,
    last_seen    REAL NOT NULL,
    flap_count   INTEGER NOT NULL DEFAULT 0,
    last_change  REAL,
    PRIMARY KEY (ip, if_index)
);
CREATE TABLE IF NOT EXISTS device_metrics (
    ip       TEXT NOT NULL,
    ts       REAL NOT NULL,
    cpu_pct  REAL,
    mem_pct  REAL,
    if_up    INTEGER NOT NULL DEFAULT 0,
    if_down  INTEGER NOT NULL DEFAULT 0,
    in_kbps  REAL,
    out_kbps REAL
);
CREATE INDEX IF NOT EXISTS device_metrics_lookup ON device_metrics (ip, ts);
"""

DEFAULT_GLOBAL_SNMP = {
    "version": "v2c",
    "port": 161,
    "timeout": 2.0,
    "community": "public",
    "user": "",
    "level": "noAuthNoPriv",
    "auth_protocol": "SHA",
    "auth_password": "",
    "priv_protocol": "AES",
    "priv_password": "",
    "poll_interval": 60,
}


def format_oid(oid):
    return ".".join(str(part) for part in oid)


def _as_text(value):
    if isinstance(value, tuple):
        return format_oid(value)
    return "" if value is None else str(value)


def _octets(value):
    """Raw bytes of an OCTET STRING value (decode_value gives text or colon hex)."""
    if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2})*", value):
        return bytes.fromhex(value.replace(":", ""))
    return value.encode("utf-8")


def _seconds_text(seconds):
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{days}d {hours:02d}:{minutes:02d}:{seconds:02d}"


def _uptime_text(ticks):
    """sysUpTime is in hundredths of a second."""
    if not isinstance(ticks, int):
        return ""
    return _seconds_text(ticks // 100)


# --- Human-readable trap details --------------------------------------------

# Standard SNMPv2 trap OIDs. Enterprise traps keep their raw OID as the name.
STANDARD_TRAP_NAMES = {
    (1, 3, 6, 1, 6, 3, 1, 1, 5, 1): "coldStart",
    (1, 3, 6, 1, 6, 3, 1, 1, 5, 2): "warmStart",
    (1, 3, 6, 1, 6, 3, 1, 1, 5, 3): "linkDown",
    (1, 3, 6, 1, 6, 3, 1, 1, 5, 4): "linkUp",
    (1, 3, 6, 1, 6, 3, 1, 1, 5, 5): "authenticationFailure",
    (1, 3, 6, 1, 2, 1, 15, 0, 1): "bgpEstablishedNotification",
    (1, 3, 6, 1, 2, 1, 15, 0, 2): "bgpBackwardTransNotification",
    (1, 3, 6, 1, 2, 1, 15, 7, 1): "bgpEstablished",
    (1, 3, 6, 1, 2, 1, 15, 7, 2): "bgpBackwardTransition",
}
IF_ENTRY = (1, 3, 6, 1, 2, 1, 2, 2, 1)
IF_COLUMN_NAMES = {1: "ifIndex", 2: "ifDescr", 7: "ifAdminStatus", 8: "ifOperStatus"}
BGP_PEER_ENTRY = (1, 3, 6, 1, 2, 1, 15, 3, 1)
BGP_PEER_COLUMN_NAMES = {1: "bgpPeerIdentifier", 2: "bgpPeerState", 3: "bgpPeerAdminStatus", 7: "bgpPeerRemoteAddr", 9: "bgpPeerRemoteAs", 14: "bgpPeerLastError"}
BGP_PEER_STATE_TEXT = {1: "idle", 2: "connect", 3: "active", 4: "opensent", 5: "openconfirm", 6: "established"}
IF_STATUS_TEXT = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}


def _parse_oid(text):
    return tuple(int(part) for part in text.split("."))


def describe_varbind(oid_text, value):
    """Name and readable value for one stored varbind (values are stored as text)."""
    oid = _parse_oid(oid_text)
    if oid == SYS_UP_TIME_OID and value.isdigit():
        return "sysUpTime", _uptime_text(int(value))
    if oid[: len(IF_ENTRY)] == IF_ENTRY and len(oid) in (len(IF_ENTRY) + 1, len(IF_ENTRY) + 2):
        column = oid[len(IF_ENTRY)]
        name = IF_COLUMN_NAMES.get(column)
        if name:
            if column in (7, 8) and value.isdigit():
                value = IF_STATUS_TEXT.get(int(value), value)
            if len(oid) == len(IF_ENTRY) + 2:
                name = f"{name}[{oid[-1]}]"
            return name, value
    # bgpPeerTable rows are indexed by the peer's IPv4 address (four arcs).
    if oid[: len(BGP_PEER_ENTRY)] == BGP_PEER_ENTRY and len(oid) == len(BGP_PEER_ENTRY) + 5:
        column = oid[len(BGP_PEER_ENTRY)]
        name = BGP_PEER_COLUMN_NAMES.get(column)
        if name:
            if column == 2 and value.isdigit():
                value = BGP_PEER_STATE_TEXT.get(int(value), value)
            peer = ".".join(str(part) for part in oid[-4:])
            return f"{name}[{peer}]", value
    return MIBS.describe(oid, value) or (oid_text, value)


def decode_trap(trap_oid_text, stored_varbinds):
    """Trap name and readable details for one stored trap."""
    details = []
    for vb in stored_varbinds:
        if _parse_oid(vb["oid"]) == SNMP_TRAP_OID:
            continue
        name, value = describe_varbind(vb["oid"], vb["value"])
        details.append({"name": name, "value": value})
    trap_oid = _parse_oid(trap_oid_text)
    return {
        "trap_name": STANDARD_TRAP_NAMES.get(trap_oid) or MIBS.name(trap_oid) or trap_oid_text,
        "details": details,
    }


# --- Trap decoding ----------------------------------------------------------


def _generic_trap_oid(enterprise, generic, specific):
    """SNMPv1 generic/specific trap as its SNMPv2 snmpTrapOID (RFC 3584)."""
    if generic == ENTERPRISE_SPECIFIC:
        return enterprise + (0, specific)
    return SNMP_TRAPS_PREFIX + (generic + 1,)


def _parse_varbinds(content):
    varbinds = []
    pos = 0
    while pos < len(content):
        _, varbind, pos = read_tlv(content, pos)
        _, oid_content, rest = read_tlv(varbind, 0)
        tag, value, _ = read_tlv(varbind, rest)
        varbinds.append((decode_oid(oid_content), decode_value(tag, value)))
    return varbinds


def _parse_v2(pdu):
    _, _, pos = read_tlv(pdu, 0)  # request-id
    _, _, pos = read_tlv(pdu, pos)  # error-status
    _, _, pos = read_tlv(pdu, pos)  # error-index
    _, varbind_list, _ = read_tlv(pdu, pos)
    varbinds = _parse_varbinds(varbind_list)
    trap_oid = next((value for oid, value in varbinds if oid == SNMP_TRAP_OID), None)
    if not isinstance(trap_oid, tuple):
        raise BerError("SNMPv2 trap without snmpTrapOID")
    return "v2c", trap_oid, None, varbinds


def _parse_v1(pdu):
    _, enterprise, pos = read_tlv(pdu, 0)
    _, agent_addr, pos = read_tlv(pdu, pos)
    _, generic, pos = read_tlv(pdu, pos)
    _, specific, pos = read_tlv(pdu, pos)
    _, _, pos = read_tlv(pdu, pos)  # time-stamp
    _, varbind_list, _ = read_tlv(pdu, pos)
    trap_oid = _generic_trap_oid(
        decode_oid(enterprise),
        int.from_bytes(generic, "big", signed=True),
        int.from_bytes(specific, "big", signed=True),
    )
    agent = ".".join(str(b) for b in agent_addr)
    return "v1", trap_oid, agent, _parse_varbinds(varbind_list)


def _message_version(packet):
    tag, body, _ = read_tlv(packet, 0)
    if tag != TAG_SEQUENCE:
        raise BerError("not a SNMP message")
    _, version_raw, _ = read_tlv(body, 0)
    return int.from_bytes(version_raw, "big", signed=True)


def open_v3_trap(packet, users):
    """Check an SNMPv3 message against the trap users.

    Returns (check, trap): check is TrapUsers.open()'s result (engine ID,
    user, status), trap is None unless the message is an authenticated trap.
    """
    check = users.open(packet)
    if check["status"] != "ok":
        return check, None
    if check["pdu_tag"] != PDU_TRAP_V2:
        check["status"] = "inform (not supported)" if check["pdu_tag"] == PDU_INFORM else "notATrap"
        return check, None
    _, trap_oid, _, varbinds = _parse_v2(check["pdu"])
    return check, {
        "version": "v3",
        "community": "",
        "trap_oid": trap_oid,
        "agent": None,
        "varbinds": varbinds,
        "engine_id": check["engine_id"],
        "user": check["user"],
    }


def parse_trap(packet):
    """Decode an SNMPv1 or SNMPv2c trap.

    Returns a dict with version, community, trap_oid, agent and varbinds.
    Raises BerError for anything that is not a trap.
    """
    tag, body, _ = read_tlv(packet, 0)
    if tag != TAG_SEQUENCE:
        raise BerError("not a SNMP message")
    _, version_raw, pos = read_tlv(body, 0)
    _, community, pos = read_tlv(body, pos)
    pdu_tag, pdu, _ = read_tlv(body, pos)
    version = int.from_bytes(version_raw, "big", signed=True)

    if pdu_tag == PDU_TRAP_V2 and version == 1:
        version_name, trap_oid, agent, varbinds = _parse_v2(pdu)
    elif pdu_tag == PDU_TRAP_V1 and version == 0:
        version_name, trap_oid, agent, varbinds = _parse_v1(pdu)
    else:
        raise BerError(f"not a trap: version {version}, PDU {pdu_tag:#x}")

    return {
        "version": version_name,
        "community": community.decode(errors="replace"),
        "trap_oid": trap_oid,
        "agent": agent,
        "varbinds": varbinds,
    }


# --- Storage ----------------------------------------------------------------


class TrapStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript(SCHEMA)
            # Databases from before SNMPv3 traps lack these columns.
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(traps)")}
            for name in ("engine_id", "user"):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE traps ADD COLUMN {name} TEXT")
            dev_cols = {row[1] for row in self.db.execute("PRAGMA table_info(devices)")}
            dev_migrations = {
                "use_global": "INTEGER NOT NULL DEFAULT 1",
                "snmp_json": "TEXT NOT NULL DEFAULT '{}'",
                "poll_interval": "INTEGER NOT NULL DEFAULT 60",
                "enabled": "INTEGER NOT NULL DEFAULT 1",
                "last_poll": "REAL",
                "last_ok": "INTEGER",
                "last_error": "TEXT",
                "sys_name": "TEXT NOT NULL DEFAULT ''",
                "sys_descr": "TEXT NOT NULL DEFAULT ''",
                "sys_uptime": "TEXT NOT NULL DEFAULT ''",
                "vendor_model": "TEXT NOT NULL DEFAULT ''",
            }
            for col, col_def in dev_migrations.items():
                if col not in dev_cols:
                    self.db.execute(f"ALTER TABLE devices ADD COLUMN {col} {col_def}")
            if_cols = {row[1] for row in self.db.execute("PRAGMA table_info(interface_snapshots)")}
            for col in ("in_kbps", "out_kbps"):
                if col not in if_cols:
                    self.db.execute(f"ALTER TABLE interface_snapshots ADD COLUMN {col} REAL")
            met_cols = {row[1] for row in self.db.execute("PRAGMA table_info(device_metrics)")}
            for col in ("in_kbps", "out_kbps"):
                if col not in met_cols:
                    self.db.execute(f"ALTER TABLE device_metrics ADD COLUMN {col} REAL")
            self.db.commit()

    def add(self, source_ip, ts, trap):
        varbinds = [
            {"oid": format_oid(oid), "value": _as_text(value)} for oid, value in trap["varbinds"]
        ]
        with self.lock:
            self.db.execute(
                "INSERT INTO traps (ts, source_ip, version, trap_oid, agent, varbinds, engine_id, user) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ts,
                    source_ip,
                    trap["version"],
                    format_oid(trap["trap_oid"]),
                    trap["agent"],
                    json.dumps(varbinds),
                    trap["engine_id"].hex() if trap.get("engine_id") else None,
                    trap.get("user"),
                ),
            )
            self.db.commit()

    def record_engine(self, source_ip, kind, engine_id, user, status, boots, ts):
        """Note an engine ID seen from a device. kind is "poll" or "trap"."""
        with self.lock:
            self.db.execute(
                "INSERT INTO engines (source_ip, kind, engine_id, user, status, boots, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(source_ip, kind, engine_id, user) DO UPDATE SET "
                "status = excluded.status, boots = excluded.boots, "
                "last_seen = excluded.last_seen, count = count + 1",
                (source_ip, kind, engine_id.hex(), user or "", status, boots, ts, ts),
            )
            self.db.commit()

    def engines(self, source_ip=None):
        """Engine IDs seen, newest first, each with its decoded meaning."""
        sql = "SELECT source_ip, kind, engine_id, user, status, boots, first_seen, last_seen, count FROM engines"
        params = []
        if source_ip:
            sql += " WHERE source_ip = ?"
            params.append(source_ip)
        sql += " ORDER BY last_seen DESC"
        with self.lock:
            rows = self.db.execute(sql, params).fetchall()
        return [
            {
                "source_ip": ip,
                "kind": kind,
                "engine_id": engine_hex(bytes.fromhex(engine_id)),
                "description": describe_engine_id(bytes.fromhex(engine_id))["summary"],
                "user": user,
                "status": status,
                "boots": boots,
                "first_seen": datetime.fromtimestamp(first, timezone.utc).isoformat(),
                "last_seen": datetime.fromtimestamp(last, timezone.utc).isoformat(),
                "count": count,
            }
            for ip, kind, engine_id, user, status, boots, first, last, count in rows
        ]

    def get_setting(self, key, default=None):
        with self.lock:
            row = self.db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_setting(self, key, value):
        with self.lock:
            self.db.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )
            self.db.commit()

    def active_mibs(self):
        return self.get_setting("active_mibs", None)

    def set_active_mibs(self, files):
        self.set_setting("active_mibs", list(files))

    def ui_auth(self):
        return self.get_setting("ui_auth", None)

    def set_ui_auth(self, username, password):
        salt = secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 100_000).hex()
        record = {"username": username, "salt": salt, "password_hash": digest}
        self.set_setting("ui_auth", record)
        return record

    def global_snmp(self):
        stored = self.get_setting("global_snmp", {})
        return {**DEFAULT_GLOBAL_SNMP, **stored}

    def set_global_snmp(self, params):
        current = self.global_snmp()
        updated = {**current}
        for key in DEFAULT_GLOBAL_SNMP:
            if key not in params:
                continue
            if key in ("auth_password", "priv_password") and params[key] == "":
                continue
            updated[key] = params[key]
        updated["port"] = int(updated.get("port", 161))
        updated["timeout"] = float(updated.get("timeout", 2.0))
        updated["poll_interval"] = max(0, int(updated.get("poll_interval", 60)))
        self.set_setting("global_snmp", updated)
        return updated

    def devices(self):
        with self.lock:
            rows = self.db.execute(
                "SELECT ip, name, use_global, snmp_json, poll_interval, enabled, "
                "last_poll, last_ok, last_error, sys_name, sys_descr, sys_uptime, vendor_model "
                "FROM devices ORDER BY name, ip"
            ).fetchall()
        result = []
        for (
            ip, name, use_global, snmp_json, poll_interval, enabled,
            last_poll, last_ok, last_error, sys_name, sys_descr, sys_uptime, vendor_model,
        ) in rows:
            snmp = json.loads(snmp_json or "{}")
            result.append({
                "ip": ip,
                "name": name,
                "use_global": bool(use_global),
                "snmp": _redact_snmp(snmp),
                "poll_interval": poll_interval,
                "enabled": bool(enabled),
                "last_poll": datetime.fromtimestamp(last_poll, timezone.utc).isoformat() if last_poll else None,
                "last_ok": None if last_ok is None else bool(last_ok),
                "last_error": last_error,
                "sys_name": sys_name or "",
                "sys_descr": sys_descr or "",
                "sys_uptime": sys_uptime or "",
                "vendor_model": vendor_model or "",
            })
        return result

    def get_device_raw(self, ip):
        with self.lock:
            row = self.db.execute(
                "SELECT ip, name, use_global, snmp_json, poll_interval, enabled, last_poll "
                "FROM devices WHERE ip = ?",
                (ip,),
            ).fetchone()
        if not row:
            return None
        return {
            "ip": row[0],
            "name": row[1],
            "use_global": bool(row[2]),
            "snmp": json.loads(row[3] or "{}"),
            "poll_interval": row[4],
            "enabled": bool(row[5]),
            "last_poll": row[6],
        }

    def save_device(self, ip, name, ts, use_global=True, snmp=None, poll_interval=60, enabled=True):
        existing = self.get_device_raw(ip)
        merged_snmp = dict(existing["snmp"]) if existing else {}
        if snmp is not None:
            for k, v in snmp.items():
                if k in ("auth_password", "priv_password") and v == "" and k in merged_snmp:
                    continue
                merged_snmp[k] = v
        with self.lock:
            self.db.execute(
                "INSERT INTO devices (ip, name, added, use_global, snmp_json, poll_interval, enabled) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET name = excluded.name, "
                "use_global = excluded.use_global, snmp_json = excluded.snmp_json, "
                "poll_interval = excluded.poll_interval, enabled = excluded.enabled",
                (ip, name, ts, 1 if use_global else 0, json.dumps(merged_snmp),
                 max(0, int(poll_interval)), 1 if enabled else 0),
            )
            self.db.commit()

    def remove_device(self, ip):
        with self.lock:
            self.db.execute("DELETE FROM devices WHERE ip = ?", (ip,))
            self.db.execute("DELETE FROM interface_snapshots WHERE ip = ?", (ip,))
            self.db.commit()

    def due_devices(self, now):
        with self.lock:
            rows = self.db.execute(
                "SELECT ip, name, use_global, snmp_json, poll_interval, last_poll "
                "FROM devices WHERE enabled = 1 AND poll_interval > 0"
            ).fetchall()
        due = []
        for ip, name, use_global, snmp_json, poll_interval, last_poll in rows:
            if last_poll is None or (now - last_poll) >= poll_interval:
                due.append({
                    "ip": ip,
                    "name": name,
                    "use_global": bool(use_global),
                    "snmp": json.loads(snmp_json or "{}"),
                })
        return due

    def record_poll_result(
        self, ip, ts, ok, error=None, system=None, vendor_model="", interfaces=None, cpu_pct=None, mem_pct=None
    ):
        system = system or {}
        with self.lock:
            self.db.execute(
                "UPDATE devices SET last_poll = ?, last_ok = ?, last_error = ?, "
                "sys_name = CASE WHEN ? != '' THEN ? ELSE sys_name END, "
                "sys_descr = CASE WHEN ? != '' THEN ? ELSE sys_descr END, "
                "sys_uptime = CASE WHEN ? != '' THEN ? ELSE sys_uptime END, "
                "vendor_model = CASE WHEN ? != '' THEN ? ELSE vendor_model END "
                "WHERE ip = ?",
                (
                    ts, 1 if ok else 0, error,
                    system.get("sysName", ""), system.get("sysName", ""),
                    system.get("sysDescr", ""), system.get("sysDescr", ""),
                    system.get("uptime", ""), system.get("uptime", ""),
                    vendor_model, vendor_model,
                    ip,
                ),
            )
            if_up = 0
            if_down = 0
            total_in_kbps = 0.0
            total_out_kbps = 0.0
            has_rate = False
            if interfaces is not None:
                prev_rows = {
                    r[0]: (r[1], r[2], r[3], r[4], r[5], r[6])
                    for r in self.db.execute(
                        "SELECT if_index, oper_status, flap_count, last_change, in_octets, out_octets, last_seen "
                        "FROM interface_snapshots WHERE ip = ?",
                        (ip,),
                    ).fetchall()
                }
                for row in interfaces:
                    idx = int(row["ifIndex"])
                    admin = _to_int(row.get("ifAdminStatus"))
                    oper = _to_int(row.get("ifOperStatus"))
                    if oper == 1:
                        if_up += 1
                    elif admin == 1:
                        if_down += 1
                    in_oct = _to_int(row.get("ifInOctets"))
                    out_oct = _to_int(row.get("ifOutOctets"))
                    descr = str(row.get("ifDescr") or "")
                    prev_oper, flap_count, last_change, prev_in, prev_out, prev_seen = prev_rows.get(
                        idx, (None, 0, None, None, None, None)
                    )
                    if prev_oper is not None and oper is not None and prev_oper != oper:
                        flap_count += 1
                        last_change = ts
                    if_in_kbps = None
                    if_out_kbps = None
                    if prev_seen is not None and 0 < (ts - prev_seen) <= 3600:
                        dt = ts - prev_seen
                        if prev_in is not None and in_oct is not None:
                            delta_in = in_oct - prev_in if in_oct >= prev_in else (2**32 - prev_in) + in_oct
                            rate = (delta_in * 8.0) / (dt * 1000.0)
                            if 0 <= rate <= 10_000_000:
                                if_in_kbps = round(rate, 2)
                                total_in_kbps += rate
                                has_rate = True
                        if prev_out is not None and out_oct is not None:
                            delta_out = out_oct - prev_out if out_oct >= prev_out else (2**32 - prev_out) + out_oct
                            rate = (delta_out * 8.0) / (dt * 1000.0)
                            if 0 <= rate <= 10_000_000:
                                if_out_kbps = round(rate, 2)
                                total_out_kbps += rate
                                has_rate = True
                    self.db.execute(
                        "INSERT INTO interface_snapshots "
                        "(ip, if_index, if_descr, admin_status, oper_status, in_octets, out_octets, in_kbps, out_kbps, last_seen, flap_count, last_change) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(ip, if_index) DO UPDATE SET "
                        "if_descr = excluded.if_descr, admin_status = excluded.admin_status, "
                        "oper_status = excluded.oper_status, in_octets = excluded.in_octets, "
                        "out_octets = excluded.out_octets, in_kbps = excluded.in_kbps, "
                        "out_kbps = excluded.out_kbps, last_seen = excluded.last_seen, "
                        "flap_count = excluded.flap_count, last_change = excluded.last_change",
                        (ip, idx, descr, admin, oper, in_oct, out_oct, if_in_kbps, if_out_kbps, ts, flap_count, last_change),
                    )
            if ok:
                self.db.execute(
                    "INSERT INTO device_metrics (ip, ts, cpu_pct, mem_pct, if_up, if_down, in_kbps, out_kbps) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ip, ts, cpu_pct, mem_pct, if_up, if_down,
                        round(total_in_kbps, 2) if has_rate else None,
                        round(total_out_kbps, 2) if has_rate else None,
                    ),
                )
                self.db.execute("DELETE FROM device_metrics WHERE ts < ?", (ts - 7 * 86400,))
            self.db.commit()

    def metrics(self, source_ip=None, limit=60):
        """Time-series CPU, memory, traffic kbps, and interface up/down counts, oldest first."""
        sql = "SELECT ip, ts, cpu_pct, mem_pct, if_up, if_down, in_kbps, out_kbps FROM device_metrics"
        params = []
        if source_ip:
            sql += " WHERE ip = ?"
            params.append(source_ip)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        with self.lock:
            rows = self.db.execute(sql, params).fetchall()
        return [
            {
                "ip": ip,
                "time": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
                "cpu_pct": cpu_pct,
                "mem_pct": mem_pct,
                "if_up": if_up,
                "if_down": if_down,
                "in_kbps": in_kbps,
                "out_kbps": out_kbps,
            }
            for ip, ts, cpu_pct, mem_pct, if_up, if_down, in_kbps, out_kbps in reversed(rows)
        ]

    def device_interfaces(self, ip):
        with self.lock:
            rows = self.db.execute(
                "SELECT if_index, if_descr, admin_status, oper_status, in_octets, out_octets, in_kbps, out_kbps, flap_count, last_seen "
                "FROM interface_snapshots WHERE ip = ? ORDER BY if_index",
                (ip,),
            ).fetchall()
        return [
            {
                "if_index": idx,
                "if_descr": descr,
                "admin_status": admin,
                "oper_status": oper,
                "in_octets": in_oct,
                "out_octets": out_oct,
                "in_kbps": in_kbps,
                "out_kbps": out_kbps,
                "flap_count": flaps,
                "last_seen": datetime.fromtimestamp(last_seen, timezone.utc).isoformat() if last_seen else None,
            }
            for idx, descr, admin, oper, in_oct, out_oct, in_kbps, out_kbps, flaps, last_seen in rows
        ]

    def dashboard(self, mib_tree, now=None):
        now = now or datetime.now(timezone.utc).timestamp()
        cutoff_24h = now - 86400
        devices = self.devices()
        with self.lock:
            if_rows = self.db.execute(
                "SELECT ip, if_index, if_descr, admin_status, oper_status, flap_count, last_change "
                "FROM interface_snapshots ORDER BY ip, if_index"
            ).fetchall()
            traps_24h = self.db.execute(
                "SELECT COUNT(*) FROM traps WHERE ts >= ?", (cutoff_24h,)
            ).fetchone()[0]
            recent_traps = self.db.execute(
                "SELECT ts, source_ip, version, trap_oid, varbinds FROM traps "
                "WHERE ts >= ? ORDER BY ts DESC LIMIT 100",
                (cutoff_24h,),
            ).fetchall()
            bad_engines = self.db.execute(
                "SELECT source_ip, kind, user, status, count, last_seen FROM engines "
                "WHERE status != 'ok' ORDER BY last_seen DESC LIMIT 50"
            ).fetchall()

        if_counts = {}
        interfaces_down = []
        flapping_interfaces = []
        dev_names = {d["ip"]: d["name"] or d["sys_name"] or d["ip"] for d in devices}

        for ip, idx, descr, admin, oper, flaps, last_change in if_rows:
            counts = if_counts.setdefault(ip, {"up": 0, "down": 0, "total": 0})
            counts["total"] += 1
            if oper == 1:
                counts["up"] += 1
            elif admin == 1:
                counts["down"] += 1
                interfaces_down.append({
                    "ip": ip,
                    "device": dev_names.get(ip, ip),
                    "if_index": idx,
                    "if_descr": descr or f"if#{idx}",
                    "admin_status": admin,
                    "oper_status": oper,
                })
            if flaps and flaps > 0:
                flapping_interfaces.append({
                    "ip": ip,
                    "device": dev_names.get(ip, ip),
                    "if_index": idx,
                    "if_descr": descr or f"if#{idx}",
                    "flap_count": flaps,
                    "oper_status": oper,
                    "last_change": datetime.fromtimestamp(last_change, timezone.utc).isoformat() if last_change else None,
                })

        trap_alerts = []
        issue_keywords = ("down", "unreachable", "degraded", "stop", "fail", "error", "backward")
        for ts, source_ip, version, trap_oid, varbinds_json in recent_traps:
            decoded = decode_trap(trap_oid, json.loads(varbinds_json))
            name_lower = decoded["trap_name"].lower()
            if any(k in name_lower for k in issue_keywords):
                trap_alerts.append({
                    "time": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
                    "ip": source_ip,
                    "device": dev_names.get(source_ip, source_ip),
                    "trap_name": decoded["trap_name"],
                    "trap_oid": trap_oid,
                    "version": version,
                    "details": decoded["details"],
                })

        unreachable = []
        healthy_count = 0
        never_polled = 0
        for d in devices:
            c = if_counts.get(d["ip"], {"up": 0, "down": 0, "total": 0})
            d["if_up"] = c["up"]
            d["if_down"] = c["down"]
            d["if_total"] = c["total"]
            if d["last_ok"] is True:
                healthy_count += 1
            elif d["last_ok"] is False:
                unreachable.append({
                    "ip": d["ip"],
                    "device": dev_names.get(d["ip"], d["ip"]),
                    "error": d["last_error"] or "poll failed",
                    "last_poll": d["last_poll"],
                })
            else:
                never_polled += 1

        engine_issues = [
            {
                "ip": ip,
                "device": dev_names.get(ip, ip),
                "kind": kind,
                "user": user,
                "status": status,
                "count": count,
                "last_seen": datetime.fromtimestamp(last_seen, timezone.utc).isoformat(),
            }
            for ip, kind, user, status, count, last_seen in bad_engines
        ]

        return {
            "infra": {
                "total_devices": len(devices),
                "healthy_devices": healthy_count,
                "unreachable_devices": len(unreachable),
                "never_polled": never_polled,
                "traps_24h": traps_24h,
                "active_mibs": mib_tree.files,
                "vendor_prefixes": [format_oid(p) for p in mib_tree.enterprise_prefixes()],
            },
            "devices": devices,
            "operational": {
                "unreachable": unreachable,
                "interfaces_down": interfaces_down,
                "flapping_interfaces": flapping_interfaces,
                "trap_alerts": trap_alerts[:50],
                "engine_issues": engine_issues,
            },
        }

    def list(self, source_ip=None, limit=200):
        """Newest first. source_ip=None returns traps from every device."""
        sql = "SELECT ts, source_ip, version, trap_oid, agent, varbinds, engine_id, user FROM traps"
        params = []
        if source_ip:
            sql += " WHERE source_ip = ?"
            params.append(source_ip)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        params.append(limit)
        with self.lock:
            rows = self.db.execute(sql, params).fetchall()
        return [
            {
                "time": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
                "source_ip": source_ip_,
                "version": version,
                "trap_oid": trap_oid,
                "agent": agent,
                "varbinds": json.loads(varbinds),
                "engine_id": engine_hex(bytes.fromhex(engine_id)) if engine_id else None,
                "user": user,
                **decode_trap(trap_oid, json.loads(varbinds)),
            }
            for ts, source_ip_, version, trap_oid, agent, varbinds, engine_id, user in rows
        ]


def receive_loop(sock, community, store, v3_users=None):
    """Store every v1/v2c trap with the expected community string and every
    SNMPv3 trap that authenticates as one of v3_users.

    The engine ID of every SNMPv3 message is recorded, accepted or not.
    """
    v3_users = v3_users or TrapUsers()
    while True:
        try:
            packet, (source_ip, _) = sock.recvfrom(65535)
        except OSError:
            return
        now = datetime.now(timezone.utc).timestamp()
        try:
            if _message_version(packet) == 3:
                check, trap = open_v3_trap(packet, v3_users)
            else:
                check, trap = None, parse_trap(packet)
        except (BerError, ValueError, IndexError):
            log.debug("ignored non-trap packet from %s", source_ip)
            continue
        if check is not None:
            store.record_engine(
                source_ip, "trap", check["engine_id"], check["user"], check["status"], check["boots"], now
            )
            if trap is None:
                log.warning(
                    "dropped SNMPv3 message from %s: %s (user %r, engine %s)",
                    source_ip, check["status"], check["user"], engine_hex(check["engine_id"]),
                )
                continue
            store.add(source_ip, now, trap)
            log.info("trap %s from %s (v3, engine %s)", format_oid(trap["trap_oid"]), source_ip,
                     engine_hex(check["engine_id"]))
            continue
        if trap["community"] != community:
            log.warning("dropped trap from %s with wrong community", source_ip)
            continue
        store.add(source_ip, now, trap)
        log.info("trap %s from %s (%s)", format_oid(trap["trap_oid"]), source_ip, trap["version"])


def load_v3_users(path):
    """TrapUsers from a JSON list. Passwords come from the file or, better,
    from environment variables named by auth_password_env / priv_password_env."""
    path = Path(path)
    if not path.exists():
        return TrapUsers()
    users = []
    for entry in json.loads(path.read_text()):
        def secret(name):
            env = entry.get(f"{name}_env")
            if env:
                if env not in os.environ:
                    raise SystemExit(f"{path}: environment variable {env} is not set")
                return os.environ[env]
            return entry.get(name)

        users.append(TrapUser(
            entry["user"],
            level=entry.get("level", "authPriv"),
            auth_protocol=entry.get("auth_protocol", "SHA"),
            auth_password=secret("auth_password"),
            priv_protocol=entry.get("priv_protocol", "AES"),
            priv_password=secret("priv_password"),
            engine_ids=[bytes.fromhex(e[2:] if e.lower().startswith("0x") else e) for e in entry.get("engine_ids", [])],
        ))
    return TrapUsers(users)


def open_trap_socket(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    return sock


# --- Device access ----------------------------------------------------------


def build_client(ip, params, config):
    """Client for one device from the SNMP settings the page sent.

    Missing settings fall back to the command-line defaults. Raises ValueError
    for a malformed request and SnmpError for settings the client can't use.
    """
    version = params.get("version", "v2c")
    port = int(params.get("port", config["device_port"]))
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} is out of range")
    timeout = float(params.get("timeout", config["snmp_timeout"]))
    if version == "v2c":
        community = str(params.get("community", config["device_community"]))
        return SnmpClient(ip, community=community, port=port, timeout=timeout, retries=1)
    if version == "v3":
        return SnmpV3Client(
            ip,
            user=str(params.get("user", "")),
            level=str(params.get("level", "noAuthNoPriv")),
            auth_protocol=str(params.get("auth_protocol", "SHA")),
            auth_password=params.get("auth_password") or None,
            priv_protocol=str(params.get("priv_protocol", "AES")),
            priv_password=params.get("priv_password") or None,
            port=port,
            timeout=timeout,
            retries=1,
        )
    raise ValueError(f"unknown SNMP version {version!r}")


def read_engine(client):
    """The device's SNMP engine as (engine_id, boots, time), or None.

    Over SNMPv3 this is what discovery learned, the engine the keys are
    localized to. Over v2c it is snmpEngineID, if the agent exposes it.
    """
    if isinstance(client, SnmpV3Client) and client.engine:
        return client.engine
    try:
        values = client.get([ENGINE_ID_OID, ENGINE_BOOTS_OID, ENGINE_TIME_OID])
    except SnmpError:
        return None
    engine_id = values.get(ENGINE_ID_OID)
    if not isinstance(engine_id, str) or not engine_id:
        return None
    return _octets(engine_id), values.get(ENGINE_BOOTS_OID), values.get(ENGINE_TIME_OID)


def engine_info(engine):
    """JSON-friendly view of read_engine()'s result."""
    if engine is None:
        return None
    engine_id, boots, engine_time = engine
    info = describe_engine_id(engine_id)
    info["boots"] = boots
    info["time"] = _seconds_text(engine_time) if isinstance(engine_time, int) else ""
    return info


def connect_device(ip, params, config, store=None):
    """Check that the device answers SNMP. Never raises for an unreachable device."""
    base = {"ip": ip, "trap_port": config["trap_port"]}
    try:
        client = build_client(ip, params, config)
        values = client.get(list(SYSTEM_OIDS.values()))
    except (SnmpError, ValueError) as exc:
        return {**base, "connected": False, "error": str(exc)}
    system = {name: _system_text(name, values.get(oid)) for name, oid in SYSTEM_OIDS.items()}
    system["uptime"] = _uptime_text(values.get(SYS_UP_TIME_OID))
    engine = read_engine(client)
    if engine and store is not None:
        user = params.get("user", "") if params.get("version") == "v3" else ""
        store.record_engine(ip, "poll", engine[0], user, "ok", engine[1],
                            datetime.now(timezone.utc).timestamp())
    return {**base, "connected": True, "error": None, "system": system, "engine": engine_info(engine)}


def _system_text(name, value):
    """sysObjectID names the device model when a loaded MIB defines it."""
    text = _as_text(value)
    if name == "sysObjectID" and isinstance(value, tuple) and MIBS.name(value):
        return f"{MIBS.name(value)} ({text})"
    return text


def poll_system(client):
    values = client.get(list(SYSTEM_OIDS.values()))
    rows = [
        {"name": name, "oid": format_oid(oid), "value": _system_text(name, values.get(oid))}
        for name, oid in SYSTEM_OIDS.items()
    ]
    info = engine_info(read_engine(client))
    if info:
        rows += [
            {"name": "snmpEngineID", "oid": format_oid(ENGINE_ID_OID), "value": info["hex"]},
            {"name": "snmpEngineBoots", "oid": format_oid(ENGINE_BOOTS_OID), "value": _as_text(info["boots"])},
            {"name": "snmpEngineTime", "oid": format_oid(ENGINE_TIME_OID), "value": info["time"]},
        ]
    return rows


def poll_interfaces(client):
    by_index = {}
    for name, base in INTERFACE_COLUMNS:
        for oid, value in client.walk(base):
            index = oid[len(base)]
            by_index.setdefault(index, {"ifIndex": index})[name] = _as_text(value)
    return [by_index[index] for index in sorted(by_index)]


def _to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _redact_snmp(params):
    """Mask SNMPv3 secrets before sending device/global config to the browser."""
    if not isinstance(params, dict):
        return {}
    out = dict(params)
    for secret_key in ("auth_password", "priv_password"):
        has_key = f"has_{secret_key}"
        out[has_key] = bool(out.get(secret_key))
        out.pop(secret_key, None)
    return out


def _resolve_device_snmp(ip, params, config, store=None):
    """Resolve effective SNMP params: explicit request params -> stored device -> global -> CLI defaults."""
    resolved = {}
    if store is not None:
        dev = store.get_device_raw(ip) if ip else None
        if dev:
            if dev["use_global"]:
                resolved.update(store.global_snmp())
            else:
                resolved.update(store.global_snmp())
                resolved.update({k: v for k, v in dev["snmp"].items() if v not in (None, "")})
        else:
            resolved.update(store.global_snmp())
    if params:
        use_global = params.get("use_global")
        if use_global is True and store is not None:
            resolved = dict(store.global_snmp())
        else:
            for k, v in params.items():
                if k == "use_global":
                    continue
                if k in ("auth_password", "priv_password") and v == "":
                    continue
                resolved[k] = v
    return resolved


def poll_vendor(client):
    prefixes = MIBS.enterprise_prefixes() or [CLOUDGENIX_BASE]
    rows = []
    for base in prefixes:
        for oid, value in client.walk(base):
            text = _as_text(value)
            name, text = MIBS.describe(oid, text) or ("", text)
            rows.append({"name": name, "oid": format_oid(oid), "value": text})
    return rows


poll_cloudgenix = poll_vendor


POLLS = {
    "system": poll_system,
    "interfaces": poll_interfaces,
    "vendor": poll_vendor,
    "cloudgenix": poll_vendor,
}


def _ping_host(ip):
    """Run a single ICMP echo check; returns {ok, rtt_ms, detail}."""
    ping_bin = shutil.which("ping")
    if not ping_bin:
        return {"ok": None, "rtt_ms": None, "detail": "ping command unavailable"}
    wait_flag = "-W"
    wait_val = "2000" if sys.platform == "darwin" else "2"
    try:
        proc = subprocess.run(
            [ping_bin, "-c", "1", wait_flag, wait_val, ip],
            capture_output=True,
            text=True,
            timeout=4,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "rtt_ms": None, "detail": str(exc)}
    output = (proc.stdout or "") + (proc.stderr or "")
    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output)
    rtt = float(match.group(1)) if match else None
    if proc.returncode == 0:
        return {"ok": True, "rtt_ms": rtt, "detail": f"reachable ({rtt} ms)" if rtt is not None else "reachable"}
    return {"ok": False, "rtt_ms": None, "detail": "no ICMP reply (host down or ICMP blocked)"}


def troubleshoot_device(ip, params, config, store=None):
    """Run step-by-step device diagnostics: IP -> ICMP -> UDP/SNMP port -> Auth/MIB."""
    effective = _resolve_device_snmp(ip, params, config, store)
    port = int(effective.get("port", config["device_port"]))
    version = effective.get("version", "v2c")
    steps = []

    ping_res = _ping_host(ip)
    steps.append({
        "step": "icmp",
        "label": "Network Reachability (ICMP)",
        "ok": ping_res["ok"] is not False,
        "status": "pass" if ping_res["ok"] else ("warn" if ping_res["ok"] is None else "fail"),
        "detail": ping_res["detail"],
    })

    try:
        client = build_client(ip, effective, config)
    except (ValueError, SnmpError) as exc:
        steps.append({
            "step": "snmp",
            "label": f"SNMP {version} Port {port} & Auth",
            "ok": False,
            "status": "fail",
            "detail": str(exc),
        })
        return {"ip": ip, "ok": False, "steps": steps, "system": None, "engine": None}

    try:
        values = client.get(list(SYSTEM_OIDS.values()))
    except SnmpError as exc:
        err = str(exc)
        port_open = "refused" not in err.lower() and "unreachable" not in err.lower()
        steps.append({
            "step": "snmp_port",
            "label": f"SNMP UDP Port {port}",
            "ok": False,
            "status": "fail",
            "detail": err if not port_open else f"no SNMP response on UDP/{port} ({err}) — check port, ACL, or {version} credentials",
        })
        return {"ip": ip, "ok": False, "steps": steps, "system": None, "engine": None}

    steps.append({
        "step": "snmp_port",
        "label": f"SNMP UDP Port {port}",
        "ok": True,
        "status": "pass",
        "detail": f"UDP/{port} open and responding",
    })
    steps.append({
        "step": "snmp_auth",
        "label": f"SNMP {version} Authentication",
        "ok": True,
        "status": "pass",
        "detail": "authenticated and read system group",
    })

    system = {name: _system_text(name, values.get(oid)) for name, oid in SYSTEM_OIDS.items()}
    system["uptime"] = _uptime_text(values.get(SYS_UP_TIME_OID))
    engine = read_engine(client)
    if engine and store is not None:
        user = effective.get("user", "") if version == "v3" else ""
        store.record_engine(ip, "poll", engine[0], user, "ok", engine[1], datetime.now(timezone.utc).timestamp())

    sys_obj = values.get(SYSTEM_OIDS["sysObjectID"])
    mib_match = isinstance(sys_obj, tuple) and MIBS.name(sys_obj)
    steps.append({
        "step": "vendor_mib",
        "label": "Active Vendor MIB Match",
        "ok": True,
        "status": "pass" if mib_match else "warn",
        "detail": f"matched {mib_match}" if mib_match else f"sysObjectID {_as_text(sys_obj)} not in active MIBs (generic MIB-2 still works)",
    })

    return {
        "ip": ip,
        "ok": True,
        "steps": steps,
        "system": system,
        "engine": engine_info(engine),
        "trap_port": config["trap_port"],
    }


HR_PROCESSOR_LOAD = (1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2)
HR_STORAGE_TYPE = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 2)
HR_STORAGE_DESCR = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3)
HR_STORAGE_UNITS = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 4)
HR_STORAGE_SIZE = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5)
HR_STORAGE_USED = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6)
HR_STORAGE_RAM_OID = (1, 3, 6, 1, 2, 1, 25, 2, 1, 2)
UCD_CPU_IDLE = (1, 3, 6, 1, 4, 1, 2021, 11, 11, 0)
UCD_MEM_TOTAL = (1, 3, 6, 1, 4, 1, 2021, 4, 5, 0)
UCD_MEM_AVAIL = (1, 3, 6, 1, 4, 1, 2021, 4, 6, 0)
UCD_MEM_BUFFER = (1, 3, 6, 1, 4, 1, 2021, 4, 14, 0)
UCD_MEM_CACHED = (1, 3, 6, 1, 4, 1, 2021, 4, 15, 0)


def poll_cpu_mem(client):
    """Best-effort vendor-agnostic CPU % and real active Memory %."""
    cpu_pct = None
    mem_pct = None
    try:
        loads = [float(v) for _, v in client.walk(HR_PROCESSOR_LOAD) if isinstance(v, (int, float))]
        if loads:
            cpu_pct = round(sum(loads) / len(loads), 1)
    except SnmpError:
        pass

    # Prefer UCD-SNMP-MIB active memory (excludes Linux buffers + page cache).
    try:
        ucd = client.get([UCD_CPU_IDLE, UCD_MEM_TOTAL, UCD_MEM_AVAIL, UCD_MEM_BUFFER, UCD_MEM_CACHED])
        if cpu_pct is None and isinstance(ucd.get(UCD_CPU_IDLE), (int, float)):
            cpu_pct = round(max(0.0, 100.0 - float(ucd[UCD_CPU_IDLE])), 1)
        total = _to_int(ucd.get(UCD_MEM_TOTAL))
        avail = _to_int(ucd.get(UCD_MEM_AVAIL))
        if total and total > 0 and avail is not None:
            buf = _to_int(ucd.get(UCD_MEM_BUFFER)) or 0
            cached = _to_int(ucd.get(UCD_MEM_CACHED)) or 0
            active_used = max(0, total - avail - buf - cached)
            mem_pct = round((active_used / total) * 100.0, 1)
    except SnmpError:
        pass

    if mem_pct is None:
        try:
            types = {oid[len(HR_STORAGE_TYPE):]: val for oid, val in client.walk(HR_STORAGE_TYPE)}
            descrs = {oid[len(HR_STORAGE_DESCR):]: str(val) for oid, val in client.walk(HR_STORAGE_DESCR)}
            units = {oid[len(HR_STORAGE_UNITS):]: _to_int(val) or 1 for oid, val in client.walk(HR_STORAGE_UNITS)}
            sizes = {oid[len(HR_STORAGE_SIZE):]: _to_int(val) for oid, val in client.walk(HR_STORAGE_SIZE)}
            useds = {oid[len(HR_STORAGE_USED):]: _to_int(val) for oid, val in client.walk(HR_STORAGE_USED)}
            ram_total = None
            ram_used = None
            reclaimable = 0
            for idx, stype in types.items():
                d_low = descrs.get(idx, "").lower()
                u = units.get(idx, 1)
                used = useds.get(idx)
                size = sizes.get(idx)
                if (stype == HR_STORAGE_RAM_OID or "physical" in d_low) and size and size > 0 and used is not None:
                    ram_total = size * u
                    ram_used = used * u
                elif ("buffer" in d_low or "cached" in d_low) and used is not None:
                    reclaimable += used * u
            if ram_total and ram_used is not None:
                active = max(0, ram_used - reclaimable)
                mem_pct = round((active / ram_total) * 100.0, 1)
        except SnmpError:
            pass

    if cpu_pct is None or mem_pct is None:
        prefixes = MIBS.enterprise_prefixes()
        if prefixes:
            for oid, node in MIBS.nodes.items():
                if node["kind"] != "OBJECT-TYPE":
                    continue
                if not any(oid[: len(p)] == p for p in prefixes):
                    continue
                lname = node["name"].lower()
                want_cpu = cpu_pct is None and "cpu" in lname and ("util" in lname or "usage" in lname or "pct" in lname or "load" in lname)
                want_mem = mem_pct is None and "mem" in lname and ("util" in lname or "usage" in lname or "pct" in lname)
                if not want_cpu and not want_mem:
                    continue
                try:
                    vals = [float(v) for _, v in client.walk(oid) if isinstance(v, (int, float)) and 0 <= v <= 100]
                    if vals:
                        avg = round(sum(vals) / len(vals), 1)
                        if want_cpu:
                            cpu_pct = avg
                        if want_mem:
                            mem_pct = avg
                except SnmpError:
                    continue
                if cpu_pct is not None and mem_pct is not None:
                    break

    return cpu_pct, mem_pct


def poll_and_store_device(ip, params, config, store):
    """Poll system + interfaces + CPU/memory for one device and persist metrics."""
    now = datetime.now(timezone.utc).timestamp()
    effective = _resolve_device_snmp(ip, params, config, store)
    try:
        client = build_client(ip, effective, config)
        values = client.get(list(SYSTEM_OIDS.values()))
        system = {name: _system_text(name, values.get(oid)) for name, oid in SYSTEM_OIDS.items()}
        system["uptime"] = _uptime_text(values.get(SYS_UP_TIME_OID))
        sys_obj = values.get(SYSTEM_OIDS["sysObjectID"])
        vendor_model = MIBS.name(sys_obj) if isinstance(sys_obj, tuple) and MIBS.name(sys_obj) else ""
        interfaces = poll_interfaces(client)
        cpu_pct, mem_pct = poll_cpu_mem(client)
        engine = read_engine(client)
        if engine:
            user = effective.get("user", "") if effective.get("version") == "v3" else ""
            store.record_engine(ip, "poll", engine[0], user, "ok", engine[1], now)
        store.record_poll_result(
            ip, now, True, None,
            system=system, vendor_model=vendor_model, interfaces=interfaces,
            cpu_pct=cpu_pct, mem_pct=mem_pct,
        )
        return {
            "ip": ip, "ok": True, "error": None, "system": system,
            "interfaces": len(interfaces), "cpu_pct": cpu_pct, "mem_pct": mem_pct,
        }
    except (SnmpError, ValueError) as exc:
        store.record_poll_result(ip, now, False, str(exc))
        return {"ip": ip, "ok": False, "error": str(exc)}


def poller_loop(store, config, stop_event):
    """Background polling loop for all enabled devices."""
    while not stop_event.is_set():
        now = datetime.now(timezone.utc).timestamp()
        for dev in store.due_devices(now):
            if stop_event.is_set():
                break
            poll_and_store_device(dev["ip"], None, config, store)
        stop_event.wait(2.0)


def _valid_ip(text):
    return str(ipaddress.ip_address(text.strip()))


# --- HTTP -------------------------------------------------------------------


class SessionManager:
    def __init__(self, ttl=86400):
        self.ttl = ttl
        self.sessions = {}
        self.lock = threading.Lock()

    def create(self, username):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = (username, time.time() + self.ttl)
        return token

    def validate(self, token):
        if not token:
            return None
        now = time.time()
        with self.lock:
            entry = self.sessions.get(token)
            if not entry:
                return None
            user, exp = entry
            if now > exp:
                self.sessions.pop(token, None)
                return None
            return user

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)


def _check_basic_auth(header, username, password):
    if not header or not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    if ":" not in decoded:
        return False
    given_user, given_pass = decoded.split(":", 1)
    return hmac.compare_digest(given_user, username) and hmac.compare_digest(given_pass, password)


def _verify_auth(auth_cfg, username, password):
    if not auth_cfg:
        return False
    if auth_cfg["source"] == "database":
        if not hmac.compare_digest(username, auth_cfg["username"]):
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(auth_cfg["salt"]), 100_000
        ).hex()
        return hmac.compare_digest(digest, auth_cfg["password_hash"])
    return hmac.compare_digest(username, auth_cfg["username"]) and hmac.compare_digest(password, auth_cfg["password"])


def _resolve_auth(store, cli_auth):
    if store is not None:
        db_auth = store.ui_auth()
        if db_auth and db_auth.get("username") and db_auth.get("password_hash"):
            return {
                "source": "database",
                "username": db_auth["username"],
                "salt": db_auth["salt"],
                "password_hash": db_auth["password_hash"],
            }
    if cli_auth:
        return {"source": "env", "username": cli_auth[0], "password": cli_auth[1]}
    return None


class TlsHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that performs TLS handshakes on worker threads."""

    def __init__(self, server_address, handler_class, ssl_context):
        self.ssl_context = ssl_context
        super().__init__(server_address, handler_class)

    def process_request_thread(self, request, client_address):
        try:
            tls_sock = self.ssl_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log.debug("tls handshake failed from %s: %s", client_address, exc)
            self.shutdown_request(request)
            return
        super().process_request_thread(tls_sock, client_address)


def make_http_server(address, handler, tls_cert="", tls_key=""):
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("--tls-cert and --tls-key must be provided together")
    if not tls_cert:
        return ThreadingHTTPServer(address, handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
    return TlsHTTPServer(address, handler, context)


def make_handler(store, page, config):
    cli_auth = config.get("auth")
    sessions = config.get("sessions") or SessionManager()
    login_page = bool(config.get("login_page"))
    mib_dir = Path(config.get("mib_dir") or DEFAULT_MIB_DIR)

    class Handler(BaseHTTPRequestHandler):
        def _active_auth(self):
            return _resolve_auth(store, cli_auth)

        def _session_token(self):
            raw = self.headers.get("Cookie", "")
            if not raw:
                return ""
            cookie = SimpleCookie()
            try:
                cookie.load(raw)
            except Exception:
                return ""
            morsel = cookie.get("snmp_session")
            return morsel.value if morsel else ""

        def _current_user(self):
            auth_cfg = self._active_auth()
            if not auth_cfg:
                return "Admin"
            user = sessions.validate(self._session_token())
            if user and hmac.compare_digest(user, auth_cfg["username"]):
                return user
            header = self.headers.get("Authorization", "")
            if header.startswith("Basic "):
                try:
                    decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
                    if ":" in decoded:
                        given_user, given_pass = decoded.split(":", 1)
                        if _verify_auth(auth_cfg, given_user, given_pass):
                            return auth_cfg["username"]
                except (ValueError, UnicodeDecodeError):
                    pass
            return None

        def _authorized(self, allow_ui_shell=False):
            if not self._active_auth():
                return True
            if self._current_user():
                return True
            if allow_ui_shell and login_page:
                return True
            body = b'{"error": "unauthorized"}'
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="SNMP NMS", charset="UTF-8"')
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return False

        def _read_json(self):
            length = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(length) or b"{}")

        def do_GET(self):
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if url.path == "/api/me":
                auth_cfg = self._active_auth()
                user = self._current_user()
                return self._json({
                    "auth_required": bool(auth_cfg),
                    "authenticated": bool(user),
                    "user": user,
                    "auth_source": auth_cfg["source"] if auth_cfg else "none",
                })
            if url.path in ("/", "/index.html", "/login"):
                if not self._authorized(allow_ui_shell=True):
                    return
                return self._send(200, page, "text/html; charset=utf-8")
            if not self._authorized():
                return
            if url.path == "/api/dashboard":
                return self._json(store.dashboard(MIBS))
            if url.path == "/api/metrics":
                try:
                    ip = query.get("ip", [""])[0].strip()
                    if ip:
                        _valid_ip(ip)
                    limit = min(int(query.get("limit", ["60"])[0]), 500)
                except ValueError:
                    return self._json({"error": "bad request"}, 400)
                return self._json(store.metrics(ip or None, limit))
            if url.path == "/api/device/detail":
                try:
                    ip = _valid_ip(query.get("ip", [""])[0])
                    limit = min(int(query.get("limit", ["60"])[0]), 500)
                except ValueError:
                    return self._json({"error": "bad request"}, 400)
                dev = next((d for d in store.devices() if d["ip"] == ip), None)
                if not dev:
                    return self._json({"error": "device not found"}, 404)
                return self._json({
                    "device": dev,
                    "metrics": store.metrics(ip, limit),
                    "interfaces": store.device_interfaces(ip),
                })
            if url.path == "/api/traps":
                try:
                    ip = query.get("ip", [""])[0].strip()
                    if ip:
                        _valid_ip(ip)
                    limit = min(int(query.get("limit", ["200"])[0]), 1000)
                except ValueError:
                    return self._json({"error": "bad request"}, 400)
                return self._json(store.list(ip or None, limit))
            if url.path == "/api/devices":
                return self._json(store.devices())
            if url.path == "/api/engines":
                try:
                    ip = query.get("ip", [""])[0].strip()
                    if ip:
                        _valid_ip(ip)
                except ValueError:
                    return self._json({"error": "bad request"}, 400)
                return self._json(store.engines(ip or None))
            if url.path == "/api/mibs":
                available = MIBS.list_dir(mib_dir)
                active = store.active_mibs() if store else None
                return self._json({
                    "available": available,
                    "active": active if active is not None else available,
                    "loaded_files": MIBS.files,
                    "node_count": len(MIBS.nodes),
                    "trap_count": sum(1 for n in MIBS.nodes.values() if n["kind"] == "NOTIFICATION-TYPE"),
                    "vendor_prefixes": [format_oid(p) for p in MIBS.enterprise_prefixes()],
                })
            if url.path == "/api/mib":
                prefixes = MIBS.enterprise_prefixes()
                entries = []
                for prefix in prefixes:
                    entries.extend(MIBS.entries(prefix))
                if not entries and not prefixes:
                    entries = MIBS.entries(CLOUDGENIX_BASE)
                return self._json({"files": MIBS.files, "entries": entries})
            if url.path == "/api/settings/snmp":
                return self._json(_redact_snmp(store.global_snmp()))
            if url.path == "/api/account":
                auth_cfg = self._active_auth()
                return self._json({
                    "username": auth_cfg["username"] if auth_cfg else "Admin",
                    "auth_enabled": bool(auth_cfg),
                    "source": auth_cfg["source"] if auth_cfg else "none",
                })
            self._json({"error": "not found"}, 404)

        def do_POST(self):
            path = urlparse(self.path).path
            if path == "/api/login":
                return self._handle_login()
            if path == "/api/logout":
                return self._handle_logout()
            if not self._authorized():
                return
            if path in ("/api/devices", "/api/devices/remove"):
                return self._change_device(path)
            if path == "/api/device/poll":
                return self._poll_now()
            if path == "/api/tshoot":
                return self._tshoot()
            if path == "/api/settings/snmp":
                return self._save_global_snmp()
            if path == "/api/account":
                return self._update_account()
            if path in ("/api/mibs/upload", "/api/mibs/activate", "/api/mibs/delete"):
                return self._manage_mibs(path)
            if path != "/api/connect" and path.rsplit("/", 1)[0] != "/api/device":
                return self._json({"error": "not found"}, 404)
            try:
                body = self._read_json()
                ip = _valid_ip(body["ip"])
                params = body.get("snmp") or {}
                if not isinstance(params, dict):
                    raise ValueError("snmp must be an object")
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._json({"error": "bad request"}, 400)

            effective = _resolve_device_snmp(ip, params, config, store) if not params else params
            if path == "/api/connect":
                return self._json(connect_device(ip, effective, config, store))

            view = path.rsplit("/", 1)[1]
            if view not in POLLS:
                return self._json({"error": "not found"}, 404)
            try:
                client = build_client(ip, effective, config)
            except (ValueError, SnmpError) as exc:
                return self._json({"error": str(exc)}, 400)
            try:
                return self._json(POLLS[view](client))
            except SnmpError as exc:
                return self._json({"error": str(exc)}, 502)

        def _handle_login(self):
            try:
                body = self._read_json()
                user = str(body.get("username") or "")
                password = str(body.get("password") or "")
            except (ValueError, TypeError):
                return self._json({"error": "bad request"}, 400)
            auth_cfg = self._active_auth()
            if not auth_cfg:
                return self._json({"ok": True, "user": "Admin"})
            if _verify_auth(auth_cfg, user, password):
                token = sessions.create(auth_cfg["username"])
                payload = json.dumps({"ok": True, "user": auth_cfg["username"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", f"snmp_session={token}; Path=/; HttpOnly; SameSite=Lax")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            return self._json({"error": "Invalid username or password"}, 401)

        def _update_account(self):
            if store is None:
                return self._json({"error": "account storage unavailable"}, 400)
            try:
                body = self._read_json()
                username = str(body.get("username") or "").strip()[:64]
                current_pw = str(body.get("current_password") or "")
                new_pw = str(body.get("new_password") or "")
            except (ValueError, TypeError):
                return self._json({"error": "bad request"}, 400)
            if not username:
                return self._json({"error": "Username is required"}, 400)
            if len(new_pw) < 6:
                return self._json({"error": "Password must be at least 6 characters"}, 400)
            auth_cfg = self._active_auth()
            if auth_cfg and not _verify_auth(auth_cfg, auth_cfg["username"], current_pw):
                return self._json({"error": "Current password is incorrect"}, 403)
            store.set_ui_auth(username, new_pw)
            token = sessions.create(username)
            payload = json.dumps({"ok": True, "username": username, "auth_enabled": True, "source": "database"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"snmp_session={token}; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _handle_logout(self):
            token = self._session_token()
            if token:
                sessions.revoke(token)
            payload = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "snmp_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _save_global_snmp(self):
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("body must be an object")
                saved = store.set_global_snmp(body)
            except (ValueError, TypeError) as exc:
                return self._json({"error": str(exc)}, 400)
            return self._json(_redact_snmp(saved))

        def _manage_mibs(self, path):
            mib_dir.mkdir(parents=True, exist_ok=True)
            try:
                body = self._read_json()
            except (ValueError, TypeError):
                return self._json({"error": "bad request"}, 400)
            if path == "/api/mibs/upload":
                name = Path(str(body.get("filename") or "")).name
                raw_b64 = body.get("content_base64") or ""
                if not name or not (name.lower().endswith(".zip") or name.lower().endswith((".mib", ".my", ".txt"))):
                    return self._json({"error": "Upload a .mib, .my, .txt, or .zip file"}, 400)
                try:
                    raw = base64.b64decode(raw_b64, validate=True)
                except ValueError:
                    return self._json({"error": "Invalid file payload"}, 400)
                if len(raw) > 20 * 1024 * 1024:
                    return self._json({"error": "File too large (max 20 MB)"}, 400)
                (mib_dir / name).write_bytes(raw)
                if body.get("activate_only", True):
                    store.set_active_mibs([name])
                    MIBS.reload(mib_dir, only_files=[name])
                else:
                    active = store.active_mibs()
                    if active is not None and name not in active:
                        active.append(name)
                        store.set_active_mibs(active)
                    MIBS.reload(mib_dir, only_files=active)
            elif path == "/api/mibs/activate":
                files = [Path(str(f)).name for f in (body.get("files") or [])]
                available = set(MIBS.list_dir(mib_dir))
                files = [f for f in files if f in available]
                if not files:
                    return self._json({"error": "Select at least one MIB file"}, 400)
                store.set_active_mibs(files)
                MIBS.reload(mib_dir, only_files=files)
            elif path == "/api/mibs/delete":
                name = Path(str(body.get("filename") or "")).name
                target = mib_dir / name
                if target.is_file():
                    target.unlink()
                active = store.active_mibs()
                if active is not None:
                    active = [f for f in active if f != name]
                    store.set_active_mibs(active)
                MIBS.reload(mib_dir, only_files=active if active else None)
            available = MIBS.list_dir(mib_dir)
            active = store.active_mibs()
            return self._json({
                "available": available,
                "active": active if active is not None else available,
                "loaded_files": MIBS.files,
                "node_count": len(MIBS.nodes),
                "trap_count": sum(1 for n in MIBS.nodes.values() if n["kind"] == "NOTIFICATION-TYPE"),
                "vendor_prefixes": [format_oid(p) for p in MIBS.enterprise_prefixes()],
            })

        def _tshoot(self):
            try:
                body = self._read_json()
                ip = _valid_ip(body["ip"])
                params = body.get("snmp") or {}
                if not isinstance(params, dict):
                    raise ValueError("snmp must be an object")
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._json({"error": "bad request"}, 400)
            return self._json(troubleshoot_device(ip, params, config, store))

        def _poll_now(self):
            try:
                body = self._read_json()
                ip = _valid_ip(body["ip"])
                params = body.get("snmp")
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._json({"error": "bad request"}, 400)
            return self._json(poll_and_store_device(ip, params, config, store))

        def _change_device(self, path):
            try:
                body = self._read_json()
                ip = _valid_ip(body["ip"])
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._json({"error": "bad request"}, 400)
            if path == "/api/devices/remove":
                store.remove_device(ip)
            else:
                name = str(body.get("name") or "").strip()[:64]
                use_global = bool(body.get("use_global", True))
                snmp = body.get("snmp")
                poll_interval = int(body.get("poll_interval", 60))
                enabled = bool(body.get("enabled", True))
                store.save_device(
                    ip, name, datetime.now(timezone.utc).timestamp(),
                    use_global=use_global, snmp=snmp, poll_interval=poll_interval, enabled=enabled,
                )
                if body.get("poll_now") and enabled:
                    poll_and_store_device(ip, None, config, store)
            return self._json(store.devices())

        def _json(self, payload, code=200):
            body = json.dumps(payload, indent=2).encode()
            self._send(code, body, "application/json")

        def _send(self, code, body, content_type):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            log.debug("http: " + fmt, *args)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="SNMP NMS web server")
    parser.add_argument("--http-host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=8081)
    parser.add_argument("--tls-cert", default="", help="PEM certificate file to enable HTTPS")
    parser.add_argument("--tls-key", default="", help="PEM private key file to enable HTTPS")
    parser.add_argument(
        "--auth-user",
        default=os.environ.get("UI_USERNAME", "Admin"),
        help="Admin UI username (default Admin, or UI_USERNAME env var)",
    )
    parser.add_argument(
        "--auth-password",
        default=os.environ.get("UI_PASSWORD", os.environ.get("ADMIN_PASSWORD", "")),
        help="Admin UI password (or set UI_PASSWORD / ADMIN_PASSWORD env var)",
    )
    parser.add_argument("--trap-host", default="0.0.0.0")
    parser.add_argument("--trap-port", type=int, default=1162)
    parser.add_argument("--community", default="public", help="expected trap community")
    parser.add_argument("--device-community", default="public", help="read community for polling")
    parser.add_argument("--device-port", type=int, default=161)
    parser.add_argument("--snmp-timeout", type=float, default=2.0)
    parser.add_argument("--db", default="traps.db")
    parser.add_argument("--mib-dir", default=str(DEFAULT_MIB_DIR), help="vendor MIB files or .zip archives")
    parser.add_argument("--v3-users", default=str(DEFAULT_V3_USERS), help="JSON list of SNMPv3 trap users")
    args = parser.parse_args()

    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    store = TrapStore(args.db)
    active_mibs = store.active_mibs()
    MIBS.load_dir(args.mib_dir, only_files=active_mibs)
    log.info("loaded %d MIB definitions from %d files in %s", len(MIBS.nodes), len(MIBS.files), args.mib_dir)
    page = (Path(__file__).parent / "trap_page.html").read_bytes()
    if bool(args.tls_cert) != bool(args.tls_key):
        raise SystemExit("--tls-cert and --tls-key must be provided together")

    auth = (args.auth_user or "Admin", args.auth_password) if args.auth_password else None
    config = {
        "device_community": args.device_community,
        "device_port": args.device_port,
        "snmp_timeout": args.snmp_timeout,
        "trap_port": args.trap_port,
        "mib_dir": args.mib_dir,
        "auth": auth,
        "login_page": True,
        "sessions": SessionManager(),
    }

    try:
        v3_users = load_v3_users(args.v3_users)
    except SnmpError as exc:
        raise SystemExit(f"{args.v3_users}: {exc}")
    log.info("SNMPv3 trap users: %s", ", ".join(sorted(v3_users.users)) or "none")

    sock = open_trap_socket(args.trap_host, args.trap_port)
    threading.Thread(target=receive_loop, args=(sock, args.community, store, v3_users), daemon=True).start()
    log.info("listening for traps on %s:%d", args.trap_host, args.trap_port)

    stop_poller = threading.Event()
    threading.Thread(target=poller_loop, args=(store, config, stop_poller), daemon=True).start()
    log.info("background device poller started")

    server = make_http_server(
        (args.http_host, args.http_port),
        make_handler(store, page, config),
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
    )
    scheme = "https" if args.tls_cert else "http"
    log.info(
        "open %s://%s:%d/ (auth: %s)",
        scheme,
        server.server_address[0],
        server.server_address[1],
        f"Admin ({auth[0]})" if auth else "disabled",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_poller.set()
        sock.close()
        server.server_close()


if __name__ == "__main__":
    main()
