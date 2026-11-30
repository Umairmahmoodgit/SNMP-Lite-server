"""SNMPv3 manager side (User-based Security Model, RFC 3414 and RFC 3826).

Levels:
  noAuthNoPriv  user name only
  authNoPriv    HMAC-MD5-96 or HMAC-SHA-96 (hashlib, standard library)
  authPriv      as authNoPriv plus AES-128-CFB privacy. Needs the optional
                `cryptography` package: pip install cryptography

DES privacy is not supported. Discovery (learning the agent's engine ID and
clock) runs automatically before the first request and again if the agent
reports a time-window or engine-ID mismatch.

SnmpV3Client inherits get() and walk() from SnmpClient, so it is a drop-in
replacement for the v2c client.

TrapUsers is the receiving side: it authenticates and decrypts SNMPv3 traps.
For a trap the sender is the authoritative engine, so keys are localized to
the engine ID each trap carries.
"""
import hashlib
import hmac
import ipaddress
import os
import random
import socket
import time
from collections import namedtuple

from snmp_client import SnmpClient, SnmpError, SnmpTimeout
from snmp_v2c import (
    PDU_GET,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    BerError,
    Response,
    VarBind,
    decode_oid,
    decode_value,
    encode_int,
    encode_oid,
    read_tlv,
    tlv,
)

PDU_REPORT = 0xA8
SNMP_V3 = 3
FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04
MAX_MSG_SIZE = 65507
AUTH_TAG_LENGTH = 12
PRIV_SALT_LENGTH = 8
MIN_PASSWORD_LENGTH = 8
PASSWORD_EXPANSION_BYTES = 1048576
USM_SECURITY_MODEL = 3
TIME_WINDOW = 150  # seconds, RFC 3414 section 3.2.7
MAX_BOOTS = 2147483647

LEVELS = {
    "noAuthNoPriv": 0,
    "authNoPriv": FLAG_AUTH,
    "authPriv": FLAG_AUTH | FLAG_PRIV,
}
AUTH_HASHES = {"MD5": "md5", "SHA": "sha1"}
MAX_ATTEMPTS = 2

# usmStats counters that mean "resynchronise the clock or engine ID and retry".
# usmStats is 1.3.6.1.6.3.15.1.1 (RFC 3414 section 5).
RESYNC_REPORTS = {
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0): "unsupportedSecLevel",
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0): "notInTimeWindow",
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0): "unknownUserName",
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0): "unknownEngineID",
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0): "wrongDigest",
    (1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0): "decryptionError",
}
NEEDS_RESYNC = {"notInTimeWindow", "unknownEngineID"}

Engine = namedtuple("Engine", "engine_id boots time synced")


def password_to_key(password, hash_name):
    """RFC 3414 A.2: hash the password repeated out to 1 MiB."""
    data = password.encode()
    buf = (data * (PASSWORD_EXPANSION_BYTES // len(data) + 1))[:PASSWORD_EXPANSION_BYTES]
    return hashlib.new(hash_name, buf).digest()


def localize_key(password, hash_name, engine_id):
    """RFC 3414 A.2: bind the user key to one agent's engine ID."""
    return localize(password_to_key(password, hash_name), hash_name, engine_id)


def localize(ku, hash_name, engine_id):
    return hashlib.new(hash_name, ku + engine_id + ku).digest()


def aes_cfb(key, boots, engine_time, salt, encrypt, data):
    """RFC 3826 AES-128-CFB. The IV is the engine's boots and time plus the salt."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise SnmpError("authPriv needs the cryptography package: pip install cryptography") from exc
    iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
    ctx = Cipher(algorithms.AES(key), modes.CFB(iv))
    runner = ctx.encryptor() if encrypt else ctx.decryptor()
    return runner.update(data) + runner.finalize()


def parse_message(packet):
    """Split an SNMPv3 message into its header and USM fields. Nothing is verified."""
    tag, body, _ = read_tlv(packet, 0)
    if tag != TAG_SEQUENCE:
        raise BerError("not a SNMP message")
    _, version_raw, pos = read_tlv(body, 0)
    if int.from_bytes(version_raw, "big") != SNMP_V3:
        raise BerError("not SNMPv3")
    _, header, pos = read_tlv(body, pos)
    _, msg_id_raw, hp = read_tlv(header, 0)
    _, _, hp = read_tlv(header, hp)  # msgMaxSize
    _, flags_raw, hp = read_tlv(header, hp)
    _, model_raw, _ = read_tlv(header, hp)

    _, security_octets, pos = read_tlv(body, pos)
    _, security_seq, _ = read_tlv(security_octets, 0)
    _, engine_id, sp = read_tlv(security_seq, 0)
    _, boots_raw, sp = read_tlv(security_seq, sp)
    _, time_raw, sp = read_tlv(security_seq, sp)
    _, user, sp = read_tlv(security_seq, sp)
    _, auth_value, sp = read_tlv(security_seq, sp)
    _, salt, _ = read_tlv(security_seq, sp)
    _, data, _ = read_tlv(body, pos)
    return {
        "msg_id": int.from_bytes(msg_id_raw, "big"),
        "flags": flags_raw[0] if flags_raw else 0,
        "security_model": int.from_bytes(model_raw, "big"),
        "engine_id": engine_id,
        "boots": int.from_bytes(boots_raw, "big"),
        "time": int.from_bytes(time_raw, "big"),
        "user": user,
        "auth_value": auth_value,
        "salt": salt,
        "data": data,
    }


def verify_digest(packet, auth_value, kul, hash_name):
    """HMAC-96 check: the digest is computed with the auth field zeroed."""
    if len(auth_value) != AUTH_TAG_LENGTH:
        return False
    check = bytearray(packet)
    marker = bytes([TAG_OCTET_STRING, AUTH_TAG_LENGTH]) + auth_value
    at = packet.index(marker) + 2
    check[at:at + AUTH_TAG_LENGTH] = bytes(AUTH_TAG_LENGTH)
    digest = hmac.new(kul, bytes(check), hash_name).digest()[:AUTH_TAG_LENGTH]
    return hmac.compare_digest(digest, auth_value)


def open_scoped_pdu(data, priv_key=None, boots=0, engine_time=0, salt=b""):
    """(PDU tag, PDU content) from msgData, decrypting it first if priv_key is set."""
    if priv_key is not None:
        if len(salt) != PRIV_SALT_LENGTH:
            raise BerError("bad privacy parameters")
        _, data, _ = read_tlv(aes_cfb(priv_key, boots, engine_time, salt, False, data), 0)
    _, _, sp = read_tlv(data, 0)  # context engine ID
    _, _, sp = read_tlv(data, sp)  # context name
    pdu_tag, pdu_content, _ = read_tlv(data, sp)
    return pdu_tag, pdu_content


# --- Engine IDs (RFC 3411 SnmpEngineID) --------------------------------------

ENGINE_ID_FORMATS = {1: "IPv4 address", 2: "IPv6 address", 3: "MAC address", 4: "text", 5: "octets"}
ENTERPRISE_NAMES = {
    9: "Cisco",
    2636: "Juniper",
    8072: "net-snmp",
    25461: "Palo Alto Networks",
    50114: "Prisma SD-WAN (CloudGenix)",
}


def engine_hex(engine_id):
    """Engine ID as 0x-prefixed hex, the form snmptrapd's createUser -e takes."""
    return "0x" + engine_id.hex().upper()


def describe_engine_id(engine_id):
    """What an engine ID says about its owner: enterprise, format and value."""
    info = {"hex": engine_hex(engine_id), "enterprise": None, "enterprise_name": "", "format": "", "value": ""}
    if len(engine_id) < 5:
        info["format"] = "too short to decode"
        return _summarize(info)
    enterprise = int.from_bytes(engine_id[:4], "big") & 0x7FFFFFFF
    info["enterprise"] = enterprise
    info["enterprise_name"] = ENTERPRISE_NAMES.get(enterprise, "")
    if not engine_id[0] & 0x80:
        # RFC 1910 layout: enterprise number then 8 enterprise-chosen bytes.
        info["format"] = "pre-RFC 3411 layout"
        info["value"] = engine_id[4:].hex(":")
        return _summarize(info)
    fmt, value = engine_id[4], engine_id[5:]
    info["format"] = ENGINE_ID_FORMATS.get(fmt) or (
        f"enterprise-specific ({fmt})" if fmt >= 128 else f"reserved ({fmt})"
    )
    try:
        if fmt == 1 and len(value) == 4:
            info["value"] = str(ipaddress.IPv4Address(value))
        elif fmt == 2 and len(value) == 16:
            info["value"] = str(ipaddress.IPv6Address(value))
        elif fmt == 4:
            info["value"] = value.decode("utf-8")
        else:
            info["value"] = value.hex(":")
    except UnicodeDecodeError:
        info["value"] = value.hex(":")
    return _summarize(info)


def _summarize(info):
    who = f"enterprise {info['enterprise']}" if info["enterprise"] is not None else ""
    if info["enterprise_name"]:
        who = f"{info['enterprise_name']} ({who})"
    what = f"{info['format']} {info['value']}".strip()
    info["summary"] = ", ".join(part for part in (who, what) if part)
    return info


def _parse_varbinds(content):
    varbinds = []
    pos = 0
    while pos < len(content):
        _, varbind, pos = read_tlv(content, pos)
        _, oid_content, rest = read_tlv(varbind, 0)
        tag, value, _ = read_tlv(varbind, rest)
        varbinds.append(VarBind(decode_oid(oid_content), tag, decode_value(tag, value)))
    return varbinds


def _parse_pdu(pdu_content):
    _, request_id, pos = read_tlv(pdu_content, 0)
    _, error_status, pos = read_tlv(pdu_content, pos)
    _, error_index, pos = read_tlv(pdu_content, pos)
    _, varbind_list, _ = read_tlv(pdu_content, pos)
    return Response(
        request_id=int.from_bytes(request_id, "big", signed=True),
        error_status=int.from_bytes(error_status, "big", signed=True),
        error_index=int.from_bytes(error_index, "big", signed=True),
        varbinds=_parse_varbinds(varbind_list),
    )


class SnmpV3Client(SnmpClient):
    def __init__(
        self,
        host,
        user,
        level="noAuthNoPriv",
        auth_protocol="SHA",
        auth_password=None,
        priv_protocol="AES",
        priv_password=None,
        port=161,
        timeout=2.0,
        retries=1,
    ):
        super().__init__(host, community=None, port=port, timeout=timeout, retries=retries)
        if level not in LEVELS:
            raise SnmpError(f"unknown security level {level!r}")
        if not user:
            raise SnmpError("SNMPv3 needs a user name")
        self.user = user.encode()
        self.level = level
        self.flags = LEVELS[level]
        self.auth_hash = None
        self.auth_password = None
        self.priv_password = None
        if self.flags & FLAG_AUTH:
            if auth_protocol not in AUTH_HASHES:
                raise SnmpError(f"unsupported auth protocol {auth_protocol!r}; use MD5 or SHA")
            self.auth_hash = AUTH_HASHES[auth_protocol]
            self.auth_password = _check_password(auth_password, "authentication")
        if self.flags & FLAG_PRIV:
            if priv_protocol != "AES":
                raise SnmpError(f"unsupported privacy protocol {priv_protocol!r}; use AES")
            self.priv_password = _check_password(priv_password, "privacy")
        self._engine = None
        self._keys = {}

    # --- keys -------------------------------------------------------------

    def _keys_for(self, engine_id):
        """(auth key, priv key) localized to one engine ID."""
        if engine_id not in self._keys:
            kul = localize_key(self.auth_password, self.auth_hash, engine_id) if self.auth_hash else None
            priv = localize_key(self.priv_password, self.auth_hash, engine_id)[:16] if self.priv_password else None
            self._keys = {engine_id: (kul, priv)}
        return self._keys[engine_id]

    def _mac(self, kul, message):
        return hmac.new(kul, message, self.auth_hash).digest()[:AUTH_TAG_LENGTH]

    @property
    def engine(self):
        """The agent's (engine_id, boots, time) once discovered, else None."""
        if self._engine is None:
            return None
        return self._engine.engine_id, self._engine.boots, self._engine_time(self._engine)

    # --- messages ---------------------------------------------------------

    def _build(self, pdu_tag, oids, request_id, non_repeaters, max_reps, msg_id, engine, secure):
        varbinds = b"".join(tlv(TAG_SEQUENCE, encode_oid(oid) + b"\x05\x00") for oid in oids)
        pdu = tlv(
            pdu_tag,
            encode_int(request_id)
            + encode_int(non_repeaters)
            + encode_int(max_reps)
            + tlv(TAG_SEQUENCE, varbinds),
        )
        engine_id = engine.engine_id if engine else b""
        scoped = tlv(TAG_SEQUENCE, tlv(TAG_OCTET_STRING, engine_id) + tlv(TAG_OCTET_STRING, b"") + pdu)

        salt = b""
        if not secure:
            flags = FLAG_REPORTABLE
            user, boots, engine_time = b"", 0, 0
            auth_field = tlv(TAG_OCTET_STRING, b"")
            data = scoped
        else:
            flags = self.flags | FLAG_REPORTABLE
            user = self.user
            boots, engine_time = engine.boots, self._engine_time(engine)
            data = scoped
            if self.flags & FLAG_PRIV:
                salt = os.urandom(PRIV_SALT_LENGTH)
                _, priv_key = self._keys_for(engine.engine_id)
                data = tlv(TAG_OCTET_STRING, aes_cfb(priv_key, boots, engine_time, salt, True, scoped))
            auth_field = tlv(TAG_OCTET_STRING, bytes(AUTH_TAG_LENGTH) if self.flags & FLAG_AUTH else b"")

        security = tlv(
            TAG_SEQUENCE,
            tlv(TAG_OCTET_STRING, engine_id)
            + encode_int(boots)
            + encode_int(engine_time)
            + tlv(TAG_OCTET_STRING, user)
            + auth_field
            + tlv(TAG_OCTET_STRING, salt),
        )
        header = tlv(
            TAG_SEQUENCE,
            encode_int(msg_id) + encode_int(MAX_MSG_SIZE) + tlv(TAG_OCTET_STRING, bytes([flags])) + encode_int(3),
        )
        message = tlv(
            TAG_SEQUENCE,
            encode_int(SNMP_V3) + header + tlv(TAG_OCTET_STRING, security) + data,
        )

        if secure and self.flags & FLAG_AUTH:
            kul, _ = self._keys_for(engine.engine_id)
            digest = self._mac(kul, message)
            marker = bytes([TAG_OCTET_STRING, AUTH_TAG_LENGTH]) + bytes(AUTH_TAG_LENGTH)
            at = message.index(marker) + 2
            message = message[:at] + digest + message[at + AUTH_TAG_LENGTH:]
        return message

    def _decode(self, packet, verify):
        msg = parse_message(packet)
        engine_id, flags = msg["engine_id"], msg["flags"]
        if verify and flags & FLAG_AUTH:
            kul, _ = self._keys_for(engine_id)
            if not verify_digest(packet, msg["auth_value"], kul, self.auth_hash):
                raise SnmpError("SNMPv3 response failed authentication")

        priv_key = None
        if flags & FLAG_PRIV:
            if not verify:
                raise SnmpError("encrypted SNMPv3 response during discovery")
            _, priv_key = self._keys_for(engine_id)
        pdu_tag, pdu_content = open_scoped_pdu(msg["data"], priv_key, msg["boots"], msg["time"], msg["salt"])
        return {
            "msg_id": msg["msg_id"],
            "engine_id": engine_id,
            "boots": msg["boots"],
            "time": msg["time"],
            "pdu_tag": pdu_tag,
            "pdu": pdu_content,
        }

    # --- engine clock -----------------------------------------------------

    @staticmethod
    def _engine_time(engine):
        return engine.time + int(time.monotonic() - engine.synced)

    def _discover(self):
        msg_id = random.randint(1, 0x7FFFFFFF)
        request_id = random.randint(1, 0x7FFFFFFF)
        packet = self._build(PDU_GET, [], request_id, 0, 0, msg_id, None, secure=False)
        reply = self._round_trip(packet, msg_id, verify=False)
        if not reply["engine_id"]:
            raise SnmpError(f"{self.host}:{self.port} did not report an SNMPv3 engine ID")
        self._engine = Engine(reply["engine_id"], reply["boots"], reply["time"], time.monotonic())

    # --- transport --------------------------------------------------------

    def _round_trip(self, packet, msg_id, verify):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                for _ in range(self.retries + 1):
                    sock.sendto(packet, (self.host, self.port))
                    reply = self._wait_for(sock, msg_id, verify)
                    if reply is not None:
                        return reply
        except OSError as exc:
            raise SnmpError(f"{self.host}:{self.port}: {exc}") from exc
        raise SnmpTimeout(f"no response from {self.host}:{self.port}")

    def _wait_for(self, sock, msg_id, verify):
        try:
            while True:
                data, _ = sock.recvfrom(65535)
                try:
                    reply = self._decode(data, verify)
                except (BerError, ValueError, IndexError):
                    continue
                if reply["msg_id"] == msg_id or reply["pdu_tag"] == PDU_REPORT:
                    return reply
        except socket.timeout:
            return None

    def _exchange(self, pdu_tag, oids, non_repeaters=0, max_reps=0):
        for attempt in range(MAX_ATTEMPTS):
            if self._engine is None:
                self._discover()
            request_id = random.randint(1, 0x7FFFFFFF)
            msg_id = random.randint(1, 0x7FFFFFFF)
            packet = self._build(pdu_tag, oids, request_id, non_repeaters, max_reps, msg_id, self._engine, secure=True)
            reply = self._round_trip(packet, msg_id, verify=True)

            if reply["pdu_tag"] == PDU_REPORT:
                report = _parse_pdu(reply["pdu"])
                name = RESYNC_REPORTS.get(report.varbinds[0].oid, "unknown report") if report.varbinds else "unknown report"
                if name in NEEDS_RESYNC and attempt + 1 < MAX_ATTEMPTS:
                    self._engine = None
                    continue
                raise SnmpError(
                    f"{self.host}:{self.port} SNMPv3 report: {name} (check user, security level and passwords)"
                )

            response = _parse_pdu(reply["pdu"])
            if response.error_status:
                raise SnmpError(
                    f"{self.host}:{self.port} error-status {response.error_status} "
                    f"at varbind {response.error_index}"
                )
            return response
        raise SnmpError(f"{self.host}:{self.port} could not synchronise SNMPv3 clock")


# --- Receiving traps ----------------------------------------------------------


class TrapUser:
    """One SNMPv3 user allowed to send traps.

    engine_ids limits the user to those sender engine IDs (bytes). Empty
    accepts any engine: the digest still proves the sender knows the
    password, because the key is localized to the engine ID in the trap.
    """

    def __init__(self, user, level="authPriv", auth_protocol="SHA", auth_password=None,
                 priv_protocol="AES", priv_password=None, engine_ids=()):
        if level not in LEVELS:
            raise SnmpError(f"unknown security level {level!r}")
        if not user:
            raise SnmpError("SNMPv3 trap user needs a name")
        self.name = user
        self.level = level
        self.flags = LEVELS[level]
        self.engine_ids = {bytes(engine_id) for engine_id in engine_ids}
        self.auth_hash = None
        self._auth_ku = self._priv_ku = None
        if self.flags & FLAG_AUTH:
            if auth_protocol not in AUTH_HASHES:
                raise SnmpError(f"unsupported auth protocol {auth_protocol!r}; use MD5 or SHA")
            self.auth_hash = AUTH_HASHES[auth_protocol]
            password = _check_password(auth_password, f"{user}: authentication")
            self._auth_ku = password_to_key(password, self.auth_hash)
        if self.flags & FLAG_PRIV:
            if priv_protocol != "AES":
                raise SnmpError(f"unsupported privacy protocol {priv_protocol!r}; use AES")
            password = _check_password(priv_password, f"{user}: privacy")
            self._priv_ku = password_to_key(password, self.auth_hash)
        self._localized = {}

    def keys(self, engine_id):
        """(auth key, priv key) localized to one sender engine ID."""
        if engine_id not in self._localized:
            kul = localize(self._auth_ku, self.auth_hash, engine_id) if self._auth_ku else None
            priv = localize(self._priv_ku, self.auth_hash, engine_id)[:16] if self._priv_ku else None
            self._localized[engine_id] = (kul, priv)
        return self._localized[engine_id]


class TrapUsers:
    """Authenticates and decrypts incoming SNMPv3 messages for a set of TrapUsers.

    open() reports a bad user, key or clock in `status`, named after the
    usmStats counter (unknownUserName, wrongDigest...), instead of raising, so
    the sender's engine ID is known even for a trap that is rejected.
    """

    def __init__(self, users=()):
        self.users = {user.name: user for user in users}
        self._clocks = {}  # engine_id -> (boots, time, monotonic when seen)

    def open(self, packet):
        """Raises BerError only when the packet is not an SNMPv3 message at all."""
        msg = parse_message(packet)
        result = {
            "engine_id": msg["engine_id"],
            "boots": msg["boots"],
            "time": msg["time"],
            "user": msg["user"].decode("utf-8", "replace"),
            "level": next((name for name, flags in LEVELS.items() if flags == msg["flags"] & 3), "invalid"),
            "status": "ok",
            "pdu_tag": None,
            "pdu": None,
        }

        def failed(status):
            result["status"] = status
            return result

        if msg["security_model"] != USM_SECURITY_MODEL:
            return failed("unsupportedSecurityModel")
        user = self.users.get(result["user"])
        if user is None:
            return failed("unknownUserName")
        if msg["flags"] & 3 != user.flags:
            return failed("unsupportedSecLevel")
        if user.engine_ids and msg["engine_id"] not in user.engine_ids:
            return failed("unknownEngineID")
        kul, priv_key = user.keys(msg["engine_id"])
        if user.flags & FLAG_AUTH:
            if not verify_digest(packet, msg["auth_value"], kul, user.auth_hash):
                return failed("wrongDigest")
            if not self._in_time_window(msg["engine_id"], msg["boots"], msg["time"]):
                return failed("notInTimeWindow")
        try:
            pdu_tag, pdu = open_scoped_pdu(msg["data"], priv_key, msg["boots"], msg["time"], msg["salt"])
        except (BerError, ValueError, IndexError):
            return failed("decryptionError" if priv_key else "parseError")
        result.update(pdu_tag=pdu_tag, pdu=pdu)
        return result

    def _in_time_window(self, engine_id, boots, engine_time):
        """RFC 3414 3.2.7b: reject replays of older messages from the same engine."""
        if boots >= MAX_BOOTS:
            return False
        now = time.monotonic()
        known = self._clocks.get(engine_id)
        if known:
            known_boots, known_time, seen = known
            if boots < known_boots:
                return False
            if boots == known_boots and engine_time < known_time + (now - seen) - TIME_WINDOW:
                return False
        if not known or boots > known[0] or (boots == known[0] and engine_time > known[1]):
            self._clocks[engine_id] = (boots, engine_time, now)
        return True


def _check_password(password, label):
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise SnmpError(f"{label} password must be at least {MIN_PASSWORD_LENGTH} characters")
    return password
