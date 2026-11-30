import hmac
import os
import socket
import sqlite3
import tempfile
import threading
import unittest

from snmp_v2c import (
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    encode_int,
    encode_oid,
    tlv,
)
import trap_server
from snmp_client import SnmpError
from snmp_v3 import SnmpV3Client, TrapUser, TrapUsers, aes_cfb, describe_engine_id, localize_key
from mib import MibTree
from trap_server import (
    DEFAULT_MIB_DIR,
    PDU_TRAP_V1,
    PDU_TRAP_V2,
    SNMP_TRAP_OID,
    SYS_UP_TIME_OID,
    TrapStore,
    decode_trap,
    open_trap_socket,
    open_v3_trap,
    parse_trap,
    receive_loop,
)

COMMUNITY = "public"
LINK_DOWN = (1, 3, 6, 1, 6, 3, 1, 1, 5, 3)
VPN_LINK = (1, 3, 6, 1, 4, 1, 50114, 1, 5)
TIMETICKS = 0x43
IP_ADDRESS = 0x40


def varbind(oid, value):
    return tlv(TAG_SEQUENCE, encode_oid(oid) + value)


def trap_pdu(trap_oid, pdu_tag=PDU_TRAP_V2):
    varbinds = [
        varbind(SYS_UP_TIME_OID, tlv(TIMETICKS, b"\x00\x01\x00\x00")),
        varbind(SNMP_TRAP_OID, encode_oid(trap_oid)),
        varbind(VPN_LINK + (1,), tlv(TAG_OCTET_STRING, b"branch-1")),
    ]
    return tlv(
        pdu_tag,
        encode_int(1) + encode_int(0) + encode_int(0) + tlv(TAG_SEQUENCE, b"".join(varbinds)),
    )


def build_v2_trap(trap_oid, community=COMMUNITY):
    pdu = trap_pdu(trap_oid)
    return tlv(TAG_SEQUENCE, encode_int(1) + tlv(TAG_OCTET_STRING, community.encode()) + pdu)


# SNMPv3 sender, written out independently of snmp_v3.py (RFC 3414 / 3826).
V3_ENGINE = bytes.fromhex("8000c3c203001b213a4f5c")  # Prisma SD-WAN, MAC 00:1b:21:3a:4f:5c
V3_USER = "prismaTraps"
V3_AUTH = "authpass123"
V3_PRIV = "privpass123"


def build_v3_message(pdu, engine_id=V3_ENGINE, user=V3_USER, auth=V3_AUTH, priv=V3_PRIV,
                     boots=1, engine_time=100, salt=b"\x00" * 7 + b"\x01"):
    scoped = tlv(TAG_SEQUENCE, tlv(TAG_OCTET_STRING, engine_id) + tlv(TAG_OCTET_STRING, b"") + pdu)
    flags, data, priv_params = 0, scoped, b""
    if auth:
        flags |= 1
    if priv:
        flags |= 2
        key = localize_key(priv, "sha1", engine_id)[:16]
        data = tlv(TAG_OCTET_STRING, aes_cfb(key, boots, engine_time, salt, True, scoped))
        priv_params = salt
    security = tlv(
        TAG_SEQUENCE,
        tlv(TAG_OCTET_STRING, engine_id) + encode_int(boots) + encode_int(engine_time)
        + tlv(TAG_OCTET_STRING, user.encode()) + tlv(TAG_OCTET_STRING, bytes(12) if auth else b"")
        + tlv(TAG_OCTET_STRING, priv_params),
    )
    header = tlv(TAG_SEQUENCE, encode_int(42) + encode_int(65507) + tlv(TAG_OCTET_STRING, bytes([flags])) + encode_int(3))
    message = tlv(TAG_SEQUENCE, encode_int(3) + header + tlv(TAG_OCTET_STRING, security) + data)
    if auth:
        digest = hmac.new(localize_key(auth, "sha1", engine_id), message, "sha1").digest()[:12]
        at = message.index(bytes([TAG_OCTET_STRING, 12]) + bytes(12)) + 2
        message = message[:at] + digest + message[at + 12:]
    return message


def v3_users(**kwargs):
    settings = {"level": "authPriv", "auth_password": V3_AUTH, "priv_password": V3_PRIV, **kwargs}
    return TrapUsers([TrapUser(V3_USER, **settings)])


def build_v1_trap(enterprise, agent, generic, specific, community=COMMUNITY):
    pdu = tlv(
        PDU_TRAP_V1,
        encode_oid(enterprise)
        + tlv(IP_ADDRESS, bytes(int(part) for part in agent.split(".")))
        + encode_int(generic)
        + encode_int(specific)
        + tlv(TIMETICKS, b"\x00\x00\x10\x00")
        + tlv(TAG_SEQUENCE, varbind(VPN_LINK + (1,), tlv(TAG_OCTET_STRING, b"x"))),
    )
    return tlv(TAG_SEQUENCE, encode_int(0) + tlv(TAG_OCTET_STRING, community.encode()) + pdu)


class ParseTrapTest(unittest.TestCase):
    def test_v2c_trap_oid_and_varbinds(self):
        trap = parse_trap(build_v2_trap(LINK_DOWN))
        self.assertEqual(trap["version"], "v2c")
        self.assertEqual(trap["trap_oid"], LINK_DOWN)
        self.assertEqual(trap["community"], COMMUNITY)
        self.assertIsNone(trap["agent"])
        self.assertEqual(len(trap["varbinds"]), 3)
        self.assertEqual(trap["varbinds"][2], (VPN_LINK + (1,), "branch-1"))

    def test_v1_generic_trap_maps_to_snmp_trap_oid(self):
        # generic 2 is linkDown, which is snmpTraps.5.3 in SNMPv2 terms.
        trap = parse_trap(build_v1_trap((1, 3, 6, 1, 4, 1, 50114), "192.168.38.1", 2, 0))
        self.assertEqual(trap["version"], "v1")
        self.assertEqual(trap["trap_oid"], LINK_DOWN)
        self.assertEqual(trap["agent"], "192.168.38.1")

    def test_v1_enterprise_specific_trap(self):
        trap = parse_trap(build_v1_trap((1, 3, 6, 1, 4, 1, 50114, 1), "10.0.0.1", 6, 7))
        self.assertEqual(trap["trap_oid"], (1, 3, 6, 1, 4, 1, 50114, 1, 0, 7))

    def test_non_trap_is_rejected(self):
        get_request = tlv(TAG_SEQUENCE, encode_int(1) + tlv(TAG_OCTET_STRING, b"public") + tlv(0xA0, b""))
        with self.assertRaises(ValueError):
            parse_trap(get_request)


class TrapReceiverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = TrapStore(os.path.join(self.tmp.name, "traps.db"))
        self.sock = open_trap_socket("127.0.0.1", 0)
        self.port = self.sock.getsockname()[1]
        threading.Thread(
            target=receive_loop, args=(self.sock, COMMUNITY, self.store), daemon=True
        ).start()
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def tearDown(self):
        self.sender.close()
        self.sock.close()
        self.tmp.cleanup()

    def send(self, packet):
        self.sender.sendto(packet, ("127.0.0.1", self.port))

    def wait_for(self, count):
        import time

        deadline = time.time() + 2
        while time.time() < deadline:
            traps = self.store.list(limit=100)
            if len(traps) >= count:
                return traps
            time.sleep(0.02)
        return self.store.list(limit=100)

    def test_stores_trap_with_source_ip(self):
        self.send(build_v2_trap(LINK_DOWN))
        traps = self.wait_for(1)
        self.assertEqual(len(traps), 1)
        self.assertEqual(traps[0]["source_ip"], "127.0.0.1")
        self.assertEqual(traps[0]["trap_oid"], "1.3.6.1.6.3.1.1.5.3")
        self.assertEqual(traps[0]["version"], "v2c")
        self.assertEqual(traps[0]["varbinds"][2], {"oid": "1.3.6.1.4.1.50114.1.5.1", "value": "branch-1"})

    def test_drops_wrong_community(self):
        self.send(build_v2_trap(LINK_DOWN, community="wrong"))
        self.send(build_v2_trap(LINK_DOWN))
        traps = self.wait_for(1)
        self.assertEqual(len(traps), 1)

    def test_ignores_garbage(self):
        self.send(b"not snmp at all")
        self.send(build_v2_trap(LINK_DOWN))
        self.assertEqual(len(self.wait_for(1)), 1)

    def test_filter_by_source_ip(self):
        self.send(build_v2_trap(LINK_DOWN))
        self.wait_for(1)
        self.assertEqual(len(self.store.list("127.0.0.1")), 1)
        self.assertEqual(self.store.list("192.168.38.1"), [])


class V3TrapTest(unittest.TestCase):
    def test_auth_priv_trap_is_decrypted(self):
        check, trap = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN)), v3_users())
        self.assertEqual(check["status"], "ok")
        self.assertEqual(trap["version"], "v3")
        self.assertEqual(trap["trap_oid"], LINK_DOWN)
        self.assertEqual(trap["engine_id"], V3_ENGINE)
        self.assertEqual(trap["user"], V3_USER)
        self.assertEqual(trap["varbinds"][2], (VPN_LINK + (1,), "branch-1"))

    def test_auth_no_priv_trap(self):
        packet = build_v3_message(trap_pdu(LINK_DOWN), priv=None)
        check, trap = open_v3_trap(packet, v3_users(level="authNoPriv", priv_password=None))
        self.assertEqual(check["status"], "ok")
        self.assertEqual(trap["trap_oid"], LINK_DOWN)

    def test_wrong_password_is_rejected_but_engine_is_known(self):
        check, trap = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN)), v3_users(auth_password="different1"))
        self.assertEqual(check["status"], "wrongDigest")
        self.assertIsNone(trap)
        self.assertEqual(check["engine_id"], V3_ENGINE)

    def test_unknown_user(self):
        check, trap = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN)), TrapUsers())
        self.assertEqual(check["status"], "unknownUserName")
        self.assertEqual(check["user"], V3_USER)
        self.assertEqual(check["engine_id"], V3_ENGINE)
        self.assertIsNone(trap)

    def test_wrong_security_level(self):
        check, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN), priv=None), v3_users())
        self.assertEqual(check["status"], "unsupportedSecLevel")

    def test_engine_id_allow_list(self):
        users = v3_users(engine_ids=[bytes.fromhex("8000c3c2010a0ad202")])
        check, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN)), users)
        self.assertEqual(check["status"], "unknownEngineID")

    def test_replays_are_outside_the_time_window(self):
        users = v3_users()
        ok, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN), boots=5, engine_time=1000), users)
        self.assertEqual(ok["status"], "ok")
        older_boot, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN), boots=4, engine_time=5000), users)
        self.assertEqual(older_boot["status"], "notInTimeWindow")
        stale, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN), boots=5, engine_time=800), users)
        self.assertEqual(stale["status"], "notInTimeWindow")
        recent, _ = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN), boots=5, engine_time=900), users)
        self.assertEqual(recent["status"], "ok")

    def test_inform_is_reported_not_stored(self):
        check, trap = open_v3_trap(build_v3_message(trap_pdu(LINK_DOWN, pdu_tag=0xA6)), v3_users())
        self.assertEqual(check["status"], "inform (not supported)")
        self.assertIsNone(trap)

    def test_client_decodes_and_verifies_a_response(self):
        client = SnmpV3Client("127.0.0.1", V3_USER, level="authPriv", auth_password=V3_AUTH, priv_password=V3_PRIV)
        packet = build_v3_message(trap_pdu(LINK_DOWN, pdu_tag=0xA2))
        reply = client._decode(packet, verify=True)
        self.assertEqual(reply["pdu_tag"], 0xA2)
        self.assertEqual(reply["engine_id"], V3_ENGINE)
        tampered = bytearray(packet)
        tampered[-1] ^= 1
        with self.assertRaises(SnmpError):
            client._decode(bytes(tampered), verify=True)


class V3ReceiverTest(TrapReceiverTest.__base__):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = TrapStore(os.path.join(self.tmp.name, "traps.db"))
        self.sock = open_trap_socket("127.0.0.1", 0)
        self.port = self.sock.getsockname()[1]
        threading.Thread(
            target=receive_loop, args=(self.sock, COMMUNITY, self.store, v3_users()), daemon=True
        ).start()
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def tearDown(self):
        self.sender.close()
        self.sock.close()
        self.tmp.cleanup()

    def test_stores_v3_trap_and_records_every_engine(self):
        import time

        self.sender.sendto(build_v3_message(trap_pdu(LINK_DOWN), user="someoneElse"), ("127.0.0.1", self.port))
        self.sender.sendto(build_v3_message(trap_pdu(LINK_DOWN)), ("127.0.0.1", self.port))
        deadline = time.time() + 2
        while time.time() < deadline and (len(self.store.engines()) < 2 or not self.store.list()):
            time.sleep(0.02)
        traps = self.store.list()
        self.assertEqual(len(traps), 1)
        self.assertEqual(traps[0]["version"], "v3")
        self.assertEqual(traps[0]["engine_id"], "0x8000C3C203001B213A4F5C")
        self.assertEqual(traps[0]["user"], V3_USER)
        self.assertEqual(traps[0]["trap_name"], "linkDown")
        statuses = {e["user"]: e["status"] for e in self.store.engines("127.0.0.1")}
        self.assertEqual(statuses, {V3_USER: "ok", "someoneElse": "unknownUserName"})
        engine = self.store.engines()[0]
        self.assertEqual(engine["kind"], "trap")
        self.assertIn("MAC address 00:1b:21:3a:4f:5c", engine["description"])


class EngineIdTest(unittest.TestCase):
    def summary(self, hex_id):
        return describe_engine_id(bytes.fromhex(hex_id))["summary"]

    def test_formats(self):
        self.assertEqual(self.summary("8000c3c203001b213a4f5c"),
                         "Prisma SD-WAN (CloudGenix) (enterprise 50114), MAC address 00:1b:21:3a:4f:5c")
        self.assertEqual(self.summary("8000c3c2010a0ad202"),
                         "Prisma SD-WAN (CloudGenix) (enterprise 50114), IPv4 address 10.10.210.2")
        self.assertEqual(self.summary("8000c3c204696f6e2d31"),
                         "Prisma SD-WAN (CloudGenix) (enterprise 50114), text ion-1")
        self.assertIn("enterprise-specific (128)", self.summary("80001f8880aabbccdd"))
        self.assertIn("pre-RFC 3411 layout", self.summary("000000000000000000000002"))
        self.assertEqual(describe_engine_id(bytes.fromhex("80"))["hex"], "0x80")


class StoreMigrationTest(unittest.TestCase):
    def test_old_database_gains_v3_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "traps.db")
            old = sqlite3.connect(path)
            old.execute(
                "CREATE TABLE traps (id INTEGER PRIMARY KEY, ts REAL NOT NULL, source_ip TEXT NOT NULL, "
                "version TEXT NOT NULL, trap_oid TEXT NOT NULL, agent TEXT, varbinds TEXT NOT NULL)"
            )
            old.execute("INSERT INTO traps (ts, source_ip, version, trap_oid, varbinds) "
                        "VALUES (1, '10.0.0.1', 'v2c', '1.3.6.1.6.3.1.1.5.3', '[]')")
            old.commit()
            old.close()
            traps = TrapStore(path).list()
        self.assertEqual(traps[0]["trap_name"], "linkDown")
        self.assertIsNone(traps[0]["engine_id"])


class DecodeTrapTest(unittest.TestCase):
    def test_link_down_names_interface_and_status(self):
        decoded = decode_trap(
            "1.3.6.1.6.3.1.1.5.3",
            [
                {"oid": "1.3.6.1.2.1.1.3.0", "value": "65536"},
                {"oid": "1.3.6.1.6.3.1.1.4.1.0", "value": "1.3.6.1.6.3.1.1.5.3"},
                {"oid": "1.3.6.1.2.1.2.2.1.1.50", "value": "50"},
                {"oid": "1.3.6.1.2.1.2.2.1.8.50", "value": "2"},
            ],
        )
        self.assertEqual(decoded["trap_name"], "linkDown")
        self.assertEqual(
            decoded["details"],
            [
                {"name": "sysUpTime", "value": "0d 00:10:55"},
                {"name": "ifIndex[50]", "value": "50"},
                {"name": "ifOperStatus[50]", "value": "down"},
            ],
        )

    def test_bgp_backward_transition_names_peer_and_state(self):
        decoded = decode_trap(
            "1.3.6.1.2.1.15.0.2",
            [
                {"oid": "1.3.6.1.2.1.15.3.1.7.10.0.0.2", "value": "10.0.0.2"},
                {"oid": "1.3.6.1.2.1.15.3.1.2.10.0.0.2", "value": "1"},
            ],
        )
        self.assertEqual(decoded["trap_name"], "bgpBackwardTransNotification")
        self.assertEqual(
            decoded["details"],
            [
                {"name": "bgpPeerRemoteAddr[10.0.0.2]", "value": "10.0.0.2"},
                {"name": "bgpPeerState[10.0.0.2]", "value": "idle"},
            ],
        )

    def test_enterprise_trap_keeps_its_oid(self):
        decoded = decode_trap(
            "1.3.6.1.4.1.50114.0.1",
            [{"oid": "1.3.6.1.4.1.50114.1.5.1", "value": "branch-1"}],
        )
        self.assertEqual(decoded["trap_name"], "1.3.6.1.4.1.50114.0.1")
        self.assertEqual(decoded["details"], [{"name": "1.3.6.1.4.1.50114.1.5.1", "value": "branch-1"}])


class VendorMibTest(unittest.TestCase):
    """Uses the Prisma SD-WAN MIB zip in VendorMIB/."""

    @classmethod
    def setUpClass(cls):
        cls.mibs = MibTree().load_dir(DEFAULT_MIB_DIR)
        if not cls.mibs.nodes:
            raise unittest.SkipTest("no vendor MIBs in VendorMIB/")

    def setUp(self):
        self._saved = trap_server.MIBS
        trap_server.MIBS = self.mibs

    def tearDown(self):
        trap_server.MIBS = self._saved

    def test_every_definition_resolves(self):
        self.assertEqual(self.mibs._pending, [])

    def test_vpn_link_up_trap_is_named(self):
        decoded = decode_trap(
            "1.3.6.1.4.1.50114.10.1.0.1",
            [
                {"oid": "1.3.6.1.6.3.1.1.4.1.0", "value": "1.3.6.1.4.1.50114.10.1.0.1"},
                {"oid": "1.3.6.1.4.1.50114.10.1.1.4.1", "value": "1773285331077006436"},
                {"oid": "1.3.6.1.4.1.50114.10.1.1.5.2", "value": "MelbBranch2"},
                {"oid": "1.3.6.1.4.1.50114.10.1.1.6.3", "value": "publicwan"},
            ],
        )
        self.assertEqual(decoded["trap_name"], "cgxVpnLinkUp")
        self.assertEqual(
            decoded["details"],
            [
                {"name": "cgxSiteId", "value": "1773285331077006436"},
                {"name": "cgxElementName", "value": "MelbBranch2"},
                {"name": "cgxWanNetworkType", "value": "publicwan"},
            ],
        )

    def test_table_columns_get_index_enum_and_units(self):
        env = (1, 3, 6, 1, 4, 1, 50114, 10, 3, 10)
        self.assertEqual(self.mibs.describe(env + (11, 1, 3, 2), "2"), ("cgxEnvFanStatus[2]", "down"))
        self.assertEqual(self.mibs.describe(env + (31, 1, 4, 1), "45500"), ("cgxEnvTempReading[1]", "45.500"))
        self.assertEqual(self.mibs.describe(env + (10, 0), "3"), ("cgxEnvNumFans", "3"))

    def test_model_oid_is_named(self):
        self.assertEqual(self.mibs.name((1, 3, 6, 1, 4, 1, 50114, 11, 1, 10, 3000)), "ion3000")

    def test_unknown_vendor_oid_stays_raw(self):
        self.assertIsNone(self.mibs.describe((1, 3, 6, 1, 4, 1, 50114, 0, 1), "x"))


class DeviceListTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = TrapStore(os.path.join(self.tmp.name, "traps.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_rename_and_remove(self):
        self.store.save_device("192.168.38.1", "branch-1", 1.0)
        self.store.save_device("192.168.38.1", "Branch 1", 2.0)
        self.assertEqual(
            [{"ip": d["ip"], "name": d["name"]} for d in self.store.devices()],
            [{"ip": "192.168.38.1", "name": "Branch 1"}],
        )
        self.store.remove_device("192.168.38.1")
        self.assertEqual(self.store.devices(), [])


if __name__ == "__main__":
    unittest.main()
