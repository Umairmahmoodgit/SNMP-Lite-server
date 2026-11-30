import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import prisma_client
from prisma_client import PrismaClient, PrismaError, normalize_alarm
from prisma_snmp_agent import BASE_OID, Mib, build_snapshot
from snmp_v2c import (
    NULL,
    PDU_GET,
    PDU_GETBULK,
    PDU_GETNEXT,
    PDU_SET,
    SnmpV2cAgent,
    TAG_SEQUENCE,
    decode_oid,
    encode_int,
    encode_oid,
    read_tlv,
    tlv,
)

ELEMENTS = [
    {"id": "e2", "name": "home-ion", "model": "ION 1000", "serial": "S2", "online": True},
    {"id": "e1", "name": "branch", "model": "ION 2000", "serial": "S1", "online": False},
]
ALARMS = [
    {"id": "a1", "severity": "critical", "code": "LINK_DOWN", "message": "WAN down",
     "timestamp": 1000, "element": "home-ion"},
    {"id": "a2", "severity": "minor", "code": "HIGH_CPU", "message": "CPU\nhigh",
     "timestamp": 3000, "element": "branch"},
    {"id": "a3", "severity": "major", "code": "TUNNEL", "message": "tunnel flap",
     "timestamp": 2000, "element": "home-ion"},
]
COMMUNITY = "public"


class FakeClient:
    def __init__(self, fail=False):
        self.fail = fail

    def elements(self):
        if self.fail:
            raise PrismaError("boom")
        return ELEMENTS

    def alarms(self, element_names=None, lookback_hours=24, limit=500):
        if self.fail:
            raise PrismaError("boom")
        return ALARMS


def build_request(pdu_tag, oids, request_id=1, community=COMMUNITY, non_repeaters=0, max_reps=0):
    varbinds = b"".join(tlv(TAG_SEQUENCE, encode_oid(oid) + NULL) for oid in oids)
    pdu = tlv(
        pdu_tag,
        encode_int(request_id) + encode_int(non_repeaters) + encode_int(max_reps)
        + tlv(TAG_SEQUENCE, varbinds),
    )
    return tlv(TAG_SEQUENCE, encode_int(1) + tlv(0x04, community.encode()) + pdu)


def parse_response(packet):
    """Return (request_id, error_status, [(oid, value_tag, value_bytes)])."""
    _, body, _ = read_tlv(packet, 0)
    _, _, pos = read_tlv(body, 0)  # version
    _, _, pos = read_tlv(body, pos)  # community
    _, pdu, _ = read_tlv(body, pos)
    _, rid, p = read_tlv(pdu, 0)
    _, status, p = read_tlv(pdu, p)
    _, _, p = read_tlv(pdu, p)  # error index
    _, varbind_list, _ = read_tlv(pdu, p)
    varbinds = []
    q = 0
    while q < len(varbind_list):
        _, vb, q = read_tlv(varbind_list, q)
        _, oid_bytes, r = read_tlv(vb, 0)
        value_tag, value, _ = read_tlv(vb, r)
        varbinds.append((decode_oid(oid_bytes), value_tag, value))
    return int.from_bytes(rid, "big"), int.from_bytes(status, "big", signed=True), varbinds


def oid_for(*relative):
    return BASE_OID + relative


class SnmpAgentTests(unittest.TestCase):
    def setUp(self):
        self.mib = Mib(FakeClient(), lookback_hours=24)
        self.mib.refresh()
        self.agent = SnmpV2cAgent(self.mib, COMMUNITY)

    def ask(self, pdu_tag, oids, **kwargs):
        reply = self.agent.handle(build_request(pdu_tag, oids, **kwargs))
        self.assertIsNotNone(reply)
        return parse_response(reply)

    def test_get_scalar(self):
        _, _, varbinds = self.ask(PDU_GET, [oid_for(1, 2, 0)])
        oid, tag, value = varbinds[0]
        self.assertEqual(oid, oid_for(1, 2, 0))
        self.assertEqual(tag, 0x42)  # Gauge32
        self.assertEqual(int.from_bytes(value, "big"), 3)

    def test_get_missing_oid_is_no_such_instance(self):
        _, _, varbinds = self.ask(PDU_GET, [oid_for(9, 9, 9)])
        self.assertEqual(varbinds[0][1], 0x81)

    def test_getnext_returns_first_oid_after_request(self):
        _, _, varbinds = self.ask(PDU_GETNEXT, [oid_for(1, 1, 0)])
        self.assertEqual(varbinds[0][0], oid_for(1, 2, 0))

    def test_getnext_past_end_is_end_of_mib_view(self):
        _, _, varbinds = self.ask(PDU_GETNEXT, [self.mib.keys[-1]])
        self.assertEqual(varbinds[0][1], 0x82)

    def test_getbulk_walks_whole_subtree_in_order(self):
        seen = []
        current = BASE_OID
        while True:
            _, _, varbinds = self.ask(PDU_GETBULK, [current], non_repeaters=0, max_reps=10)
            done = False
            for oid, tag, _ in varbinds:
                if tag == 0x82:
                    done = True
                    break
                seen.append(oid)
            if done:
                break
            current = seen[-1]
        self.assertEqual(seen, self.mib.keys)

    def test_string_values_are_sent_as_octet_strings(self):
        _, _, varbinds = self.ask(PDU_GET, [oid_for(3, 1, 1, 6, 1)])
        self.assertEqual(varbinds[0][1], 0x04)
        self.assertEqual(varbinds[0][2], b"CPU high")

    def test_alarm_rows_are_newest_first(self):
        _, _, varbinds = self.ask(PDU_GET, [oid_for(3, 1, 1, 2, 1)])
        self.assertEqual(varbinds[0][2], b"a2")  # timestamp 3000

    def test_set_is_refused_read_only(self):
        _, status, _ = self.ask(PDU_SET, [oid_for(1, 1, 0)])
        self.assertEqual(status, 4)

    def test_wrong_community_is_dropped(self):
        packet = build_request(PDU_GET, [oid_for(1, 1, 0)], community="wrong")
        self.assertIsNone(self.agent.handle(packet))

    def test_malformed_packet_is_dropped(self):
        self.assertIsNone(self.agent.handle(b"\x30\x03\x02"))

    def test_encode_oid_round_trip_with_large_arcs(self):
        oid = (1, 3, 6, 1, 4, 1, 99999, 128, 16384)
        self.assertEqual(decode_oid(read_tlv(encode_oid(oid), 0)[1]), oid)


class SnapshotTests(unittest.TestCase):
    def test_severity_counts(self):
        _, values = build_snapshot(ELEMENTS, ALARMS, 1)
        self.assertEqual(values[BASE_OID + (1, 3, 0)], ("Gauge32", 1))
        self.assertEqual(values[BASE_OID + (1, 4, 0)], ("Gauge32", 1))
        self.assertEqual(values[BASE_OID + (1, 5, 0)], ("Gauge32", 1))

    def test_element_online_state(self):
        _, values = build_snapshot(ELEMENTS, ALARMS, 1)
        # Elements are sorted by name: "branch" is row 1 (down), "home-ion" row 2 (up).
        self.assertEqual(values[BASE_OID + (2, 1, 1, 2, 1)], ("STRING", "branch"))
        self.assertEqual(values[BASE_OID + (2, 1, 1, 5, 1)], ("INTEGER", 2))
        self.assertEqual(values[BASE_OID + (2, 1, 1, 5, 2)], ("INTEGER", 1))

    def test_refresh_failure_keeps_last_good_data(self):
        mib = Mib(FakeClient(), lookback_hours=24)
        mib.refresh()
        mib.client = FakeClient(fail=True)
        mib.refresh()
        self.assertEqual(mib.get(BASE_OID + (1, 6, 0)), ("INTEGER", 0))
        self.assertEqual(mib.get(BASE_OID + (1, 2, 0)), ("Gauge32", 3))


class NormalizeTests(unittest.TestCase):
    def test_millisecond_timestamp_is_converted(self):
        alarm = normalize_alarm(
            {"id": 7, "severity": "Critical", "event_time": 1_700_000_000_000,
             "element_name": "home-ion", "message": "down"},
            {},
        )
        self.assertEqual(alarm["timestamp"], 1_700_000_000)
        self.assertEqual(alarm["severity"], "critical")
        self.assertEqual(alarm["element"], "home-ion")

    def test_element_id_is_mapped_to_name(self):
        alarm = normalize_alarm({"element_id": "e2"}, {"e2": "branch"})
        self.assertEqual(alarm["element"], "branch")


class _StubApi(BaseHTTPRequestHandler):
    """Requires a fresh login: each login issues tok-1, tok-2, ...; only the latest works."""

    issued = 0

    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        return self.headers.get("x-auth-token") == f"tok-{_StubApi.issued}"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == prisma_client.LOGIN_PATH:
            _StubApi.issued += 1
            self._send(200, {"x_auth_token": f"tok-{_StubApi.issued}", "email": body["email"]})
        elif self.path == prisma_client.EVENTS_QUERY_PATH:
            if not self._authorized():
                return self._send(401, {"_error": "expired"})
            self._send(200, {"_content": [
                {"id": 1, "severity": "major", "event_time": 5, "element_name": "x"},
                {"id": 2, "severity": "info", "event_time": 6},
            ]})
        else:
            self._send(404, {})

    def do_GET(self):
        if self.path == prisma_client.ELEMENTS_PATH:
            if not self._authorized():
                return self._send(401, {"_error": "expired"})
            self._send(200, {"_content": [{"id": "e1", "name": "home", "state": "up"}]})
        else:
            self._send(404, {})


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _StubApi)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_logs_in_and_retries_after_expired_token(self):
        client = PrismaClient(self.base, token="stale", email="a@b.c", password="pw")
        elements = client.elements()
        self.assertEqual(elements[0]["name"], "home")
        self.assertTrue(elements[0]["online"])
        self.assertTrue(client.token.startswith("tok-"))

    def test_alarms_keep_only_alarm_severities(self):
        client = PrismaClient(self.base, email="a@b.c", password="pw")
        alarms = client.alarms({}, lookback_hours=1)
        self.assertEqual([a["id"] for a in alarms], ["1"])

    def test_no_credentials_raises(self):
        client = PrismaClient(self.base, token="stale")
        with self.assertRaises(PrismaError):
            client.elements()


if __name__ == "__main__":
    unittest.main()
