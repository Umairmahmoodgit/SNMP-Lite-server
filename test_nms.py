import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.request
from bisect import bisect_right

from nms_poller import Store, TargetPoller, make_http_server, parse_oid
from snmp_client import SnmpClient, SnmpError, SnmpTimeout
from snmp_v2c import SnmpV2cAgent, run_socket

COMMUNITY = "lab"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"


class StaticMib:
    """Fixed OID table with the get/get_next interface the agent expects."""

    def __init__(self, values):
        self.values = {parse_oid(k): v for k, v in values.items()}
        self.keys = sorted(self.values)

    def get(self, oid):
        return self.values.get(oid)

    def get_next(self, oid):
        index = bisect_right(self.keys, oid)
        if index == len(self.keys):
            return None
        key = self.keys[index]
        return key, self.values[key]


def start_device(mib, community=COMMUNITY):
    """Run the SNMP agent on a random localhost UDP port. Returns the port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=run_socket, args=(SnmpV2cAgent(mib, community), sock), daemon=True).start()
    return sock.getsockname()[1]


class DeviceFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mib = StaticMib({
            SYS_UPTIME: ("Gauge32", 12345),
            SYS_NAME: ("STRING", "home-ion"),
            IF_OPER_STATUS + ".1": ("INTEGER", 1),
            IF_OPER_STATUS + ".2": ("INTEGER", 2),
            IF_IN_OCTETS + ".1": ("Gauge32", 999),
        })
        cls.port = start_device(cls.mib)


class SnmpClientTests(DeviceFixture):
    def client(self, community=COMMUNITY):
        return SnmpClient("127.0.0.1", community=community, port=self.port, timeout=1, retries=0)

    def test_get_scalars(self):
        values = self.client().get([parse_oid(SYS_NAME), parse_oid(SYS_UPTIME)])
        self.assertEqual(values[parse_oid(SYS_NAME)], "home-ion")
        self.assertEqual(values[parse_oid(SYS_UPTIME)], 12345)

    def test_get_missing_instance_is_none(self):
        values = self.client().get([parse_oid("1.3.6.1.2.1.1.9.0")])
        self.assertIsNone(values[parse_oid("1.3.6.1.2.1.1.9.0")])

    def test_walk_stays_inside_the_table(self):
        rows = self.client().walk(parse_oid(IF_OPER_STATUS))
        self.assertEqual(
            rows,
            [(parse_oid(IF_OPER_STATUS + ".1"), 1), (parse_oid(IF_OPER_STATUS + ".2"), 2)],
        )

    def test_walk_of_empty_subtree_returns_nothing(self):
        self.assertEqual(self.client().walk(parse_oid("1.3.6.1.2.1.99")), [])

    def test_wrong_community_times_out(self):
        with self.assertRaises(SnmpTimeout):
            self.client(community="wrong").get([parse_oid(SYS_NAME)])

    def test_nothing_listening_times_out(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))  # bound but never answers
        try:
            client = SnmpClient("127.0.0.1", COMMUNITY, port=silent.getsockname()[1],
                                timeout=0.3, retries=1)
            with self.assertRaises(SnmpTimeout):
                client.get([parse_oid(SYS_NAME)])
        finally:
            silent.close()


class PollerTests(DeviceFixture):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.store = Store(self.db_path)

    def tearDown(self):
        self.store.db.close()
        os.remove(self.db_path)

    def target(self, port, name="home-ion"):
        return {
            "name": name, "host": "127.0.0.1", "port": port, "interval": 60,
            "timeout": 1, "retries": 0,
            "poll": [
                {"oid": SYS_NAME},
                {"oid": SYS_UPTIME},
                {"oid": IF_OPER_STATUS, "walk": True},
            ],
        }

    def test_poll_once_stores_scalars_and_walked_rows(self):
        poller = TargetPoller(self.target(self.port), self.store, COMMUNITY)
        poller.poll_once()
        latest = {row["oid"]: row["value"] for row in self.store.latest("home-ion")}
        self.assertEqual(latest[SYS_NAME], "home-ion")
        self.assertEqual(latest[SYS_UPTIME], "12345")
        self.assertEqual(latest[IF_OPER_STATUS + ".2"], "2")
        status = self.store.statuses()[0]
        self.assertTrue(status["ok"])
        self.assertIsNone(status["error"])

    def test_history_accumulates_across_polls(self):
        poller = TargetPoller(self.target(self.port), self.store, COMMUNITY)
        poller.poll_once()
        poller.poll_once()
        history = self.store.history("home-ion", SYS_UPTIME, 10)
        self.assertEqual(len(history), 2)

    def test_numeric_values_get_a_numeric_column(self):
        poller = TargetPoller(self.target(self.port), self.store, COMMUNITY)
        poller.poll_once()
        row = self.store.db.execute(
            "SELECT value_num FROM samples WHERE oid = ?", (SYS_UPTIME,)
        ).fetchone()
        self.assertEqual(row[0], 12345.0)

    def test_unreachable_target_records_failure(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        try:
            target = self.target(silent.getsockname()[1], name="down-device")
            target["timeout"] = 0.2
            TargetPoller(target, self.store, COMMUNITY).poll_once()
        finally:
            silent.close()
        status = self.store.statuses()[0]
        self.assertEqual(status["target"], "down-device")
        self.assertFalse(status["ok"])
        self.assertIn("no response", status["error"])
        self.assertEqual(self.store.latest("down-device"), [])


class HttpApiTests(DeviceFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.store = Store(cls.db_path)
        target = {
            "name": "home-ion", "host": "127.0.0.1", "port": cls.port, "interval": 60,
            "timeout": 1, "retries": 0, "poll": [{"oid": SYS_NAME}],
        }
        TargetPoller(target, cls.store, COMMUNITY).poll_once()
        cls.server = make_http_server("127.0.0.1", 0, cls.store)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.store.db.close()
        os.remove(cls.db_path)

    def get_json(self, path):
        with urllib.request.urlopen(self.base + path) as response:
            return json.loads(response.read())

    def test_targets_endpoint(self):
        statuses = self.get_json("/api/targets")
        self.assertEqual(statuses[0]["target"], "home-ion")
        self.assertTrue(statuses[0]["ok"])

    def test_latest_endpoint(self):
        latest = self.get_json("/api/targets/home-ion/latest")
        self.assertEqual(latest[0]["value"], "home-ion")

    def test_samples_endpoint(self):
        history = self.get_json(f"/api/samples?target=home-ion&oid={SYS_NAME}&limit=5")
        self.assertEqual(history[0]["value"], "home-ion")

    def test_unknown_path_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get_json("/nope")
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
