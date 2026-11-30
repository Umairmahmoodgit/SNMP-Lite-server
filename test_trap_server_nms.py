import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from test_nms import StaticMib, start_device
from trap_server import (
    TrapStore,
    _check_basic_auth,
    build_client,
    connect_device,
    make_handler,
    make_http_server,
    poll_interfaces,
    poll_system,
)
from snmp_client import SnmpClient

COMMUNITY = "public"

DEVICE_MIB = {
    "1.3.6.1.2.1.1.1.0": ("STRING", "ion 1200-s"),
    "1.3.6.1.2.1.1.2.0": ("STRING", "1.3.6.1.4.1.50114.1"),
    "1.3.6.1.2.1.1.3.0": ("Gauge32", 2137800),  # 5 hours 56 min 18 s
    "1.3.6.1.2.1.1.5.0": ("STRING", "1200-S-GuidanceWay"),
    "1.3.6.1.2.1.2.2.1.2.1": ("STRING", "wan1"),
    "1.3.6.1.2.1.2.2.1.2.2": ("STRING", "lan1"),
    "1.3.6.1.2.1.2.2.1.8.1": ("INTEGER", 1),
    "1.3.6.1.2.1.2.2.1.8.2": ("INTEGER", 2),
    "1.3.6.1.2.1.2.2.1.10.1": ("Gauge32", 999),
    "1.3.6.1.4.1.50114.10.3.10.30.0": ("Gauge32", 2),
    # snmpEngineID in the old RFC 1910 layout (enterprise 9): all bytes are ASCII,
    # because the test agent sends strings as UTF-8.
    "1.3.6.1.6.3.10.2.1.1.0": ("STRING", "\x00\x00\x00\x09ion-test"),
    "1.3.6.1.6.3.10.2.1.2.0": ("INTEGER", 7),
    "1.3.6.1.6.3.10.2.1.3.0": ("INTEGER", 3661),
}


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def config(port=161, trap_port=1162):
    return {
        "device_community": COMMUNITY,
        "device_port": port,
        "snmp_timeout": 1.0,
        "trap_port": trap_port,
    }


def v2c(port, community=COMMUNITY):
    return {"version": "v2c", "community": community, "port": port, "timeout": 1.0}


class DeviceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = start_device(StaticMib(DEVICE_MIB), community=COMMUNITY)

    def test_connect_reads_system_group(self):
        result = connect_device("127.0.0.1", v2c(self.port), config())
        self.assertTrue(result["connected"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["system"]["sysName"], "1200-S-GuidanceWay")
        self.assertEqual(result["system"]["uptime"], "0d 05:56:18")
        self.assertEqual(result["trap_port"], 1162)

    def test_connect_reads_and_records_engine_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = TrapStore(os.path.join(tmp, "traps.db"))
            result = connect_device("127.0.0.1", v2c(self.port), config(), store)
            engines = store.engines("127.0.0.1")
        self.assertEqual(result["engine"]["hex"], "0x00000009696F6E2D74657374")
        self.assertEqual(result["engine"]["boots"], 7)
        self.assertEqual(result["engine"]["time"], "0d 01:01:01")
        self.assertEqual([(e["kind"], e["engine_id"]) for e in engines], [("poll", "0x00000009696F6E2D74657374")])

    def test_connect_wrong_community_is_not_connected(self):
        result = connect_device("127.0.0.1", v2c(self.port, community="wrong"), config())
        self.assertFalse(result["connected"])
        self.assertIn("no response", result["error"])

    def test_connect_nothing_listening_is_not_connected(self):
        result = connect_device("127.0.0.1", v2c(free_udp_port()), config())
        self.assertFalse(result["connected"])
        self.assertTrue(result["error"])

    def test_connect_bad_port_is_not_connected(self):
        result = connect_device("127.0.0.1", v2c(70000), config())
        self.assertFalse(result["connected"])
        self.assertIn("out of range", result["error"])

    def test_connect_v3_without_password_is_not_connected(self):
        params = {"version": "v3", "user": "prisma", "level": "authNoPriv", "port": self.port}
        result = connect_device("127.0.0.1", params, config())
        self.assertFalse(result["connected"])
        self.assertIn("password", result["error"])

    def test_build_client_uses_defaults_when_settings_missing(self):
        client = build_client("127.0.0.1", {}, config(port=1234))
        self.assertIsInstance(client, SnmpClient)
        self.assertEqual(client.community, COMMUNITY)
        self.assertEqual(client.port, 1234)

    def test_build_client_rejects_unknown_version(self):
        with self.assertRaises(ValueError):
            build_client("127.0.0.1", {"version": "v1"}, config())

    def test_poll_system(self):
        client = build_client("127.0.0.1", v2c(self.port), config())
        by_name = {row["name"]: row["value"] for row in poll_system(client)}
        self.assertEqual(by_name["sysDescr"], "ion 1200-s")
        self.assertEqual(by_name["sysName"], "1200-S-GuidanceWay")
        self.assertEqual(by_name["snmpEngineID"], "0x00000009696F6E2D74657374")
        self.assertEqual(by_name["snmpEngineBoots"], "7")

    def test_poll_interfaces_groups_columns_by_index(self):
        client = build_client("127.0.0.1", v2c(self.port), config())
        rows = poll_interfaces(client)
        self.assertEqual(rows[0]["ifIndex"], 1)
        self.assertEqual(rows[0]["ifDescr"], "wan1")
        self.assertEqual(rows[0]["ifOperStatus"], "1")
        self.assertEqual(rows[0]["ifInOctets"], "999")
        self.assertEqual(rows[1]["ifDescr"], "lan1")
        self.assertEqual(rows[1]["ifOperStatus"], "2")


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.device_port = start_device(StaticMib(DEVICE_MIB), community=COMMUNITY)
        handler = make_handler(store=None, page=b"<html>page</html>", config=config())
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, path, body):
        request = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"null")

    def test_connect_endpoint_with_v2c_settings(self):
        status, body = self.post("/api/connect", {"ip": "127.0.0.1", "snmp": v2c(self.device_port)})
        self.assertEqual(status, 200)
        self.assertTrue(body["connected"])

    def test_connect_endpoint_wrong_community(self):
        status, body = self.post(
            "/api/connect", {"ip": "127.0.0.1", "snmp": v2c(self.device_port, community="nope")}
        )
        self.assertEqual(status, 200)
        self.assertFalse(body["connected"])

    def test_connect_rejects_bad_ip(self):
        status, _ = self.post("/api/connect", {"ip": "not-an-ip"})
        self.assertEqual(status, 400)

    def test_connect_rejects_missing_ip(self):
        status, _ = self.post("/api/connect", {})
        self.assertEqual(status, 400)

    def test_connect_rejects_non_object_snmp(self):
        status, _ = self.post("/api/connect", {"ip": "127.0.0.1", "snmp": "public"})
        self.assertEqual(status, 400)

    def test_poll_endpoint_uses_posted_settings(self):
        status, body = self.post("/api/device/system", {"ip": "127.0.0.1", "snmp": v2c(self.device_port)})
        self.assertEqual(status, 200)
        self.assertTrue(any(row["name"] == "sysName" for row in body))

    def test_poll_endpoint_wrong_community_is_502(self):
        status, body = self.post(
            "/api/device/system", {"ip": "127.0.0.1", "snmp": v2c(self.device_port, community="nope")}
        )
        self.assertEqual(status, 502)
        self.assertIn("no response", body["error"])

    def test_poll_endpoint_bad_settings_is_400(self):
        status, _ = self.post("/api/device/system", {"ip": "127.0.0.1", "snmp": {"version": "v9"}})
        self.assertEqual(status, 400)

    def test_unknown_view_is_404(self):
        status, _ = self.post("/api/device/bogus", {"ip": "127.0.0.1"})
        self.assertEqual(status, 404)


class AuthTests(unittest.TestCase):
    def test_check_basic_auth(self):
        good = "Basic " + base64.b64encode(b"umair:s3cr:et").decode()
        bad_pass = "Basic " + base64.b64encode(b"umair:wrong").decode()
        bad_user = "Basic " + base64.b64encode(b"other:s3cr:et").decode()
        self.assertTrue(_check_basic_auth(good, "umair", "s3cr:et"))
        self.assertFalse(_check_basic_auth(bad_pass, "umair", "s3cr:et"))
        self.assertFalse(_check_basic_auth(bad_user, "umair", "s3cr:et"))
        self.assertFalse(_check_basic_auth("", "umair", "s3cr:et"))
        self.assertFalse(_check_basic_auth("Bearer token", "umair", "s3cr:et"))
        self.assertFalse(_check_basic_auth("Basic !!!notbase64!!!", "umair", "s3cr:et"))

    def test_make_http_server_rejects_half_tls_config(self):
        handler = make_handler(store=None, page=b"ok", config=config())
        with self.assertRaises(ValueError):
            make_http_server(("127.0.0.1", 0), handler, tls_cert="cert.pem")
        with self.assertRaises(ValueError):
            make_http_server(("127.0.0.1", 0), handler, tls_key="key.pem")


class AuthHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg = {**config(), "auth": ("admin", "secret123")}
        handler = make_handler(store=None, page=b"<html>secure</html>", config=cfg)
        cls.server = make_http_server(("127.0.0.1", 0), handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, headers=None, data=None):
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def test_get_requires_auth(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 401)
        self.assertIn("Basic", headers.get("WWW-Authenticate", ""))

    def test_post_requires_auth(self):
        status, _, _ = self.request(
            "POST",
            "/api/connect",
            headers={"Content-Type": "application/json"},
            data=b'{"ip": "127.0.0.1"}',
        )
        self.assertEqual(status, 401)

    def test_valid_basic_auth_is_allowed(self):
        token = base64.b64encode(b"admin:secret123").decode()
        status, _, body = self.request("GET", "/", headers={"Authorization": f"Basic {token}"})
        self.assertEqual(status, 200)
        self.assertEqual(body, b"<html>secure</html>")


class TlsHttpTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_serves_https_and_survives_plain_http_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = os.path.join(tmp, "cert.pem")
            key = os.path.join(tmp, "key.pem")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    key,
                    "-out",
                    cert,
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            handler = make_handler(store=None, page=b"<html>tls-ok</html>", config=config())
            server = make_http_server(("127.0.0.1", 0), handler, tls_cert=cert, tls_key=key)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # A plain HTTP client should fail the handshake without breaking the server.
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                    raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    try:
                        raw.recv(1024)
                    except OSError:
                        pass

                client_ctx = ssl.create_default_context(cafile=cert)
                with urllib.request.urlopen(f"https://127.0.0.1:{port}/", context=client_ctx, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.read(), b"<html>tls-ok</html>")
            finally:
                server.shutdown()
                server.server_close()


class RevampWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mib_dir = os.path.join(self.tmp.name, "mibs")
        os.makedirs(self.mib_dir, exist_ok=True)
        self.store = TrapStore(os.path.join(self.tmp.name, "traps.db"))
        self.device_port = start_device(StaticMib(DEVICE_MIB), community=COMMUNITY)
        cfg = {
            **config(port=self.device_port),
            "auth": ("Admin", "admin-pass"),
            "login_page": True,
            "mib_dir": self.mib_dir,
        }
        handler = make_handler(self.store, b"<html>ui</html>", cfg)
        self.server = make_http_server(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, method, path, body=None, cookie=None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, json.loads(exc.read() or b"null")

    def test_admin_login_mib_wizard_tshoot_and_dashboard(self):
        # Unauthenticated API call fails; login with Admin sets cookie
        st, _, _ = self._req("GET", "/api/dashboard")
        self.assertEqual(st, 401)
        st, hdrs, body = self._req("POST", "/api/login", {"username": "Admin", "password": "admin-pass"})
        self.assertEqual(st, 200)
        self.assertEqual(body["user"], "Admin")
        cookie = hdrs.get("Set-Cookie").split(";", 1)[0]

        # Upload a custom vendor MIB and verify only that vendor is active
        mib_text = (
            "TEST-VENDOR-MIB DEFINITIONS ::= BEGIN\n"
            "testVendor OBJECT IDENTIFIER ::= { enterprises 65001 }\n"
            "testObj OBJECT-TYPE SYNTAX INTEGER DESCRIPTION \"x\" ::= { testVendor 1 }\n"
            "END\n"
        )
        st, _, mib_res = self._req(
            "POST",
            "/api/mibs/upload",
            {
                "filename": "TEST-VENDOR.mib",
                "content_base64": base64.b64encode(mib_text.encode()).decode(),
                "activate_only": True,
            },
            cookie=cookie,
        )
        self.assertEqual(st, 200)
        self.assertEqual(mib_res["active"], ["TEST-VENDOR.mib"])
        self.assertEqual(mib_res["vendor_prefixes"], ["1.3.6.1.4.1.65001"])

        # Save global SNMP defaults, run troubleshoot, save & poll device
        st, _, _ = self._req(
            "POST",
            "/api/settings/snmp",
            {"version": "v2c", "community": COMMUNITY, "port": self.device_port, "poll_interval": 30},
            cookie=cookie,
        )
        self.assertEqual(st, 200)

        st, _, tshoot = self._req("POST", "/api/tshoot", {"ip": "127.0.0.1", "snmp": {"use_global": True}}, cookie=cookie)
        self.assertEqual(st, 200)
        self.assertTrue(tshoot["ok"])
        self.assertEqual(tshoot["system"]["sysName"], "1200-S-GuidanceWay")

        st, _, _ = self._req(
            "POST",
            "/api/devices",
            {"ip": "127.0.0.1", "name": "Lab-ION", "use_global": True, "poll_interval": 30, "poll_now": True},
            cookie=cookie,
        )
        self.assertEqual(st, 200)

        # Simulate an interface flap on a second poll
        self.store.record_poll_result(
            "127.0.0.1",
            1000.0,
            True,
            interfaces=[{"ifIndex": 1, "ifDescr": "wan1", "ifAdminStatus": "1", "ifOperStatus": "2"}],
        )
        st, _, dash = self._req("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(dash["infra"]["healthy_devices"], 1)
        self.assertEqual(len(dash["operational"]["interfaces_down"]), 1)
        self.assertEqual(len(dash["operational"]["flapping_interfaces"]), 1)

        # Verify time-series metrics & traffic kbps recorded for graphs
        import time
        t1 = time.time() + 10.0
        self.store.record_poll_result(
            "127.0.0.1",
            t1,
            True,
            interfaces=[{"ifIndex": 1, "ifDescr": "wan1", "ifAdminStatus": "1", "ifOperStatus": "1", "ifInOctets": "10000", "ifOutOctets": "20000"}],
            cpu_pct=27.5,
            mem_pct=61.0,
        )
        self.store.record_poll_result(
            "127.0.0.1",
            t1 + 10.0,
            True,
            interfaces=[{"ifIndex": 1, "ifDescr": "wan1", "ifAdminStatus": "1", "ifOperStatus": "1", "ifInOctets": "110000", "ifOutOctets": "70000"}],
            cpu_pct=31.0,
            mem_pct=62.5,
        )
        st, _, metrics = self._req("GET", "/api/metrics?ip=127.0.0.1", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(metrics), 3)
        self.assertEqual(metrics[-1]["cpu_pct"], 31.0)
        self.assertEqual(metrics[-1]["mem_pct"], 62.5)
        self.assertEqual(metrics[-1]["if_up"], 1)
        self.assertEqual(metrics[-1]["if_down"], 0)
        self.assertEqual(metrics[-1]["in_kbps"], 80.0)
        self.assertEqual(metrics[-1]["out_kbps"], 40.0)

        st, _, detail = self._req("GET", "/api/device/detail?ip=127.0.0.1", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertEqual(detail["device"]["ip"], "127.0.0.1")
        self.assertGreaterEqual(len(detail["metrics"]), 3)
        self.assertEqual(len(detail["interfaces"]), 2)
        wan1 = next(i for i in detail["interfaces"] if i["if_index"] == 1)
        self.assertEqual(wan1["in_kbps"], 80.0)
        self.assertEqual(wan1["out_kbps"], 40.0)


class AccountSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = TrapStore(os.path.join(self.tmp.name, "traps.db"))
        cfg = {**config(), "auth": None, "login_page": True}
        handler = make_handler(self.store, b"<html>ui</html>", cfg)
        self.server = make_http_server(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, method, path, body=None, cookie=None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, json.loads(exc.read() or b"null")

    def test_create_and_update_configurable_account(self):
        st, _, acc = self._req("GET", "/api/account")
        self.assertEqual(st, 200)
        self.assertFalse(acc["auth_enabled"])

        # Initial setup without current_password
        st, hdrs, res = self._req(
            "POST", "/api/account", {"username": "netops", "new_password": "first-password"}
        )
        self.assertEqual(st, 200)
        self.assertEqual(res["username"], "netops")
        self.assertTrue(res["auth_enabled"])

        # Now unauthenticated requests are blocked
        st, _, _ = self._req("GET", "/api/account")
        self.assertEqual(st, 401)

        # Login with the new configurable username
        st, hdrs, _ = self._req("POST", "/api/login", {"username": "netops", "password": "first-password"})
        self.assertEqual(st, 200)
        cookie = hdrs.get("Set-Cookie").split(";", 1)[0]

        # Wrong current_password is rejected when changing credentials
        st, _, _ = self._req(
            "POST",
            "/api/account",
            {"username": "netops2", "current_password": "wrong", "new_password": "second-password"},
            cookie=cookie,
        )
        self.assertEqual(st, 403)

        # Correct current_password updates username and password
        st, _, res = self._req(
            "POST",
            "/api/account",
            {"username": "netops2", "current_password": "first-password", "new_password": "second-password"},
            cookie=cookie,
        )
        self.assertEqual(st, 200)
        self.assertEqual(res["username"], "netops2")


if __name__ == "__main__":
    unittest.main()
