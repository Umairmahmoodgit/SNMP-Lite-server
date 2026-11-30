import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from snmp_client import SnmpError
from snmp_v3 import SnmpV3Client, localize_key

SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
AUTH_PASS = "authpass123"
PRIV_PASS = "privpass123"

# RFC 3414 appendix A.3: password "maplesyrup", engine ID 000000000000000000000002.
RFC_ENGINE = bytes.fromhex("000000000000000000000002")


class KeyTests(unittest.TestCase):
    def test_md5_localized_key_matches_rfc_3414(self):
        key = localize_key("maplesyrup", "md5", RFC_ENGINE)
        self.assertEqual(key.hex(), "526f5eed9fcce26f8964c2930787d82b")

    def test_sha_localized_key_matches_rfc_3414(self):
        key = localize_key("maplesyrup", "sha1", RFC_ENGINE)
        self.assertEqual(key.hex(), "6695febc9288e36282235fc7151f128497b38f3f")


class ReportTests(unittest.TestCase):
    def test_usm_report_oids_match_rfc_3414(self):
        from snmp_v3 import RESYNC_REPORTS

        usm_stats = (1, 3, 6, 1, 6, 3, 15, 1, 1)
        self.assertEqual(RESYNC_REPORTS[usm_stats + (2, 0)], "notInTimeWindow")
        self.assertEqual(RESYNC_REPORTS[usm_stats + (4, 0)], "unknownEngineID")
        self.assertEqual(RESYNC_REPORTS[usm_stats + (5, 0)], "wrongDigest")


class ConfigTests(unittest.TestCase):
    def test_short_password_is_rejected(self):
        with self.assertRaises(SnmpError):
            SnmpV3Client("127.0.0.1", "u", level="authNoPriv", auth_password="short")

    def test_des_privacy_is_rejected(self):
        with self.assertRaises(SnmpError):
            SnmpV3Client(
                "127.0.0.1", "u", level="authPriv", auth_password=AUTH_PASS,
                priv_protocol="DES", priv_password=PRIV_PASS,
            )

    def test_unknown_level_is_rejected(self):
        with self.assertRaises(SnmpError):
            SnmpV3Client("127.0.0.1", "u", level="bogus")


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("snmpd"), "net-snmp snmpd is not installed")
class AgainstSnmpdTests(unittest.TestCase):
    """Round trips against an independent net-snmp agent at every security level."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        conf = os.path.join(cls.tmp.name, "snmpd.conf")
        with open(conf, "w") as f:
            f.write(f'createUser testuser SHA "{AUTH_PASS}" AES "{PRIV_PASS}"\n')
            f.write("createUser noauthuser\n")
            f.write("rwuser testuser authPriv\n")
            f.write("rouser noauthuser noauth\n")
        cls.port = free_udp_port()
        env = dict(os.environ, SNMP_PERSISTENT_DIR=cls.tmp.name)
        cls.proc = subprocess.Popen(
            ["snmpd", "-f", "-Lo", "-C", "-c", conf, "-p", os.path.join(cls.tmp.name, "snmpd.pid"),
             f"udp:127.0.0.1:{cls.port}"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                SnmpV3Client("127.0.0.1", "noauthuser", port=cls.port, timeout=0.5, retries=0).get([SYS_NAME])
                return
            except SnmpError:
                time.sleep(0.2)
        cls.tearDownClass()
        raise unittest.SkipTest("snmpd did not start")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "proc", None):
            cls.proc.terminate()
            cls.proc.wait(timeout=5)
        if getattr(cls, "tmp", None):
            cls.tmp.cleanup()

    def test_no_auth_no_priv(self):
        client = SnmpV3Client("127.0.0.1", "noauthuser", port=self.port, timeout=2, retries=1)
        self.assertTrue(client.get([SYS_NAME])[SYS_NAME])

    def test_auth_no_priv(self):
        client = SnmpV3Client(
            "127.0.0.1", "testuser", level="authNoPriv", auth_password=AUTH_PASS,
            port=self.port, timeout=2, retries=1,
        )
        self.assertTrue(client.get([SYS_NAME])[SYS_NAME])

    def test_auth_priv_aes(self):
        client = SnmpV3Client(
            "127.0.0.1", "testuser", level="authPriv", auth_password=AUTH_PASS,
            priv_password=PRIV_PASS, port=self.port, timeout=2, retries=1,
        )
        self.assertTrue(client.get([SYS_NAME])[SYS_NAME])

    def test_walk_over_auth_priv(self):
        client = SnmpV3Client(
            "127.0.0.1", "testuser", level="authPriv", auth_password=AUTH_PASS,
            priv_password=PRIV_PASS, port=self.port, timeout=2, retries=1,
        )
        self.assertGreater(len(client.walk((1, 3, 6, 1, 2, 1, 1))), 5)

    def test_wrong_password_is_rejected(self):
        client = SnmpV3Client(
            "127.0.0.1", "testuser", level="authNoPriv", auth_password="wrongpass1",
            port=self.port, timeout=1, retries=0,
        )
        with self.assertRaises(SnmpError):
            client.get([SYS_NAME])


if __name__ == "__main__":
    unittest.main()
