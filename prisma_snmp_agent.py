#!/usr/bin/env python3
"""SNMPv2c agent for a Prisma SD-WAN site: elements and alarms under BASE_OID.

Data is fetched from the Prisma API in a background thread, so SNMP requests
are answered from memory and never wait on the network.
"""
import bisect
import logging
import os
import sys
import threading
import time
from collections import Counter

from prisma_client import PrismaClient, PrismaError
from snmp_v2c import SnmpV2cAgent, serve

# Replace 99999 with your IANA private enterprise number (PEN).
BASE_OID = (1, 3, 6, 1, 4, 1, 99999)

# Layout (relative to BASE_OID)
#   1.1.0  elementCount        Gauge32
#   1.2.0  alarmCount          Gauge32   (all alarms in the lookback window)
#   1.3.0  criticalAlarmCount  Gauge32
#   1.4.0  majorAlarmCount     Gauge32
#   1.5.0  minorAlarmCount     Gauge32
#   1.6.0  apiStatus           INTEGER   1 = last refresh ok, 0 = failed
#   2.1.1.<col>.<row>  element table: 1 index, 2 name, 3 model, 4 serial, 5 state (1 up, 2 down)
#   3.1.1.<col>.<row>  alarm table:   1 index, 2 id, 3 severityLevel, 4 severity,
#                                     5 code, 6 message, 7 timestamp, 8 element
SEVERITY_LEVEL = {"minor": 1, "major": 2, "critical": 3}
MAX_ALARM_ROWS = 100

log = logging.getLogger("prisma_snmp")


def _text(value):
    return " ".join(str(value).split())


def build_snapshot(elements, alarms, api_ok):
    """Return (sorted OID keys, {oid: (type, value)}) for everything we serve."""
    values = {}

    def put(relative, typ, value):
        values[BASE_OID + relative] = (typ, value)

    counts = Counter(a["severity"] for a in alarms)
    put((1, 1, 0), "Gauge32", len(elements))
    put((1, 2, 0), "Gauge32", len(alarms))
    put((1, 3, 0), "Gauge32", counts["critical"])
    put((1, 4, 0), "Gauge32", counts["major"])
    put((1, 5, 0), "Gauge32", counts["minor"])
    put((1, 6, 0), "INTEGER", api_ok)

    for row, element in enumerate(sorted(elements, key=lambda e: e["name"]), start=1):
        put((2, 1, 1, 1, row), "INTEGER", row)
        put((2, 1, 1, 2, row), "STRING", _text(element["name"]))
        put((2, 1, 1, 3, row), "STRING", _text(element["model"]))
        put((2, 1, 1, 4, row), "STRING", _text(element["serial"]))
        put((2, 1, 1, 5, row), "INTEGER", 1 if element["online"] else 2)

    newest_first = sorted(alarms, key=lambda a: a["timestamp"], reverse=True)
    for row, alarm in enumerate(newest_first[:MAX_ALARM_ROWS], start=1):
        put((3, 1, 1, 1, row), "INTEGER", row)
        put((3, 1, 1, 2, row), "STRING", _text(alarm["id"]))
        put((3, 1, 1, 3, row), "INTEGER", SEVERITY_LEVEL.get(alarm["severity"], 0))
        put((3, 1, 1, 4, row), "STRING", _text(alarm["severity"]))
        put((3, 1, 1, 5, row), "STRING", _text(alarm["code"]))
        put((3, 1, 1, 6, row), "STRING", _text(alarm["message"]))
        put((3, 1, 1, 7, row), "INTEGER", alarm["timestamp"])
        put((3, 1, 1, 8, row), "STRING", _text(alarm["element"]))

    return sorted(values), values


class Mib:
    """Snapshot of the served OIDs, swapped in as a whole on each refresh."""

    def __init__(self, client, lookback_hours):
        self.client = client
        self.lookback_hours = lookback_hours
        self.lock = threading.Lock()
        self.keys = []
        self.values = {}
        # Last successfully fetched data, reused when a refresh fails.
        self.elements = []
        self.alarms = []

    def refresh(self):
        try:
            elements = self.client.elements()
            names = {e["id"]: e["name"] for e in elements}
            alarms = self.client.alarms(names, self.lookback_hours)
            self.elements, self.alarms = elements, alarms
            api_ok = 1
            log.info("refreshed: %d elements, %d alarms", len(elements), len(alarms))
        except PrismaError as exc:
            api_ok = 0
            log.error("refresh failed, serving last good data: %s", exc)

        keys, values = build_snapshot(self.elements, self.alarms, api_ok)
        with self.lock:
            self.keys, self.values = keys, values

    def get(self, oid):
        with self.lock:
            return self.values.get(oid)

    def get_next(self, oid):
        """Return (oid, (type, value)) for the first served OID after `oid`, or None."""
        with self.lock:
            index = bisect.bisect_right(self.keys, oid)
            if index == len(self.keys):
                return None
            key = self.keys[index]
            return key, self.values[key]


def _refresh_forever(mib, interval):
    while True:
        time.sleep(interval)
        mib.refresh()


def main():
    logging.basicConfig(
        level=os.environ.get("PRISMA_LOG_LEVEL", "INFO"),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    base_url = os.environ.get("PRISMA_API_BASE")
    community = os.environ.get("PRISMA_SNMP_COMMUNITY")
    if not base_url:
        sys.exit("PRISMA_API_BASE is not set (e.g. https://api.<region>.cloudgenix.com:443)")
    if not community:
        sys.exit("PRISMA_SNMP_COMMUNITY is not set")

    client = PrismaClient(
        base_url=base_url,
        token=os.environ.get("PRISMA_AUTH_TOKEN"),
        email=os.environ.get("PRISMA_EMAIL"),
        password=os.environ.get("PRISMA_PASSWORD"),
    )
    mib = Mib(client, lookback_hours=int(os.environ.get("PRISMA_LOOKBACK_HOURS", "24")))
    mib.refresh()

    interval = int(os.environ.get("PRISMA_CACHE_TTL", "60"))
    threading.Thread(target=_refresh_forever, args=(mib, interval), daemon=True).start()

    host = os.environ.get("PRISMA_SNMP_BIND", "0.0.0.0")
    port = int(os.environ.get("PRISMA_SNMP_PORT", "161"))
    serve(SnmpV2cAgent(mib, community), host, port)


if __name__ == "__main__":
    main()
