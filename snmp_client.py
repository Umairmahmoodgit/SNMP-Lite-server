"""SNMPv2c manager side: GET and GETBULK-based table walks over UDP."""
import random
import socket

from snmp_v2c import PDU_GET, PDU_GETBULK, BerError, build_request, parse_response

END_OF_TABLE_TAGS = (0x80, 0x81, 0x82)  # noSuchObject, noSuchInstance, endOfMibView
MAX_WALK_REPETITIONS = 25


class SnmpError(Exception):
    pass


class SnmpTimeout(SnmpError):
    pass


class SnmpClient:
    def __init__(self, host, community="public", port=161, timeout=2.0, retries=1):
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = retries

    def get(self, oids):
        """Return {oid: value} for scalar OIDs. Missing instances map to None."""
        response = self._exchange(PDU_GET, list(oids))
        return {vb.oid: vb.value for vb in response.varbinds}

    def walk(self, base):
        """Return [(oid, value)] for every OID under `base`, in order."""
        base = tuple(base)
        results = []
        current = base
        while True:
            response = self._exchange(PDU_GETBULK, [current], 0, MAX_WALK_REPETITIONS)
            if not response.varbinds:
                return results
            for varbind in response.varbinds:
                if varbind.tag in END_OF_TABLE_TAGS or varbind.oid[: len(base)] != base:
                    return results
                if varbind.oid <= current:
                    # A misbehaving agent that doesn't advance would loop forever.
                    raise SnmpError(f"agent returned non-increasing OID {varbind.oid}")
                results.append((varbind.oid, varbind.value))
                current = varbind.oid

    def _exchange(self, pdu_tag, oids, non_repeaters=0, max_reps=0):
        request_id = random.randint(1, 0x7FFFFFFF)
        packet = build_request(pdu_tag, oids, request_id, self.community, non_repeaters, max_reps)
        response = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                for _ in range(self.retries + 1):
                    sock.sendto(packet, (self.host, self.port))
                    response = self._wait_for(sock, request_id)
                    if response is not None:
                        break
        except OSError as exc:
            raise SnmpError(f"{self.host}:{self.port}: {exc}") from exc

        if response is None:
            raise SnmpTimeout(f"no response from {self.host}:{self.port}")
        if response.error_status:
            raise SnmpError(
                f"{self.host}:{self.port} error-status {response.error_status} "
                f"at varbind {response.error_index}"
            )
        return response

    @staticmethod
    def _wait_for(sock, request_id):
        """Return the response with our request id, or None on timeout."""
        try:
            while True:
                data, _ = sock.recvfrom(65535)
                try:
                    response = parse_response(data)
                except (BerError, ValueError, IndexError):
                    continue
                if response.request_id == request_id:
                    return response
        except socket.timeout:
            return None
