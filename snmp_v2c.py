"""Minimal SNMPv2c responder (GET, GETNEXT, GETBULK) using only the standard library.

It answers from a `mib` object with two methods:
  get(oid)      -> (type, value) or None
  get_next(oid) -> (oid, (type, value)) or None
Types are "INTEGER", "STRING" and "Gauge32".

Only v2c with a community string is supported. SNMPv3 is not implemented.
"""
import logging
import socket
from collections import namedtuple

log = logging.getLogger("snmp")

TAG_SEQUENCE = 0x30
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_IP_ADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_COUNTER64 = 0x46
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_SET = 0xA3
PDU_GETBULK = 0xA5

ERROR_READ_ONLY = 4
SNMP_V2C = 1
MAX_RESPONSE_BYTES = 1400
MAX_REPETITIONS = 25

NULL = bytes([TAG_NULL, 0])
NO_SUCH_INSTANCE = bytes([TAG_NO_SUCH_INSTANCE, 0])
END_OF_MIB_VIEW = bytes([TAG_END_OF_MIB_VIEW, 0])

Request = namedtuple(
    "Request", "version community pdu_tag request_id error_status error_index oids"
)
Response = namedtuple("Response", "request_id error_status error_index varbinds")
VarBind = namedtuple("VarBind", "oid tag value")


class BerError(ValueError):
    pass


def _length(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content):
    return bytes([tag]) + _length(len(content)) + content


def encode_int(n):
    return tlv(TAG_INTEGER, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


def encode_unsigned(tag, n):
    return tlv(tag, n.to_bytes((n.bit_length() + 8) // 8, "big"))


def encode_oid(oid):
    body = bytes([40 * oid[0] + oid[1]])
    for arc in oid[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return tlv(TAG_OID, body)


def encode_value(typ, value):
    if typ == "INTEGER":
        return encode_int(value)
    if typ == "STRING":
        return tlv(TAG_OCTET_STRING, str(value).encode())
    if typ == "Gauge32":
        return encode_unsigned(TAG_GAUGE32, value)
    raise ValueError(f"unsupported type {typ}")


def read_tlv(data, pos):
    """Return (tag, content, next_position) for the element starting at pos."""
    if pos + 2 > len(data):
        raise BerError("truncated element")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise BerError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    end = pos + length
    if end > len(data):
        raise BerError("element runs past end of packet")
    return tag, data[pos:end], end


def decode_oid(content):
    if not content:
        raise BerError("empty OID")
    first = content[0]
    head = min(first // 40, 2)
    arcs = [head, first - 40 * head]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return tuple(arcs)


def _expect(data, pos, tag):
    found, content, pos = read_tlv(data, pos)
    if found != tag:
        raise BerError(f"expected tag {tag:#x}, got {found:#x}")
    return content, pos


def parse_request(packet):
    body, _ = _expect(packet, 0, TAG_SEQUENCE)
    version_raw, pos = _expect(body, 0, TAG_INTEGER)
    community, pos = _expect(body, pos, TAG_OCTET_STRING)
    pdu_tag, pdu, pos = read_tlv(body, pos)
    if pdu_tag not in (PDU_GET, PDU_GETNEXT, PDU_GETBULK, PDU_SET):
        raise BerError(f"unsupported PDU {pdu_tag:#x}")

    request_id, p = _expect(pdu, 0, TAG_INTEGER)
    error_status, p = _expect(pdu, p, TAG_INTEGER)
    error_index, p = _expect(pdu, p, TAG_INTEGER)
    varbind_list, _ = _expect(pdu, p, TAG_SEQUENCE)

    oids = []
    q = 0
    while q < len(varbind_list):
        varbind, q = _expect(varbind_list, q, TAG_SEQUENCE)
        oid_content, _ = _expect(varbind, 0, TAG_OID)
        oids.append(decode_oid(oid_content))

    return Request(
        version=int.from_bytes(version_raw, "big", signed=True),
        community=community.decode(errors="replace"),
        pdu_tag=pdu_tag,
        request_id=int.from_bytes(request_id, "big", signed=True),
        error_status=int.from_bytes(error_status, "big", signed=True),
        error_index=int.from_bytes(error_index, "big", signed=True),
        oids=oids,
    )


def build_response(request, varbinds, error_status=0, error_index=0):
    """varbinds is a list of (oid tuple, already-encoded value bytes)."""
    encoded = b"".join(tlv(TAG_SEQUENCE, encode_oid(oid) + value) for oid, value in varbinds)
    pdu = tlv(
        PDU_RESPONSE,
        encode_int(request.request_id)
        + encode_int(error_status)
        + encode_int(error_index)
        + tlv(TAG_SEQUENCE, encoded),
    )
    return tlv(
        TAG_SEQUENCE,
        encode_int(request.version) + tlv(TAG_OCTET_STRING, request.community.encode()) + pdu,
    )


class SnmpV2cAgent:
    def __init__(self, mib, community):
        self.mib = mib
        self.community = community

    def handle(self, packet):
        """Return the response packet for a request, or None to drop it silently."""
        try:
            request = parse_request(packet)
        except (BerError, ValueError, IndexError):
            log.debug("dropped malformed packet")
            return None

        if request.version != SNMP_V2C or request.community != self.community:
            log.debug("dropped request with bad version or community")
            return None

        if request.pdu_tag == PDU_GET:
            varbinds = [self._get(oid) for oid in request.oids]
        elif request.pdu_tag == PDU_GETNEXT:
            varbinds = [self._next(oid) for oid in request.oids]
        elif request.pdu_tag == PDU_GETBULK:
            varbinds = self._bulk(request.oids, request.error_status, request.error_index)
        else:  # SET is never allowed.
            varbinds = [(oid, NULL) for oid in request.oids]
            return build_response(request, varbinds, ERROR_READ_ONLY, 1)

        return _fit(request, varbinds)

    def _get(self, oid):
        entry = self.mib.get(oid)
        if entry is None:
            return oid, NO_SUCH_INSTANCE
        return oid, encode_value(*entry)

    def _next(self, oid):
        hit = self.mib.get_next(oid)
        if hit is None:
            return oid, END_OF_MIB_VIEW
        return hit[0], encode_value(*hit[1])

    def _bulk(self, oids, non_repeaters, max_repetitions):
        non_repeaters = max(0, min(non_repeaters, len(oids)))
        max_repetitions = max(0, min(max_repetitions, MAX_REPETITIONS))
        results = [self._next(oid) for oid in oids[:non_repeaters]]

        repeaters = list(oids[non_repeaters:])
        for _ in range(max_repetitions):
            if not repeaters:
                break
            still_walking = []
            for oid in repeaters:
                result = self._next(oid)
                results.append(result)
                if result[1] != END_OF_MIB_VIEW:
                    still_walking.append(result[0])
            repeaters = still_walking
        return results


def _fit(request, varbinds):
    """Drop trailing varbinds until the response fits in one UDP datagram."""
    response = build_response(request, varbinds)
    while len(response) > MAX_RESPONSE_BYTES and len(varbinds) > 1:
        varbinds = varbinds[:-1]
        response = build_response(request, varbinds)
    return response


def build_request(pdu_tag, oids, request_id, community, non_repeaters=0, max_reps=0):
    varbinds = b"".join(tlv(TAG_SEQUENCE, encode_oid(oid) + NULL) for oid in oids)
    pdu = tlv(
        pdu_tag,
        encode_int(request_id)
        + encode_int(non_repeaters)
        + encode_int(max_reps)
        + tlv(TAG_SEQUENCE, varbinds),
    )
    return tlv(
        TAG_SEQUENCE,
        encode_int(SNMP_V2C) + tlv(TAG_OCTET_STRING, community.encode()) + pdu,
    )


def decode_value(tag, content):
    """Python value for a varbind. Exceptions (noSuchObject etc.) decode to None."""
    if tag == TAG_INTEGER:
        return int.from_bytes(content, "big", signed=True)
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return int.from_bytes(content, "big")
    if tag == TAG_OCTET_STRING:
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.hex(":")
    if tag == TAG_OID:
        return decode_oid(content)
    if tag == TAG_IP_ADDRESS:
        return ".".join(str(b) for b in content)
    return None


def parse_response(packet):
    """Decode a response PDU. Raises BerError for anything that isn't one."""
    _, body, _ = read_tlv(packet, 0)
    _, _, pos = read_tlv(body, 0)  # version
    _, _, pos = read_tlv(body, pos)  # community
    pdu_tag, pdu, _ = read_tlv(body, pos)
    if pdu_tag != PDU_RESPONSE:
        raise BerError(f"expected response PDU, got {pdu_tag:#x}")

    _, request_id, p = read_tlv(pdu, 0)
    _, error_status, p = read_tlv(pdu, p)
    _, error_index, p = read_tlv(pdu, p)
    _, varbind_list, _ = read_tlv(pdu, p)

    varbinds = []
    q = 0
    while q < len(varbind_list):
        _, varbind, q = read_tlv(varbind_list, q)
        _, oid_content, r = read_tlv(varbind, 0)
        tag, content, _ = read_tlv(varbind, r)
        varbinds.append(VarBind(decode_oid(oid_content), tag, decode_value(tag, content)))

    return Response(
        request_id=int.from_bytes(request_id, "big", signed=True),
        error_status=int.from_bytes(error_status, "big", signed=True),
        error_index=int.from_bytes(error_index, "big", signed=True),
        varbinds=varbinds,
    )


def serve(agent, host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    log.info("SNMPv2c agent listening on %s:%d", host, port)
    run_socket(agent, sock)


def run_socket(agent, sock):
    """Answer requests on an already-bound UDP socket until it is closed."""
    while True:
        try:
            packet, address = sock.recvfrom(65535)
        except OSError:
            return
        try:
            reply = agent.handle(packet)
        except Exception:  # keep the agent alive whatever a single request does
            log.exception("error handling request from %s", address)
            continue
        if reply:
            sock.sendto(reply, address)
