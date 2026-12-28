"""Decode captured frames into DNS messages.

This reads the bytes directly instead of building a scapy packet for every
frame, which is where most of the time used to go. Everything here treats the
input as untrusted: bad data raises DnsError or returns None, never loops.
"""

import socket
import struct
from dataclasses import dataclass, field

DNS_PORT = 53

QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 13: "HINFO",
    15: "MX", 16: "TXT", 28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR",
    39: "DNAME", 41: "OPT", 43: "DS", 44: "SSHFP", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 50: "NSEC3", 52: "TLSA", 64: "SVCB", 65: "HTTPS",
    99: "SPF", 249: "TKEY", 250: "TSIG", 251: "IXFR", 252: "AXFR", 255: "ANY",
    256: "URI", 257: "CAA",
}
OPCODES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE", 6: "DSO"}
RCODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
    5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH",
    10: "NOTZONE", 11: "DSOTYPENI",
}

# Link types from https://www.tcpdump.org/linktypes.html
_ETHERNET = 1
_RAW_IP = {12, 14, 101, 228, 229}
_LOOPBACK = {0, 108}
_LINUX_SLL = 113
_LINUX_SLL2 = 276
LINK_TYPES = {_ETHERNET, _LINUX_SLL, _LINUX_SLL2} | _RAW_IP | _LOOPBACK

_HEADER = struct.Struct("!6H")
_RECORD = struct.Struct("!HHIH")
_PORTS = struct.Struct("!HH")
_TYPE_CLASS = struct.Struct("!HH")


class DnsError(ValueError):
    """The bytes are not a DNS message we can read."""


@dataclass(slots=True)
class Segment:
    """The transport payload of one frame."""

    protocol: str
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    seq: int = 0
    syn: bool = False


@dataclass(slots=True)
class DnsMessage:
    id: int
    response: bool
    opcode: str
    aa: bool
    tc: bool
    rd: bool
    ra: bool
    rcode: str
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
    name: str = "Unknown"
    labels: tuple = ()
    qtype: str = ""
    answers: list = field(default_factory=list)
    incomplete: bool = False
    timestamp: float = 0.0
    protocol: str = "UDP"
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0


# --- Link, network and transport layers ------------------------------------

def decode_frame(linktype, data):
    """Return the Segment if this frame is to or from port 53, else None."""
    try:
        ip = _strip_link_layer(linktype, data)
        return _decode_ip(ip) if ip else None
    except (struct.error, IndexError, ValueError):
        return None


def _strip_link_layer(linktype, data):
    if linktype == _ETHERNET:
        offset = 12
        while data[offset:offset + 2] in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
            offset += 4  # VLAN tag
        return data[offset + 2:] if data[offset:offset + 2] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype in _RAW_IP:
        return data
    if linktype in _LOOPBACK:
        return data[4:]
    if linktype == _LINUX_SLL:
        return data[16:] if data[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype == _LINUX_SLL2:
        return data[20:] if data[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    return None


def _decode_ip(data):
    version = data[0] >> 4
    if version == 4:
        header = (data[0] & 15) * 4
        if header < 20 or int.from_bytes(data[6:8], "big") & 0x1FFF:
            return None  # bad header, or a later fragment with no ports in it
        # A total length of 0 means the network card split the packet later.
        total = int.from_bytes(data[2:4], "big") or len(data)
        return _decode_transport(data[9], data[header:total], socket.AF_INET,
                                 data[12:16], data[16:20])
    if version == 6:
        length = int.from_bytes(data[4:6], "big")
        end = 40 + length if length else len(data)
        next_header, offset = data[6], 40
        while next_header in (0, 43, 44, 51, 60):
            if next_header == 44:
                if int.from_bytes(data[offset + 2:offset + 4], "big") & 0xFFF8:
                    return None
                size = 8
            elif next_header == 51:
                size = (data[offset + 1] + 2) * 4
            else:
                size = (data[offset + 1] + 1) * 8
            next_header = data[offset]
            offset += size
        return _decode_transport(next_header, data[offset:end], socket.AF_INET6,
                                 data[8:24], data[24:40])
    return None


def _decode_transport(protocol, data, family, src, dst):
    if protocol not in (6, 17):
        return None
    sport, dport = _PORTS.unpack_from(data)
    if sport != DNS_PORT and dport != DNS_PORT:
        return None
    src, dst = socket.inet_ntop(family, src), socket.inet_ntop(family, dst)
    if protocol == 17:
        length = int.from_bytes(data[4:6], "big")
        return Segment("UDP", src, dst, sport, dport, data[8:length or len(data)])
    header = (data[12] >> 4) * 4
    if header < 20:
        return None
    return Segment("TCP", src, dst, sport, dport, data[header:],
                   seq=int.from_bytes(data[4:8], "big"), syn=bool(data[13] & 2))


# --- DNS messages -----------------------------------------------------------

def parse_dns(data):
    """Parse the header, first question and answers of a DNS message.

    Raises DnsError if the header or question can't be read. If only the
    answers are damaged, the message comes back marked incomplete.
    """
    if len(data) < 12:
        raise DnsError("shorter than a DNS header")
    id_, flags, qd, an, ns, ar = _HEADER.unpack_from(data)
    message = DnsMessage(
        id=id_, response=bool(flags & 0x8000),
        opcode=_known(OPCODES, flags >> 11 & 15, "OPCODE"),
        aa=bool(flags & 0x400), tc=bool(flags & 0x200),
        rd=bool(flags & 0x100), ra=bool(flags & 0x80),
        rcode=_known(RCODES, flags & 15, "RCODE"),
        qdcount=qd, ancount=an, nscount=ns, arcount=ar)

    offset = 12
    for index in range(qd):
        labels, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            raise DnsError("question is cut short")
        if index == 0:
            message.labels = labels
            message.name = _join(labels)
            message.qtype = _known(QTYPES, _TYPE_CLASS.unpack_from(data, offset)[0], "TYPE")
        offset += 4

    try:
        for _ in range(an):
            labels, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                raise DnsError("record is cut short")
            type_, _class, ttl, length = _RECORD.unpack_from(data, offset)
            offset += 10
            if offset + length > len(data):
                raise DnsError("record is cut short")
            message.answers.append({
                "name": _join(labels),
                "type": _known(QTYPES, type_, "TYPE"),
                "ttl": ttl,
                "data": _read_rdata(data, type_, offset, length),
            })
            offset += length
    except DnsError:
        message.incomplete = True
    return message


def _known(table, value, prefix):
    return table.get(value) or f"{prefix}{value}"


def _read_name(data, offset):
    """Read a possibly compressed name. Returns (labels, offset after it)."""
    labels, total, end = [], 0, None
    limit = offset  # each pointer must go further back, so this always ends
    size = len(data)
    while True:
        if offset >= size:
            raise DnsError("name runs past the end")
        length = data[offset]
        if length == 0:
            return tuple(labels), (end if end is not None else offset + 1)
        if length >= 0xC0:
            if offset + 1 >= size:
                raise DnsError("name runs past the end")
            target = (length & 0x3F) << 8 | data[offset + 1]
            if target >= limit:
                raise DnsError("bad name pointer")
            if end is None:
                end = offset + 2
            offset = limit = target
            continue
        if length > 63:
            raise DnsError("bad label length")
        total += length + 1
        if total > 254:
            raise DnsError("name is too long")
        if offset + 1 + length > size:
            raise DnsError("name runs past the end")
        labels.append(_text(data[offset + 1:offset + 1 + length], b".\\"))
        offset += 1 + length


def _join(labels):
    return ".".join(labels) or "."


def _text(raw, special=b"\\", lowest=33):
    """Bytes to printable ASCII, using the \\DDD escapes DNS tools use.

    Names come from whoever sent the packet, so nothing that could upset a
    terminal, a spreadsheet or a report is passed through as is.
    """
    if raw.isalnum() and raw.isascii():
        return raw.decode("ascii")
    return "".join(
        "\\" + chr(b) if b in special else chr(b) if lowest <= b < 127 else f"\\{b:03d}"
        for b in raw)


def _read_rdata(data, type_, offset, length):
    raw = data[offset:offset + length]
    if type_ == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if type_ == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if type_ in (2, 5, 12, 39):
        return _join(_read_name(data, offset)[0])
    if type_ == 15 and length >= 3:
        return f"{int.from_bytes(raw[:2], 'big')} {_join(_read_name(data, offset + 2)[0])}"
    if type_ == 33 and length >= 7:
        priority, weight, port = struct.unpack_from("!3H", raw)
        return f"{priority} {weight} {port} {_join(_read_name(data, offset + 6)[0])}"
    if type_ == 6:
        primary, after = _read_name(data, offset)
        contact, after = _read_name(data, after)
        return f"{_join(primary)} {_join(contact)}"
    if type_ in (16, 99):
        parts, i = [], 0
        while i < length:
            parts.append(_text(raw[i + 1:i + 1 + raw[i]], b'"\\', lowest=32))
            i += 1 + raw[i]
        return " ".join(f'"{part}"' for part in parts)
    shown = raw[:64].hex() + ("..." if length > 64 else "")
    return f"\\# {length} {shown}".rstrip()  # the RFC 3597 form for other types


# --- DNS over TCP -----------------------------------------------------------

class TcpStreams:
    """Put DNS messages sent over TCP back together.

    Each message has a two-byte length in front and may span segments.
    Repeated data is dropped. If a segment is missing or out of order, the
    message it belongs to is lost and reading restarts at the next segment.
    """

    MAX_STREAMS = 4096

    def __init__(self):
        self._streams = {}  # (src, sport, dst, dport) -> [next sequence, bytes]

    def feed(self, segment):
        """Return the DNS payloads completed by this segment."""
        key = (segment.src, segment.sport, segment.dst, segment.dport)
        if segment.syn:
            self._streams.pop(key, None)
            return []
        data, seq = segment.payload, segment.seq
        if not data:
            return []
        buffer = b""
        state = self._streams.pop(key, None)
        if state:
            overlap = (state[0] - seq) & 0xFFFFFFFF
            if overlap < 0x80000000:
                if overlap >= len(data):
                    self._streams[key] = state
                    return []  # already seen
                data = data[overlap:]
                seq += overlap
                buffer = state[1]
        next_seq = (seq + len(data)) & 0xFFFFFFFF
        buffer += data

        messages = []
        while len(buffer) >= 2:
            length = int.from_bytes(buffer[:2], "big")
            if length < 12:
                buffer = b""  # not a DNS message, so we lost our place
                break
            if len(buffer) < 2 + length:
                break
            messages.append(buffer[2:2 + length])
            buffer = buffer[2 + length:]
        if len(self._streams) >= self.MAX_STREAMS:
            del self._streams[next(iter(self._streams))]
        self._streams[key] = [next_seq, buffer]
        return messages
