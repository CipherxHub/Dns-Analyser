import random

import pytest
from conftest import CLIENT, CLIENT6, SERVER, frame, query, response
from scapy.all import (
    DNS,
    DNSQR,
    DNSRR,
    DNSRRMX,
    DNSRRSRV,
    ICMP,
    IP,
    UDP,
    Dot1Q,
    Ether,
    PcapNgWriter,
    Raw,
)

from dnsanalyser import wire
from dnsanalyser.capture import PcapSource


def read(path):
    return list(PcapSource(path))


def test_query_fields_and_packet_time(pcap):
    [m] = read(pcap([query("www.example.com", "AAAA", id=77, time=1_600_000_000.25)]))
    assert (m.name, m.qtype, m.id, m.response) == ("www.example.com", "AAAA", 77, False)
    assert (m.src, m.dst, m.sport, m.dport, m.protocol) == (CLIENT, SERVER, 40000, 53, "UDP")
    assert m.timestamp == pytest.approx(1_600_000_000.25, abs=1e-5)


def test_agrees_with_scapy_on_header_fields(pcap):
    packets = [response(rcode=rcode, id=rcode + 1) for rcode in range(16)]
    packets += [frame(DNS(opcode=op, aa=1, tc=1, qd=[DNSQR(qname="a.example")])) for op in range(16)]
    messages = read(pcap(packets))
    assert len(messages) == 32
    for packet, m in zip(packets, messages):
        dns = DNS(bytes(packet[DNS]))
        assert (m.id, m.response, m.aa, m.tc, m.rd, m.ra) == (
            dns.id, bool(dns.qr), bool(dns.aa), bool(dns.tc), bool(dns.rd), bool(dns.ra))
        assert (m.qdcount, m.ancount, m.nscount, m.arcount) == (
            dns.qdcount, dns.ancount, dns.nscount, dns.arcount)
        assert m.rcode == wire.RCODES.get(dns.rcode, f"RCODE{dns.rcode}")
        assert m.opcode == wire.OPCODES.get(dns.opcode, f"OPCODE{dns.opcode}")


def test_response_code_names():
    assert [wire.RCODES[i] for i in range(6)] == [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"]


def test_answer_records(pcap):
    records = [
        (DNSRR(rrname="a.example", type="A", ttl=60, rdata="198.51.100.7"), "A", "198.51.100.7"),
        (DNSRR(rrname="a.example", type="AAAA", rdata="2001:db8::1"), "AAAA", "2001:db8::1"),
        (DNSRR(rrname="a.example", type="CNAME", rdata="b.example"), "CNAME", "b.example"),
        (DNSRR(rrname="a.example", type="TXT", rdata=[b'say "hi"', b"two"]), "TXT",
         '"say \\"hi\\"" "two"'),
        (DNSRRMX(rrname="a.example", preference=10, exchange="mx.example"), "MX", "10 mx.example"),
        (DNSRRSRV(rrname="a.example", priority=1, weight=2, port=443, target="s.example"),
         "SRV", "1 2 443 s.example"),
    ]
    for record, type_, data in records:
        [m] = read(pcap([response("a.example", type_, an=record)]))
        assert [(a["name"], a["type"], a["data"]) for a in m.answers] == [("a.example", type_, data)]
        assert not m.incomplete
    [m] = read(pcap([response("a.example", an=records[0][0])]))
    assert m.answers[0]["ttl"] == 60


def test_compressed_names():
    data = (b"\0\1\x81\x80\0\1\0\1\0\0\0\0" b"\3www\7example\0\0\1\0\1"
            b"\xc0\x0c\0\5\0\1\0\0\0\x05\0\x06\3cdn\xc0\x10")
    m = wire.parse_dns(data)
    assert m.answers == [{"name": "www.example", "type": "CNAME", "ttl": 5, "data": "cdn.example"}]


@pytest.mark.parametrize("name", [
    b"\xc0\x0c",              # points at itself
    b"\1a\xc0\x0c",           # points back to its own start
    b"\xc0\xff",              # points past the end
    b"\x80abc\0",             # reserved label type
    b"\x3fabc",               # label longer than the message
    (b"\x3f" + b"a" * 63) * 5 + b"\0",  # longer than a name may be
])
def test_bad_names_are_refused(name):
    with pytest.raises(wire.DnsError):
        wire.parse_dns(b"\0\1\1\0\0\1\0\0\0\0\0\0" + name + b"\0\1\0\1")


def test_cut_short_answers_keep_the_question():
    whole = bytes(response(an=DNSRR(rrname="www.example.com", rdata="198.51.100.7"))[DNS])
    m = wire.parse_dns(whole[:-2])
    assert m.name == "www.example.com" and m.answers == [] and m.incomplete


def test_odd_bytes_in_names_are_escaped(pcap):
    [m] = read(pcap([frame(b"\0\1\1\0\0\1\0\0\0\0\0\0" b"\6\xff\x1b[ .x\7example\0\0\1\0\1")]))
    assert m.name == "\\255\\027[\\032\\.x.example"
    assert len(m.labels) == 2


def test_root_and_missing_question(pcap):
    root, empty = read(pcap([query("."), frame(DNS(qd=[]))]))
    assert root.name == "."
    assert empty.name == "Unknown"


def test_ipv6_vlan_and_ethernet_padding(pcap):
    link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    vlan = link / Dot1Q(vlan=5) / query("v.example")[IP]
    padded = Ether(bytes(query("p.example")) + b"\0" * 20)
    names = [m.name for m in read(pcap([query("six.example", v6=True), vlan, padded]))]
    assert names == ["six.example", "v.example", "p.example"]
    assert read(pcap([query(v6=True)]))[0].src == CLIENT6


def test_other_traffic_is_ignored(pcap):
    base = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=CLIENT, dst=SERVER)
    source = PcapSource(pcap([base / ICMP(), base / UDP(sport=5000, dport=5001) / Raw(b"x" * 20),
                              frame(b"not dns"), query()]))
    assert [m.name for m in source] == ["www.example.com"]
    assert (source.frames, source.malformed) == (4, 1)


def test_raw_ip_and_pcapng(pcap, tmp_path):
    assert read(pcap([query()[IP]]))[0].name == "www.example.com"
    path = tmp_path / "test.pcapng"
    writer = PcapNgWriter(str(path))
    writer.write(query("ng.example", time=1_600_000_000.5))
    writer.close()
    [m] = read(path)
    assert m.name == "ng.example"
    assert m.timestamp == pytest.approx(1_600_000_000.5, abs=1e-5)


# --- TCP ---

def tcp_payload(name, id=1):
    data = bytes(DNS(id=id, rd=1, qd=[DNSQR(qname=name)]))
    return len(data).to_bytes(2, "big") + data


def names_from(pcap, *segments):
    """segments are (sequence number, bytes)."""
    return [m.name for m in read(pcap([frame(data, tcp_seq=seq) for seq, data in segments]))]


def test_tcp_message_split_and_joined(pcap):
    data = tcp_payload("one.example") + tcp_payload("two.example")
    assert names_from(pcap, (100, data)) == ["one.example", "two.example"]
    assert names_from(pcap, (100, data[:1]), (101, data[1:20]), (120, data[20:])) == [
        "one.example", "two.example"]


def test_tcp_repeats_wraparound_and_gaps(pcap):
    one, two = tcp_payload("one.example"), tcp_payload("two.example")
    assert names_from(pcap, (100, one), (100, one)) == ["one.example"]
    start = 2**32 - 5
    assert names_from(pcap, (start, one[:5]), (0, one[5:])) == ["one.example"]
    # The end of the first message is missing: skip it, then carry on.
    assert names_from(pcap, (100, one[:9]), (500, two)) == ["two.example"]


def test_tcp_protocol_is_reported(pcap):
    [m] = read(pcap([frame(tcp_payload("one.example"), tcp_seq=1)]))
    assert (m.protocol, m.dport) == ("TCP", 53)


def test_damaged_input_never_crashes():
    rng = random.Random(1)
    good = bytes(response(an=DNSRR(rrname="www.example.com", type="TXT", rdata=b"abc")))
    six = bytes(query(v6=True))
    for _ in range(4000):
        data = bytearray(rng.choice((good, six)))
        for _ in range(rng.randrange(1, 6)):
            data[rng.randrange(12, len(data))] = rng.randrange(256)
        segment = wire.decode_frame(1, bytes(data[:rng.randrange(14, len(data) + 1)]))
        for payload in ([segment.payload] if segment else []) + [bytes(data[42:])]:
            try:
                wire.parse_dns(payload)
            except wire.DnsError:
                pass
