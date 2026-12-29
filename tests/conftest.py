"""Synthetic packets only: nothing here captures, sends or resolves anything."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, IPv6, Raw, wrpcap  # noqa: E402

CLIENT, SERVER = "192.0.2.10", "192.0.2.53"
CLIENT6, SERVER6 = "2001:db8::10", "2001:db8::53"


def frame(dns, reply=False, v6=False, sport=40000, time=1_700_000_000.0, client=None, tcp_seq=None):
    """Wrap a DNS message. Every address is given, so scapy never looks one up."""
    client = client or (CLIENT6 if v6 else CLIENT)
    server = SERVER6 if v6 else SERVER
    src, dst = (server, client) if reply else (client, server)
    ports = {"sport": 53, "dport": sport} if reply else {"sport": sport, "dport": 53}
    network = IPv6(src=src, dst=dst) if v6 else IP(src=src, dst=dst)
    transport = UDP(**ports) if tcp_seq is None else TCP(seq=tcp_seq, flags="PA", **ports)
    payload = Raw(dns) if isinstance(dns, bytes) else dns
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / network / transport / payload
    packet.time = time
    return packet


def query(name="www.example.com", qtype="A", id=1, **options):
    return frame(DNS(id=id, rd=1, qd=[DNSQR(qname=name, qtype=qtype)]), **options)


def response(name="www.example.com", qtype="A", id=1, rcode=0, an=None, **options):
    dns = DNS(id=id, qr=1, rd=1, ra=1, rcode=rcode, qd=[DNSQR(qname=name, qtype=qtype)],
              an=[an] if an else [])
    return frame(dns, reply=True, **options)


@pytest.fixture
def pcap(tmp_path):
    def write(packets, name="test.pcap"):
        path = tmp_path / name
        wrpcap(str(path), packets)
        return path
    return write
