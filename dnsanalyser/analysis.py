"""Turn DNS messages into output records, statistics and findings."""

import statistics
from array import array
from collections import Counter
from datetime import datetime, timedelta, timezone

from .detect import REMARKS, Detector

ANSWER_TIMEOUT = 30.0  # seconds after which a query counts as unanswered
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
PURGE_AT = 5000  # open questions to hold before dropping expired ones
TOP = 10


class Analyser:
    """Works through messages once, keeping totals rather than messages.

    Memory grows with the number of different names, not with the number of
    packets.
    """

    def __init__(self, ignore=()):
        self.detector = Detector(ignore)
        self.queries = self.responses = self._asked = 0
        self.names = Counter()
        self.clients = Counter()
        self.query_types = Counter()
        self.response_codes = Counter()
        self.protocols = Counter()
        self.first = self.last = None
        self._times = array("d")
        self._pending = {}  # question -> time it was asked
        self._purge_at = PURGE_AT

    @property
    def messages(self):
        return self.queries + self.responses

    def records(self, messages):
        """Yield one output record per message."""
        for message in messages:
            yield self.add(message)

    def add(self, m):
        # Some resolvers mix upper and lower case on purpose (0x20 encoding).
        labels = tuple(label.lower() for label in m.labels)
        entropy, indicators = self.detector.score(labels)
        client = m.dst if m.response else m.src
        elapsed = self._track(m, labels, client)

        self.protocols[m.protocol] += 1
        if m.timestamp:
            self.first = m.timestamp if self.first is None else min(self.first, m.timestamp)
            self.last = m.timestamp if self.last is None else max(self.last, m.timestamp)
        if m.response:
            self.responses += 1
            self.response_codes[m.rcode] += 1
            if m.rcode == "NXDOMAIN":
                self.detector.add_nxdomain(client, labels, m.timestamp)
        else:
            self.queries += 1
        # A response whose query was not captured still tells us of a lookup.
        if not m.response or elapsed is None:
            self.names[".".join(labels) or m.name] += 1
            self.clients[client] += 1
            self.query_types[m.qtype or "none"] += 1
            self.detector.add_lookup(labels, m.qtype, indicators)

        return {
            "timestamp": _iso(m.timestamp),
            "protocol": m.protocol,
            "source_ip": m.src,
            "source_port": m.sport,
            "destination_ip": m.dst,
            "destination_port": m.dport,
            "id": m.id,
            "query": m.name,
            "query_type": m.qtype,
            "entropy": entropy,
            "qdcount": m.qdcount,
            "ancount": m.ancount,
            "nscount": m.nscount,
            "arcount": m.arcount,
            "flags": {
                "qr": "RESPONSE" if m.response else "QUERY",
                "opcode": m.opcode,
                "aa": "TRUE" if m.aa else "FALSE",
                "tc": "TRUE" if m.tc else "FALSE",
                "rd": "TRUE" if m.rd else "FALSE",
                "ra": "TRUE" if m.ra else "FALSE",
                "rcode": m.rcode,
            },
            "answers": m.answers,
            "answers_incomplete": m.incomplete,
            "response_ms": None if elapsed is None else round(elapsed * 1000, 3),
            "indicators": list(indicators),
            "remark": _remark(m, indicators),
        }

    def _track(self, m, labels, client):
        """Match a response to its query. Returns the seconds between them."""
        if m.response:
            key = (m.id, client, m.dport, m.src, m.protocol, labels, m.qtype)
            asked = self._pending.get(key)
            if asked is None or not 0 <= m.timestamp - asked <= ANSWER_TIMEOUT:
                return None
            del self._pending[key]
            self._times.append(m.timestamp - asked)
            return m.timestamp - asked
        key = (m.id, client, m.sport, m.dst, m.protocol, labels, m.qtype)
        asked = self._pending.get(key)
        if asked is None or m.timestamp - asked > ANSWER_TIMEOUT:
            self._pending[key] = m.timestamp  # a repeat keeps the first time
            self._asked += 1
        if len(self._pending) >= self._purge_at:
            oldest = m.timestamp - ANSWER_TIMEOUT
            self._pending = {k: t for k, t in self._pending.items() if t >= oldest}
            self._purge_at = max(PURGE_AT, 2 * len(self._pending))
        return None

    def summary(self):
        times = sorted(self._times)
        return {
            "first_packet": _iso(self.first),
            "last_packet": _iso(self.last),
            "messages": self.messages,
            "queries": self.queries,
            "responses": self.responses,
            "queries_without_response": self._asked - len(times),
            "different_names": len(self.names),
            "protocols": dict(self.protocols.most_common()),
            "response_codes": dict(self.response_codes.most_common()),
            "query_types": dict(self.query_types.most_common()),
            "top_domains": dict(self.names.most_common(TOP)),
            "top_clients": dict(self.clients.most_common(TOP)),
            "response_time_ms": {
                "count": len(times),
                "min": _ms(times[0]),
                "median": _ms(statistics.median(times)),
                "p95": _ms(times[int(0.95 * (len(times) - 1))]),
                "max": _ms(times[-1]),
            } if times else None,
            "findings": self.detector.findings(),
        }


def _ms(seconds):
    return round(seconds * 1000, 3)


def _iso(timestamp):
    if not timestamp:
        return None
    # datetime.fromtimestamp() fails on Windows for times far in the future,
    # which a damaged capture can contain.
    return (EPOCH + timedelta(seconds=timestamp)).isoformat(timespec="milliseconds")


def _remark(m, indicators):
    remarks = [REMARKS[indicator] for indicator in indicators]
    if m.response and m.rcode == "REFUSED":
        remarks.append("DNS query refused by the server")
    elif m.response and m.rcode == "NXDOMAIN":
        remarks.append("Name does not exist")
    elif m.response and m.rcode != "NOERROR":
        remarks.append("Unsuccessful DNS response - Possible misconfiguration or attack")
    if remarks:
        return "; ".join(remarks)
    return "Normal response" if m.response else "Normal query"
