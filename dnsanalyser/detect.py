"""Heuristics for names and traffic that deserve a closer look.

Every limit is a constant below. They are rules of thumb: a finding is a
reason to look closer, never proof of anything.
"""

import math
from collections import Counter, deque
from functools import lru_cache

# A label looks random if it is long, evenly mixed, and also has either many
# digits or a run of consonants that is rare in real words.
RANDOM_MIN_LENGTH = 12
RANDOM_MIN_ENTROPY = 3.2
RANDOM_MIN_DIGIT_RATIO = 0.2
RANDOM_MIN_CONSONANTS = 5

LONG_LABEL = 40
LONG_NAME = 100

# Tunnelling sends data as many different, long subdomains of one domain.
TUNNEL_MIN_SUBDOMAINS = 50
TUNNEL_MIN_MEAN_LENGTH = 20

# Malware that generates domains gets many "no such name" replies.
NXDOMAIN_MIN_NAMES = 20
NXDOMAIN_WINDOW = 60.0  # seconds

# TXT and NULL records carry free-form data, so tunnels like them.
DATA_TYPES = {"TXT", "NULL"}
DATA_MIN_LOOKUPS = 20

MAX_EXAMPLES = 5

REMARKS = {
    "random_label": "High entropy domain name - Possible DGA or DNS Tunneling",
    "long_name": "Unusually long name - Possible DNS Tunneling",
}

# Second-level names that act like a TLD in domains such as example.co.uk.
_SHARED_SECOND_LEVEL = {"ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org"}


def shannon_entropy(text):
    """Bits per character: 0 for one repeated character, higher when mixed."""
    if not text:
        return 0.0
    size = len(text)
    # abs() turns the -0.0 of a single repeated character into 0.0.
    return abs(sum(n / size * math.log2(n / size) for n in Counter(text).values()))


def parent_domain(labels):
    """The registered domain, as near as we can tell without a suffix list."""
    keep = 2
    if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SHARED_SECOND_LEVEL:
        keep = 3
    return ".".join(labels[-keep:])


def looks_random(label):
    """Whether one label of a name looks machine-made."""
    if len(label) < RANDOM_MIN_LENGTH or label.startswith("xn--"):
        return False
    if shannon_entropy(label) < RANDOM_MIN_ENTROPY:
        return False
    digits = sum(c.isdigit() for c in label)
    return digits / len(label) >= RANDOM_MIN_DIGIT_RATIO or _consonant_run(label) >= RANDOM_MIN_CONSONANTS


def _consonant_run(label):
    longest = run = 0
    for c in label:
        run = run + 1 if "a" <= c <= "z" and c not in "aeiouy" else 0
        longest = max(longest, run)
    return longest


@lru_cache(maxsize=65536)
def score_name(labels):
    """Return (entropy, indicators) for the lower-case labels of a name.

    Entropy is that of the most mixed label, leaving out the top-level domain,
    so a long but ordinary name is not marked down for its length.
    """
    if not labels:
        return 0.0, ()
    scored = labels[:-1] or labels
    entropy = round(max(map(shannon_entropy, scored)), 4)
    if labels[-1] == "arpa":  # reverse lookups are all digits by design
        return entropy, ()
    indicators = []
    if any(map(looks_random, scored)):
        indicators.append("random_label")
    if max(map(len, scored)) >= LONG_LABEL or sum(map(len, labels)) + len(labels) - 1 >= LONG_NAME:
        indicators.append("long_name")
    return entropy, tuple(indicators)


class Detector:
    """Collect evidence message by message, then report findings."""

    def __init__(self, ignore=()):
        self._ignore = {domain.lower().strip(".") for domain in ignore}
        self._subdomains = {}  # parent -> set of what comes before it
        self._data_lookups = Counter()  # (parent, type)
        self._named = {}  # (indicator, parent) -> [lookups, examples]
        self._random_domains = {}  # registered domains that look random -> lookups
        self._nxdomain = {}  # client -> _Burst

    def ignored(self, labels):
        return bool(self._ignore) and any(
            ".".join(labels[i:]) in self._ignore for i in range(len(labels)))

    def score(self, labels):
        return (score_name(labels)[0], ()) if self.ignored(labels) else score_name(labels)

    def add_lookup(self, labels, qtype, indicators):
        if not labels or labels[-1] == "arpa" or self.ignored(labels):
            return
        parent = parent_domain(labels)
        name = ".".join(labels)
        subdomain = name[:-len(parent) - 1]
        if subdomain:
            self._subdomains.setdefault(parent, set()).add(subdomain)
        if qtype in DATA_TYPES:
            self._data_lookups[parent, qtype] += 1
        for indicator in indicators:
            if indicator == "random_label" and looks_random(parent.split(".")[0]):
                self._random_domains[parent] = self._random_domains.get(parent, 0) + 1
                continue
            entry = self._named.setdefault((indicator, parent), [0, []])
            entry[0] += 1
            if len(entry[1]) < MAX_EXAMPLES and name not in entry[1]:
                entry[1].append(name)

    def add_nxdomain(self, client, labels, timestamp):
        if labels and labels[-1] != "arpa" and not self.ignored(labels):
            self._nxdomain.setdefault(client, _Burst()).add(".".join(labels), timestamp)

    def findings(self):
        """Findings as dicts, patterns of behaviour before single names."""
        found = []
        for parent, subdomains in self._subdomains.items():
            if len(subdomains) < TUNNEL_MIN_SUBDOMAINS:
                continue
            mean = sum(map(len, subdomains)) / len(subdomains)
            if mean >= TUNNEL_MIN_MEAN_LENGTH:
                found.append(_finding(
                    "possible_tunnelling", parent, len(subdomains),
                    f"{len(subdomains)} different subdomains, {mean:.0f} characters long on "
                    "average. Data sent through DNS looks like this; so do some CDNs and "
                    "security products.",
                    [f"{s}.{parent}" for s in sorted(subdomains)[:MAX_EXAMPLES]]))
        for client, burst in self._nxdomain.items():
            if burst.peak >= NXDOMAIN_MIN_NAMES:
                found.append(_finding(
                    "nxdomain_burst", client, burst.peak,
                    f"Asked for {burst.peak} different names that don't exist within "
                    f"{NXDOMAIN_WINDOW:.0f} seconds. Malware that generates domain names does "
                    "this; so does a wrong DNS suffix.",
                    burst.examples))
        for (parent, qtype), count in self._data_lookups.items():
            if count >= DATA_MIN_LOOKUPS:
                found.append(_finding(
                    "data_record_volume", parent, count,
                    f"{count} {qtype} lookups. These records can carry any data; mail and "
                    "domain checks use TXT too.", []))
        if self._random_domains:
            names = sorted(self._random_domains, key=self._random_domains.get, reverse=True)
            found.append(_finding(
                "random_domains", f"{len(names)} registered domain(s)",
                sum(self._random_domains.values()),
                "The registered domain itself looks machine-made, as in malware that "
                "generates domain names.", names[:MAX_EXAMPLES]))
        for (indicator, parent), (count, examples) in self._named.items():
            if indicator == "random_label":
                found.append(_finding(
                    "random_subdomains", parent, count,
                    f"{count} lookup(s) with a random-looking subdomain. CDNs and cloud "
                    "services often use these.", examples))
            else:
                found.append(_finding(
                    "long_names", parent, count,
                    f"{count} lookup(s) of unusually long names.", examples))
        found.sort(key=lambda f: (KINDS.index(f["kind"]), -f["count"], f["subject"]))
        return found


SHORT_REMARKS = {"random_label": "Looks random", "long_name": "Long name"}

KINDS = ["possible_tunnelling", "nxdomain_burst", "data_record_volume",
         "random_domains", "random_subdomains", "long_names"]


def title(kind):
    """A finding's kind as people would write it."""
    return kind.replace("_", " ").capitalize().replace("Nxdomain", "NXDOMAIN")


def _finding(kind, subject, count, detail, examples):
    return {"kind": kind, "subject": subject, "count": count,
            "detail": detail, "examples": examples}


class _Burst:
    """The most different names seen in any NXDOMAIN_WINDOW seconds."""

    __slots__ = ("window", "names", "peak", "examples")

    def __init__(self):
        self.window, self.names, self.peak, self.examples = deque(), Counter(), 0, []

    def add(self, name, timestamp):
        self.window.append((timestamp, name))
        self.names[name] += 1
        while self.window[0][0] < timestamp - NXDOMAIN_WINDOW:
            _, old = self.window.popleft()
            self.names[old] -= 1
            if not self.names[old]:
                del self.names[old]
        if len(self.names) > self.peak:
            self.peak = len(self.names)
            if len(self.examples) < MAX_EXAMPLES:
                self.examples.append(name)
