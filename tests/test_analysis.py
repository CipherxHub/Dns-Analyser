import random
import string

import pytest
from conftest import CLIENT, query, response

from dnsanalyser import detect
from dnsanalyser.analysis import Analyser, _iso
from dnsanalyser.capture import LAST_TIME, PcapSource


def analyse(path, **options):
    analyser = Analyser(**options)
    records = list(analyser.records(PcapSource(path)))
    return records, analyser.summary()


def kinds(summary):
    return {f["kind"]: f for f in summary["findings"]}


def random_text(rng, size, alphabet=string.ascii_lowercase + string.digits):
    return "".join(rng.choices(alphabet, k=size))


def test_entropy():
    assert detect.shannon_entropy("") == 0
    assert str(detect.shannon_entropy("aaaa")) == "0.0"
    assert detect.shannon_entropy("abcd") == 2


@pytest.mark.parametrize("name", [
    "github.com", "login.microsoftonline.com", "safebrowsing.googleapis.com",
    "firebaseinstallations.googleapis.com", "connectivitycheck.gstatic.com",
    "4.3.2.1.in-addr.arpa", "xn--mnchen-3ya.example", "localhost",
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
])
def test_ordinary_names_are_not_flagged(name):
    assert detect.score_name(tuple(name.split(".")))[1] == ()


def test_suspicious_names_are_flagged():
    assert detect.score_name(("x7f9q2kz81mvb4tw", "example", "com"))[1] == ("random_label",)
    assert detect.score_name(("a" * 45, "example", "com"))[1] == ("long_name",)
    assert detect.score_name(("word" * 6,) * 4 + ("example",))[1] == ("long_name",)


def test_parent_domain():
    assert detect.parent_domain(("a", "b", "example", "com")) == "example.com"
    assert detect.parent_domain(("a", "example", "co", "uk")) == "example.co.uk"
    assert detect.parent_domain(("localhost",)) == "localhost"


def test_mixed_case_does_not_change_the_result(pcap):
    records, summary = analyse(pcap([query("wWw.ExAmPle.cOm"), query("www.example.com", id=2)]))
    assert records[0]["query"] == "wWw.ExAmPle.cOm"
    assert records[0]["entropy"] == records[1]["entropy"]
    assert summary["top_domains"] == {"www.example.com": 2}


def test_response_time_and_lookup_counts(pcap):
    start = 1_700_000_000.0
    records, summary = analyse(pcap([
        query("a.example", id=1, time=start),
        query("b.example", id=2, time=start),
        query("a.example", id=1, time=start + 0.01),  # sent again
        response("a.example", id=1, time=start + 0.02),
        response("b.example", id=9, time=start + 0.03),  # wrong ID
        response("c.example", id=3, rcode=2, time=start + 0.04),  # query not captured
    ]))
    assert [r["response_ms"] for r in records[:3]] == [None] * 3
    assert records[3]["response_ms"] == pytest.approx(20, abs=0.01)
    assert records[4]["response_ms"] is None
    assert summary["response_time_ms"]["count"] == 1
    assert summary["queries_without_response"] == 1
    assert (summary["queries"], summary["responses"]) == (3, 3)
    assert summary["response_codes"] == {"NOERROR": 2, "SERVFAIL": 1}
    assert summary["top_domains"]["c.example"] == 1
    assert list(summary["top_clients"]) == [CLIENT]


def test_late_and_unmatched_queries(pcap):
    start = 1_700_000_000.0
    _, summary = analyse(pcap([query(time=start), response(time=start + 31)]))
    assert summary["response_time_ms"] is None
    assert summary["queries_without_response"] == 1


def test_old_questions_are_dropped(pcap, monkeypatch):
    monkeypatch.setattr("dnsanalyser.analysis.PURGE_AT", 10)
    analyser = Analyser()
    packets = [query(f"n{i}.example", id=i, time=1_700_000_000 + i * 10) for i in range(40)]
    list(analyser.records(PcapSource(pcap(packets))))
    assert len(analyser._pending) < 10
    assert analyser.summary()["queries_without_response"] == 40


def test_times_far_in_the_future():
    assert _iso(1_700_000_000.25) == "2023-11-14T22:13:20.250+00:00"
    assert _iso(LAST_TIME - 1) == "9999-12-31T23:59:59.000+00:00"
    assert _iso(0.0) is None


def test_remarks(pcap):
    records, _ = analyse(pcap([
        query(), response(), response(rcode=3), response(rcode=5), response(rcode=2),
        response("x7f9q2kz81mvb4tw.example.com", rcode=5)]))
    assert [r["remark"] for r in records] == [
        "Normal query", "Normal response", "Name does not exist",
        "DNS query refused by the server",
        "Unsuccessful DNS response - Possible misconfiguration or attack",
        "High entropy domain name - Possible DGA or DNS Tunneling; DNS query refused by the server"]


def test_tunnelling_and_txt_volume(pcap):
    rng = random.Random(1)
    packets = [query(f"{random_text(rng, 45)}.t.example.com", "TXT", id=i) for i in range(60)]
    path = pcap(packets)
    _, summary = analyse(path)
    found = kinds(summary)
    assert summary["findings"][0]["kind"] == "possible_tunnelling"
    assert found["possible_tunnelling"]["subject"] == "example.com"
    assert found["possible_tunnelling"]["count"] == 60
    assert found["data_record_volume"]["count"] == 60
    assert {"random_subdomains", "long_names"} <= set(found)

    records, summary = analyse(path, ignore=["Example.com."])
    assert summary["findings"] == [] and records[0]["indicators"] == []
    assert summary["queries"] == 60


def test_many_short_or_few_long_subdomains_are_not_tunnelling(pcap):
    short = [query(f"host{i}.example.com", id=i) for i in range(200)]
    few = [query(f"{'word' * 6}{i}.example.net", id=i) for i in range(20)]
    assert analyse(pcap(short + few))[1]["findings"] == []


def nxdomains(count, step):
    return [response(f"name{i}.example{i}.com", id=i, rcode=3, time=1_700_000_000 + i * step)
            for i in range(count)]


def test_nxdomain_burst(pcap):
    found = kinds(analyse(pcap(nxdomains(30, 1)))[1])
    assert found["nxdomain_burst"]["subject"] == CLIENT
    assert found["nxdomain_burst"]["count"] == 30


def test_slow_or_repeated_nxdomain_is_not_a_burst(pcap):
    assert analyse(pcap(nxdomains(40, 10)))[1]["findings"] == []
    same = [response("gone.example", id=i, rcode=3) for i in range(50)]
    assert analyse(pcap(same))[1]["findings"] == []


def test_random_registered_domains_are_one_finding(pcap):
    names = ["qxkjvbzmwtrh.com", "x7f9q2kz81mvb4tw.net", "k3j9x2m7q5w8z1.org"]
    _, summary = analyse(pcap([query(n, id=i) for i, n in enumerate(names)]))
    [finding] = summary["findings"]
    assert finding["kind"] == "random_domains"
    assert sorted(finding["examples"]) == sorted(names)
