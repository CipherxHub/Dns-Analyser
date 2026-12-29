import csv
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import query, response
from scapy.all import DNSRR, Dot11, wrpcap

from dnsanalyser import capture, cli, report

ROOT = Path(__file__).resolve().parent.parent
OLD_FIELDS = {"source_ip", "destination_ip", "query", "entropy", "qdcount", "ancount",
              "nscount", "arcount", "flags", "remark"}
OLD_FLAGS = ["qr", "opcode", "aa", "tc", "rd", "ra", "rcode"]


@pytest.fixture
def sample(pcap):
    return pcap([query("a.example"), response("a.example", an=DNSRR(
        rrname="a.example", ttl=5, rdata="198.51.100.7"))])


@pytest.fixture
def fake_sniff(monkeypatch):
    """Replace live capture with a list of packets."""
    calls = []

    def install(packets):
        def sniff(prn, **options):
            calls.append(options)
            for packet in packets:
                prn(packet)
        monkeypatch.setattr("scapy.all.sniff", sniff)
        return calls
    return install


def test_all_formats(sample, tmp_path, capsys):
    out = tmp_path / "new" / "folder"
    assert cli.main(["--pcap", str(sample), "-o", str(out), "-f", "json", "csv", "pdf"]) == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "dns_report.pdf", "output.csv", "output.json", "summary.json"]

    records = json.loads((out / "output.json").read_text())
    assert OLD_FIELDS <= set(records[0])
    assert list(records[0]["flags"]) == OLD_FLAGS
    assert records[1]["answers"][0]["data"] == "198.51.100.7"

    summary = json.loads((out / "summary.json").read_text())
    assert (summary["messages"], summary["unreadable_messages"]) == (2, 0)

    with open(out / "output.csv", newline="") as file:
        rows = list(csv.DictReader(file))
    assert rows[1]["answers"] == "A 198.51.100.7" and rows[1]["qr"] == "RESPONSE"
    assert (out / "dns_report.pdf").read_bytes().startswith(b"%PDF")
    assert "2 messages" in capsys.readouterr().out


def test_default_formats_and_quiet(sample, tmp_path, capsys):
    out = tmp_path / "out"
    assert cli.main(["-r", str(sample), "-o", str(out), "-q"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["dns_report.pdf", "output.json", "summary.json"]
    assert capsys.readouterr() == ("", "")


def test_script_runs_from_another_folder(sample, tmp_path):
    done = subprocess.run(
        [sys.executable, str(ROOT / "Dns_Analyser.py"), "-r", str(sample), "-f", "json"],
        cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "output.json").exists()


def test_errors_leave_old_reports_alone(pcap, tmp_path, capsys):
    old = tmp_path / "output.json"
    old.write_text("old")
    assert cli.main(["-r", str(tmp_path / "missing.pcap"), "-o", str(tmp_path)]) == 1
    other = query()
    other["UDP"].dport = 5353
    text = tmp_path / "text.pcap"
    text.write_text("this is not a capture file at all")
    assert cli.main(["-r", str(text), "-o", str(tmp_path)]) == 1
    assert cli.main(["-r", str(pcap([other])), "-o", str(tmp_path)]) == 1
    assert old.read_text() == "old"
    assert not list(tmp_path.glob("*.part"))
    err = capsys.readouterr().err
    assert "No such file" in err and "Can't read" in err and "No DNS messages" in err


def test_unsupported_link_type_is_explained(tmp_path, capsys):
    path = tmp_path / "wifi.pcap"
    wrpcap(str(path), [Dot11(addr1="02:00:00:00:00:01", addr2="02:00:00:00:00:02")])
    assert cli.main(["-r", str(path), "-o", str(tmp_path)]) == 1
    assert "link type" in capsys.readouterr().err


def test_failed_write_keeps_old_file(tmp_path):
    path = tmp_path / "output.json"
    path.write_text("old")
    with pytest.raises(RuntimeError):
        with report.JsonWriter(path) as writer:
            writer.write({"a": 1})
            raise RuntimeError
    assert path.read_text() == "old" and list(tmp_path.iterdir()) == [path]


def test_csv_cells_are_not_formulas():
    assert report._safe_cell("=cmd.example") == "'=cmd.example"
    assert report._safe_cell("www.example") == "www.example"
    assert report._safe_cell(-5) == -5


def test_interactive_prompt_asks_again(monkeypatch, fake_sniff, tmp_path, capsys):
    calls = fake_sniff([query(), response()])
    answers = iter(["", "ten", "-3", "0", "5"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    monkeypatch.chdir(tmp_path)
    assert cli.main([]) == 0
    assert calls == [{"filter": "port 53", "store": False, "timeout": 5, "iface": None}]
    assert {"dns_capture.pcap", "output.json", "dns_report.pdf"} <= {p.name for p in tmp_path.iterdir()}
    assert capsys.readouterr().out.count("Please enter a whole number") == 4


def test_empty_capture_does_not_reuse_an_old_one(fake_sniff, sample, tmp_path, capsys):
    fake_sniff([])
    stale = tmp_path / "dns_capture.pcap"
    stale.write_bytes(sample.read_bytes())
    assert cli.main(["-d", "1", "-i", "eth9", "-o", str(tmp_path)]) == 1
    assert "No DNS traffic was captured" in capsys.readouterr().err
    assert not (tmp_path / "output.json").exists()
    assert stale.read_bytes() == sample.read_bytes()


def test_capture_failure_is_explained(monkeypatch, tmp_path, capsys):
    def sniff(**_):
        raise PermissionError("not permitted")
    monkeypatch.setattr("scapy.all.sniff", sniff)
    assert cli.main(["-d", "1", "-o", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "Npcap" in err and "--pcap" in err


@pytest.mark.parametrize("args", [
    ["-d", "0"], ["-d", "x"], ["-d", "5", "-r", "a.pcap"], ["-r", "a.pcap", "-i", "eth0"],
    ["-f", "xml"]])
def test_bad_options(args):
    with pytest.raises(SystemExit) as error:
        cli.main(args)
    assert error.value.code == 2


def test_no_answer_at_the_prompt(monkeypatch, capsys):
    def no_input(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", no_input)
    assert cli.main([]) == 1
    assert "--duration" in capsys.readouterr().err


def test_pdf_with_long_markup_and_many_names(pcap, tmp_path):
    rng = random.Random(2)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    names = ["<b>&.example.com", ".".join(["w" * 60] * 4)]
    names += ["".join(rng.choices(alphabet, k=16)) + f".example{i}.com" for i in range(300)]
    path = pcap([query(name, id=i) for i, name in enumerate(names)])
    assert cli.main(["-r", str(path), "-o", str(tmp_path), "-f", "pdf", "-q"]) == 0
    assert (tmp_path / "dns_report.pdf").stat().st_size > 5000


def test_list_interfaces(monkeypatch, capsys):
    monkeypatch.setattr(cli, "list_interfaces", lambda: [("eth0", "Wired"), ("lo", "lo")])
    assert cli.main(["--list-interfaces"]) == 0
    assert capsys.readouterr().out == "eth0  (Wired)\nlo\n"
    assert callable(capture.list_interfaces)
