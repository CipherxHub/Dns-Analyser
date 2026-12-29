"""Command line for the DNS Traffic Analyser."""

import argparse
import sys
from contextlib import ExitStack
from itertools import chain
from pathlib import Path

from . import report
from .analysis import Analyser
from .capture import CaptureError, PcapSource, capture_to_file, list_interfaces
from .detect import SHORT_REMARKS, title

PCAP_FILE = "dns_capture.pcap"
JSON_FILE = "output.json"
SUMMARY_FILE = "summary.json"
CSV_FILE = "output.csv"
REPORT_FILE = "dns_report.pdf"


def seconds(text):
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError("enter a whole number of seconds, 1 or more")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="Dns_Analyser.py",
        description="Record DNS lookups, or read a capture file, and report names and "
                    "traffic that look unusual. With no options it asks how long to record.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-d", "--duration", type=seconds, metavar="SECONDS",
                        help="record live traffic for this long (needs admin or root)")
    source.add_argument("-r", "--pcap", type=Path, metavar="FILE",
                        help="read a pcap or pcapng file instead (no special rights)")
    source.add_argument("--list-interfaces", action="store_true",
                        help="show the names --interface accepts, then stop")
    parser.add_argument("-i", "--interface", help="interface to record on (default: chosen by scapy)")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("."), metavar="DIR",
                        help="where to put the files (default: the current folder)")
    parser.add_argument("-f", "--format", nargs="+", choices=["json", "csv", "pdf"],
                        default=["json", "pdf"], help="what to write (default: json pdf)")
    parser.add_argument("--ignore", nargs="+", default=[], metavar="DOMAIN",
                        help="domains you trust: count them, but never flag them")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print errors")
    return parser


def ask_duration():
    while True:
        try:
            return seconds(input("Enter the duration (in seconds) for DNS packet capture: "))
        except argparse.ArgumentTypeError as error:
            print(f"Please {error}.")
        except EOFError:
            raise CaptureError("No duration given. Use --duration or --pcap.") from None


def analyse(pcap, output_dir, formats, ignore=()):
    """Analyse a capture file. Returns (summary, paths written)."""
    source = PcapSource(pcap)
    messages = iter(source)
    first = next(messages, None)
    if first is None:
        reason = f"No DNS messages found in {pcap}."
        if source.unsupported:
            kinds = ", ".join(str(kind) for kind in sorted(source.unsupported, key=str))
            reason += f" It has frames of a link type this tool can't read ({kinds})."
        raise CaptureError(reason)

    analyser = Analyser(ignore)
    paths = []
    with ExitStack() as stack:
        writers = []
        for name, writer, filename in (("json", report.JsonWriter, JSON_FILE),
                                       ("csv", report.CsvWriter, CSV_FILE)):
            if name in formats:
                paths.append(output_dir / filename)
                writers.append(stack.enter_context(writer(paths[-1])))
        for message in chain([first], messages):
            record = analyser.add(message)
            for writer in writers:
                writer.write(record)

    summary = analyser.summary()
    summary["unreadable_messages"] = source.malformed
    if "json" in formats:
        paths.append(output_dir / SUMMARY_FILE)
        report.write_summary(paths[-1], summary)
    if "pdf" in formats:
        paths.append(output_dir / REPORT_FILE)
        report.write_pdf(paths[-1], summary, _names_for_pdf(analyser))
    return summary, paths


def _names_for_pdf(analyser):
    rows = []
    for name, count in analyser.names.items():
        entropy, indicators = analyser.detector.score(tuple(name.split(".")))
        rows.append((name, count, entropy, ", ".join(SHORT_REMARKS[i] for i in indicators)))
    rows.sort(key=lambda row: (not row[3], -row[1], row[0]))
    return rows[:report.MAX_PDF_NAMES]


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.interface and args.pcap:
        parser.error("--interface is for live capture and can't be used with --pcap")
    say = (lambda *_: None) if args.quiet else print
    try:
        return _run(args, say)
    except (CaptureError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130


def _run(args, say):
    if args.list_interfaces:
        for name, description in list_interfaces():
            print(f"{name}  ({description})" if description and description != name else name)
        return 0

    say("Developed by CipherxHub")
    pcap = args.pcap
    if pcap is None:
        duration = args.duration or ask_duration()
        args.output_dir.mkdir(parents=True, exist_ok=True)
        pcap = args.output_dir / PCAP_FILE
        say(f"Capturing DNS traffic for {duration} seconds...")
        if not capture_to_file(pcap, duration, args.interface):
            raise CaptureError("No DNS traffic was captured. Try a longer time, open a site you "
                               "haven't visited lately, or pick another --interface.")
        say(f"Captured packets saved to {pcap}")
    elif not pcap.is_file():
        raise CaptureError(f"No such file: {pcap}")

    say("Analyzing DNS traffic...")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary, paths = analyse(pcap, args.output_dir, args.format, args.ignore)

    say(f"{summary['messages']} messages, {summary['different_names']} different names, "
        f"{len(summary['findings'])} finding(s)")
    for finding in summary["findings"][:10]:
        say(f"  {title(finding['kind'])}: {finding['subject']} ({finding['count']})")
    if len(summary["findings"]) > 10:
        say(f"  ...and {len(summary['findings']) - 10} more in the report")
    for path in paths:
        say(f"Saved {path}")
    return 0
