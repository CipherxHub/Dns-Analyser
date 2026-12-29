"""Write the results as JSON, CSV and PDF."""

import csv
import json
import os

from .detect import title

MAX_PDF_FINDINGS = 40
MAX_PDF_NAMES = 200


class _FileWriter:
    """Write to a .part file and rename it at the end.

    A run that fails leaves the previous report as it was.
    """

    newline = "\n"

    def __init__(self, path):
        self.path = str(path)
        self._part = self.path + ".part"
        self._file = open(self._part, "w", encoding="utf-8", newline=self.newline)

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        if kind is None:
            self.finish()
        self._file.close()
        if kind is None:
            os.replace(self._part, self.path)
        else:
            os.remove(self._part)

    def finish(self):
        pass


class JsonWriter(_FileWriter):
    """A JSON array with one record per line."""

    def __init__(self, path):
        super().__init__(path)
        self._separator = "[\n"

    def write(self, record):
        self._file.write(self._separator + json.dumps(record))
        self._separator = ",\n"

    def finish(self):
        self._file.write("[]\n" if self._separator == "[\n" else "\n]\n")


class CsvWriter(_FileWriter):
    """One row per DNS message."""

    newline = ""
    COLUMNS = ["timestamp", "protocol", "source_ip", "source_port", "destination_ip",
               "destination_port", "id", "query", "query_type", "entropy", "qdcount",
               "ancount", "nscount", "arcount", "qr", "opcode", "aa", "tc", "rd", "ra",
               "rcode", "answers", "answers_incomplete", "response_ms", "indicators", "remark"]

    def __init__(self, path):
        super().__init__(path)
        self._csv = csv.writer(self._file)
        self._csv.writerow(self.COLUMNS)

    def write(self, record):
        row = {**record, **record["flags"]}
        row["answers"] = "; ".join(f"{a['type']} {a['data']}" for a in record["answers"])
        row["indicators"] = " ".join(record["indicators"])
        self._csv.writerow([_safe_cell(row[column]) for column in self.COLUMNS])


def _safe_cell(value):
    """Stop spreadsheets from running a captured name as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def write_summary(path, summary):
    with _FileWriter(path) as writer:
        json.dump(summary, writer._file, indent=4)
        writer._file.write("\n")


def write_pdf(path, summary, names):
    """Write the report. names is a list of (name, lookups, entropy, sign)."""
    # Imported here because it is slow to load and not always needed.
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table

    styles = getSampleStyleSheet()
    body = ParagraphStyle("Cell", parent=styles["BodyText"], fontSize=9, leading=11,
                          spaceBefore=0, spaceAfter=0, splitLongWords=1)
    heading = styles["Heading2"]
    dark, light, line = colors.HexColor("#1f3a5f"), colors.HexColor("#f3f6fa"), colors.HexColor("#c9d3df")
    head = ParagraphStyle("Head", parent=body, textColor=colors.white, fontName="Helvetica-Bold")
    red = ParagraphStyle("Flag", parent=body, textColor=colors.HexColor("#b00020"),
                         fontName="Helvetica-Bold")

    def text(value, style=body):
        return Paragraph(escape(str(value)), style)

    def table(header, rows, widths):
        cells = [[text(h, head) for h in header]]
        cells += [[c if isinstance(c, Paragraph) else text(c) for c in row] for row in rows]
        return Table(cells, colWidths=widths, repeatRows=1, hAlign="LEFT", style=[
            ("BACKGROUND", (0, 0), (-1, 0), dark),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light]),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, line),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ])

    def counts(caption, header, values):
        rows = list(values.items()) or [("None", "")]
        return KeepTogether([Paragraph(caption, heading), table([header, "Count"], rows, [430, 74])])

    times = summary["response_time_ms"]
    overview = [
        ("First packet", summary["first_packet"] or "Unknown"),
        ("Last packet", summary["last_packet"] or "Unknown"),
        ("Messages", f"{summary['messages']} ({summary['queries']} queries, "
                     f"{summary['responses']} responses)"),
        ("Queries without a response", summary["queries_without_response"]),
        ("Different names", summary["different_names"]),
        ("Protocols", ", ".join(f"{k} {v}" for k, v in summary["protocols"].items())),
        ("Response time", f"median {times['median']} ms, 95% within {times['p95']} ms, "
                          f"slowest {times['max']} ms" if times else "No matched responses"),
    ]
    findings = summary["findings"]
    story = [
        Paragraph("DNS Traffic Analysis Report", styles["Title"]),
        table(["Summary", ""], overview, [150, 354]),
        Paragraph(f"Findings ({len(findings)})", heading),
        Paragraph("These are signs worth a closer look, not proof of a problem.", styles["BodyText"]),
        Spacer(1, 6),
    ]
    if findings:
        rows = []
        for finding in findings[:MAX_PDF_FINDINGS]:
            detail = finding["detail"]
            if finding["examples"]:
                detail += " For example: " + ", ".join(_shorten(e) for e in finding["examples"][:3])
            rows.append((text(title(finding["kind"]), red),
                         finding["subject"], detail))
        story.append(table(["Sign", "Where", "Why"], rows, [100, 130, 274]))
        if len(findings) > MAX_PDF_FINDINGS:
            story.append(text(f"{len(findings) - MAX_PDF_FINDINGS} more are not shown here. "
                              "The JSON format lists them all in summary.json."))
    else:
        story.append(text("Nothing stood out."))

    story += [
        counts("Most looked-up names", "Name", summary["top_domains"]),
        counts("Busiest clients", "Address", summary["top_clients"]),
        counts("Query types", "Type", summary["query_types"]),
        counts("Response codes", "Code", summary["response_codes"]),
        Paragraph("Names", heading),
        text(f"Showing {len(names)} of {summary['different_names']} names: flagged ones first, "
             "then the most looked-up."),
        Spacer(1, 6),
        table(["Name", "Lookups", "Entropy", "Sign"],
              [(n, c, f"{e:.2f}", text(s, red) if s else "") for n, c, e, s in names],
              [264, 50, 50, 140]),
    ]

    def footer(canvas, document):
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawRightString(letter[0] - 54, 30, f"Page {document.page}")

    part = str(path) + ".part"
    try:
        SimpleDocTemplate(part, pagesize=letter, leftMargin=54, rightMargin=54,
                          topMargin=50, bottomMargin=50, title="DNS Traffic Analysis Report",
                          ).build(story, onFirstPage=footer, onLaterPages=footer)
        os.replace(part, path)
    finally:
        if os.path.exists(part):
            os.remove(part)


def _shorten(name, limit=70):
    return name if len(name) <= limit else name[:limit] + "..."
