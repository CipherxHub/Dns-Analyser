# DNS Traffic Analyser

**Records the DNS lookups on your computer, or reads a capture you already have, and points out names and traffic that look unusual.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Scapy](https://img.shields.io/badge/built%20with-Scapy-orange)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Malware often hides in DNS: it looks up machine-made names, or smuggles data inside them. Those names tend to look more random than ordinary ones, and this tool looks for that and a few other signs.

## Set up

```bash
git clone https://github.com/CipherxHub/Dns-Analyser.git
cd Dns-Analyser
pip install -r requirements.txt
```

Capturing packets needs extra rights: use `sudo` on Linux and macOS. On Windows, install [Npcap](https://npcap.com/) and run your terminal as administrator. Reading an existing capture needs neither.

## Use it

```bash
python Dns_Analyser.py
```

Enter how many seconds to listen, then browse as usual. Or skip the question:

```bash
python Dns_Analyser.py --duration 60 --output-dir results
python Dns_Analyser.py --pcap saved.pcapng --format json csv pdf
```

| Option | What it does |
|---|---|
| `-d`, `--duration SECONDS` | Record live traffic for this long |
| `-r`, `--pcap FILE` | Read a pcap or pcapng file instead of recording |
| `-i`, `--interface NAME` | Record on this interface |
| `--list-interfaces` | Show the names `--interface` accepts |
| `-o`, `--output-dir DIR` | Where to put the files (default: the current folder) |
| `-f`, `--format` | Any of `json`, `csv`, `pdf` (default: `json pdf`) |
| `--ignore DOMAIN ...` | Domains you trust: counted, but never flagged |
| `-q`, `--quiet` | Only print errors |

It exits with 0 when it worked, 1 when it couldn't capture or read anything, and 2 for a bad option.

## What you get

| File | What's in it |
|---|---|
| `dns_capture.pcap` | The raw packets, which open in Wireshark (live capture only) |
| `output.json` | Every DNS message: time, addresses, name, type, flags, answers, response time, score and remark |
| `summary.json` | Totals, top names and clients, response codes, response times and findings (comes with `json`) |
| `output.csv` | The same messages as `output.json`, one per row |
| `dns_report.pdf` | A summary and the findings first, then the top lists and up to 200 names |

Unusual bytes in a name are written as `\` and three digits, as other DNS tools do. In the CSV, a cell starting with `=`, `+`, `-` or `@` gets a `'` in front so a spreadsheet won't run it as a formula.

> [!CAUTION]
> These files show which sites you visited and your network addresses. Don't share or commit them without checking.

## What it looks for

Findings are signs worth a closer look, not proof. Each has everyday causes too.

| Finding | Rule | Also caused by |
|---|---|---|
| Possible tunnelling | 50 or more different subdomains of one domain, averaging 20 or more characters | CDNs, security products |
| NXDOMAIN burst | One client is told that 20 or more different names don't exist within 60 seconds | A wrong DNS suffix |
| Data record volume | 20 or more TXT lookups, or NULL lookups, under one domain | Mail and domain checks |
| Random domains, random subdomains | Part of the name looks machine-made (see below) | CDNs, cloud services |
| Long names | A part of 40 or more characters, or a whole name of 100 or more | Tracking and verification names |

The limits are constants at the top of [`dnsanalyser/detect.py`](dnsanalyser/detect.py).

### How names are scored

The score is [Shannon entropy](https://en.wikipedia.org/wiki/Entropy_(information_theory)): the more evenly mixed the characters, the higher it is. Each part of the name between the dots is scored on its own, leaving out the last, and the highest counts.

A part looks random when it has 12 or more characters, scores **3.2** or more, and is either at least 20% digits or has five consonants in a row. The second half of that rule is what keeps long, ordinary names out.

| Name | Score | Flagged |
|---|---|---|
| `github.com` | 2.58 | No |
| `login.microsoftonline.com` | 3.32 | No |
| `safebrowsing.googleapis.com` | 3.42 | No |
| `rr3---sn-4g5e6nz7.googlevideo.com` | 3.38 | Yes, a **false alarm** |
| `x7f9q2kz81mvb4tw.example.com` | 4.00 | Yes |

Random names made only of letters, or shorter than 12 characters, can slip through.

## Limits

- Only plain DNS on port 53, over UDP or TCP, on IPv4 or IPv6. Encrypted DNS, which many browsers use, isn't seen.
- A DNS message over TCP is lost if its packets arrive out of order.
- The parent domain is worked out from a short list of endings such as `co.uk`, so some countries' domains are grouped too broadly.
- Captures of raw Wi-Fi frames (monitor mode) can't be read.

Use it only on networks you own or have permission to monitor.

## Tests

```bash
pip install pytest
python -m pytest
```

They use made-up packets, so they need no admin rights and capture nothing.

## License

[MIT](LICENSE)
