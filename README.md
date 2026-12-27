# DNS Traffic Analyser

**Records the DNS lookups on your computer, scores how random each name looks, and writes a JSON file and a PDF report.**

![Python](https://img.shields.io/badge/python-3-blue)
![Scapy](https://img.shields.io/badge/built%20with-Scapy-orange)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Malware often hides in DNS: it looks up machine-made names, or smuggles data inside them. Those names tend to look more random than ordinary ones, and this tool measures that.

## Set up

```bash
git clone https://github.com/CipherxHub/Dns-Analyser.git
cd Dns-Analyser
pip install -r requirements.txt
```

Capturing packets needs extra rights: use `sudo` on Linux and macOS. On Windows, install [Npcap](https://npcap.com/) and run your terminal as administrator.

## Use it

```bash
python Dns_Analyser.py
```

Enter how many seconds to listen, then browse as usual. You get three files:

| File | What's in it |
|---|---|
| `dns_capture.pcap` | The raw packets, which open in Wireshark |
| `output.json` | Every lookup with its addresses, flags, score and remark |
| `dns_report.pdf` | The same as a readable report |

> [!CAUTION]
> These files show which sites you visited and your network addresses. Don't share or commit them without checking.

## How names are scored

The score is [Shannon entropy](https://en.wikipedia.org/wiki/Entropy_(information_theory)): the more evenly mixed the characters, the higher it is. Above **3.5** is flagged.

| Name | Score | Remark |
|---|---|---|
| `github.com` | 3.28 | Normal query |
| `login.microsoftonline.com` | 3.47 | Normal query |
| `safebrowsing.googleapis.com` | 3.80 | High entropy, a **false alarm** |
| `x7f9q2kz81mvb4tw.example.com` | 4.39 | High entropy |

Long, ordinary names can score high too, so treat a flag as a reason to look closer, not as proof. The tool also notes refused and failed lookups.

## Limits

- Only plain DNS over UDP port 53. Encrypted DNS, which many browsers use, isn't seen.
- IPv4 only. An IPv6 lookup in the capture stops the analysis.
- If nothing is captured, it stops with a file error. Listen for longer and open a new site.

Use it only on networks you own or have permission to monitor.

## License

[MIT](LICENSE)
