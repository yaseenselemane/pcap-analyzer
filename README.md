# PCAP analyzer

[![tests](https://github.com/yaseenselemane/pcap-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/pcap-analyzer/actions/workflows/tests.yml)

A Python tool that reads a network capture from Wireshark or tcpdump (`.pcap` or `.pcapng`) and turns it into an interactive dashboard: what protocols were used, who talked to whom, which domains were looked up, and anything suspicious. Each finding is mapped to a MITRE ATT&CK technique.

It uses only the Python standard library. The file formats and packet headers are parsed by hand with `struct`, with no Scapy and no installs.

![Findings](docs/findings.png)

## What it detects

| Finding | How it's spotted | Severity | MITRE ATT&CK |
|---|---|---|---|
| Port scan | One host sends SYNs to 15+ ports on another within 60 s | High | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery |
| ARP spoofing | One IP address claimed by more than one MAC in ARP replies | High | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP Cache Poisoning |
| Cleartext login | FTP `USER`/`PASS` commands, or an HTTP `Authorization: Basic` header | High | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing |
| Telnet session | Data sent over port 23 | Medium | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing |
| Ping sweep | One host pings 10+ different hosts within 60 s | Medium | [T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery |
| DNS tunnelling | DNS labels of 40+ characters, or 20+ unique names under one domain | Medium | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) Application Layer Protocol: DNS |

Passwords found in cleartext are masked in the dashboard and the JSON (`PASS ********`), so a report can be shared safely.

## Dashboard

- Summary tiles: packets, data, duration, hosts, findings
- Findings with evidence, filterable by severity
- Traffic over time, protocol breakdown (unencrypted protocols marked ⚠) and top talkers, all with hover tooltips
- Searchable tables of conversations, DNS lookups and hosts, with internet addresses tagged

![Charts](docs/charts.png)

## Run it

Needs Python 3.9+. On Windows, **double-click `Analyze.bat`** and pick a capture file, or drag a capture onto it. From a terminal:

```
python pcap_analyzer.py capture.pcapng
```

The dashboard opens in your browser, and an HTML and a JSON report are saved in `reports/`. Options: `--out FOLDER`, `--no-browser`.

To try it without your own capture, use the included sample:

```
python pcap_analyzer.py samples/sample.pcap
```

To make your own capture, use Wireshark (*File → Save As*, either format works) or `tcpdump -w capture.pcap`. Only capture networks you own or have permission to monitor.

## Supported formats

- pcap (microsecond and nanosecond, either byte order) and pcapng
- Link types: Ethernet (with VLAN tags), Linux cooked capture, raw IP
- IPv4, IPv6, TCP, UDP, ICMP/ICMPv6, ARP, DNS

## How it's built

| File | What it does |
|------|--------------|
| `pcap_analyzer.py` | Reads the capture, decodes packets, runs the detections, writes the reports |
| `dashboard.html` | Dashboard template; the report data is embedded into a copy of it |
| `test_pcap_analyzer.py` | 24 unit tests: file formats, decoders, every rule at its threshold, the sample |
| `tools/make_sample.py` | Builds `samples/sample.pcap`: 20 minutes of made-up office traffic with one of each attack planted |
| `Analyze.bat` | Double-click launcher for Windows |

The sample capture is entirely synthetic (private and documentation IP ranges, made-up MAC addresses). No real network traffic is included in this repo.

```
python -m unittest -v
```

## Limits

- It analyses saved files. It doesn't capture live traffic, so use Wireshark or tcpdump for that.
- IPv6 extension headers aren't followed, so packets behind them are counted as "IP-other".
- pcapng timestamps assume the default microsecond resolution.
- Detections use simple thresholds, so treat findings as leads to check, not proof of an attack.
