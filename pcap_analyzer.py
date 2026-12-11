"""PCAP analyzer: reads a Wireshark capture (.pcap or .pcapng) and reports what was on the wire.

Shows protocols, top talkers, conversations and DNS lookups, and flags suspicious traffic
(port scans, ping sweeps, ARP spoofing, cleartext logins, DNS tunnelling), each mapped to a
MITRE ATT&CK technique. Results go to an interactive HTML dashboard plus a JSON export.
Standard library only.
"""
import argparse
import ipaddress
import json
import socket
import struct
import webbrowser
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

# well-known ports -> application protocol name (checked on the server side of a flow)
PORTS = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
         80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
         161: "SNMP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1900: "SSDP", 3389: "RDP",
         5353: "mDNS", 8080: "HTTP-alt"}
CLEARTEXT = {"Telnet", "FTP", "HTTP", "POP3", "IMAP", "SNMP", "HTTP-alt"}

# detection thresholds
SCAN_PORTS, SCAN_WINDOW = 15, 60      # SYNs to this many ports on one host within N seconds
SWEEP_HOSTS, SWEEP_WINDOW = 10, 60    # pings to this many hosts within N seconds
TUNNEL_LABEL, TUNNEL_SUBS = 40, 20    # a DNS label this long, or this many unique names under one domain


# ---------- reading capture files ----------

def read_packets(data):
    """Yield (timestamp, linktype, frame bytes) from pcap or pcapng file contents."""
    if len(data) < 24:
        raise ValueError("file is too small to be a capture")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
        return
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic not in formats:
        raise ValueError("not a pcap or pcapng file")
    end, div = formats[magic]
    linktype = struct.unpack(end + "I", data[20:24])[0] & 0xFFFF
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
        pos += 16
        yield sec + frac / div, linktype, data[pos:pos + incl]
        pos += incl


def _read_pcapng(data):
    end, links = "<", []
    pos = 0
    while pos + 12 <= len(data):
        btype = struct.unpack(end + "I", data[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:  # section header: byte order can change per section
            end = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        blen = struct.unpack(end + "I", data[pos + 4:pos + 8])[0]
        if blen < 12:
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:  # interface description
            # shortcut: assumes microsecond timestamps (the default); ignores the if_tsresol option
            links.append(struct.unpack(end + "H", body[:2])[0])
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            iface, hi, lo, incl = struct.unpack(end + "IIII", body[:16])
            yield ((hi << 32) | lo) / 1e6, links[iface] if iface < len(links) else 1, body[20:20 + incl]
        elif btype == 3 and links:  # simple packet: no timestamp
            yield 0.0, links[0], body[4:]
        pos += blen


# ---------- decoding packets ----------

def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def decode(ts, linktype, frame):
    """One packet as a dict, or None if it isn't something we decode."""
    p = {"t": ts, "len": len(frame)}
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        p["dst_mac"], p["src_mac"] = mac(frame[0:6]), mac(frame[6:12])
        etype, off = struct.unpack("!H", frame[12:14])[0], 14
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:  # VLAN tags
            etype, off = struct.unpack("!H", frame[off + 2:off + 4])[0], off + 4
    elif linktype == 113:  # Linux "cooked" capture
        if len(frame) < 16:
            return None
        etype, off = struct.unpack("!H", frame[14:16])[0], 16
    elif linktype in (101, 12, 228, 229):  # raw IP
        etype, off = (0x86DD if frame[:1] and frame[0] >> 4 == 6 else 0x0800), 0
    else:
        return None
    body = frame[off:]
    if etype == 0x0806:
        return _arp(p, body)
    if etype == 0x0800:
        return _ipv4(p, body)
    if etype == 0x86DD:
        return _ipv6(p, body)
    p["proto"] = "Other"
    return p


def _arp(p, b):
    if len(b) < 28:
        return None
    op = struct.unpack("!H", b[6:8])[0]
    p.update(proto="ARP", arp_op=op, src_mac=mac(b[8:14]), src=socket.inet_ntoa(b[14:18]),
             dst=socket.inet_ntoa(b[24:28]))
    return p


def _ipv4(p, b):
    if len(b) < 20:
        return None
    ihl = (b[0] & 0x0F) * 4
    p["src"], p["dst"] = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    total = struct.unpack("!H", b[2:4])[0] or len(b)
    return _transport(p, b[9], b[ihl:total])


def _ipv6(p, b):
    if len(b) < 40:
        return None
    p["src"] = socket.inet_ntop(socket.AF_INET6, b[8:24])
    p["dst"] = socket.inet_ntop(socket.AF_INET6, b[24:40])
    # shortcut: extension headers aren't walked, so traffic behind them shows as "IPv6-other"
    return _transport(p, b[6], b[40:])


def _transport(p, num, b):
    if num == 6 and len(b) >= 20:
        p["sport"], p["dport"] = struct.unpack("!HH", b[:4])
        p["flags"] = b[13]
        p["proto"], p["payload"] = "TCP", b[(b[12] >> 4) * 4:]
    elif num == 17 and len(b) >= 8:
        p["sport"], p["dport"] = struct.unpack("!HH", b[:4])
        p["proto"], p["payload"] = "UDP", b[8:]
        if 53 in (p["sport"], p["dport"]) or 5353 in (p["sport"], p["dport"]):
            p["dns"] = parse_dns(p["payload"])
    elif num in (1, 58) and len(b) >= 1:
        p["proto"], p["icmp_type"] = "ICMP", b[0]
    else:
        p["proto"] = "IP-other"
    return p


def parse_dns(b):
    """Question name and type of a DNS message, or None if it doesn't parse."""
    if len(b) < 12 or struct.unpack("!H", b[4:6])[0] == 0:
        return None
    labels, pos = [], 12
    for _ in range(128):  # bounded: a hostile packet can't loop us
        if pos >= len(b):
            return None
        n = b[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0:  # compression pointer: not used in questions in practice
            return None
        labels.append(b[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    if pos + 2 > len(b):
        return None
    qtype = struct.unpack("!H", b[pos:pos + 2])[0]
    return {"name": ".".join(labels).lower(), "qtype": {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT",
            12: "PTR", 33: "SRV", 65: "HTTPS"}.get(qtype, str(qtype)), "response": bool(b[2] & 0x80)}


def app_proto(p):
    """Application protocol by port, or the transport name."""
    if p["proto"] in ("TCP", "UDP"):
        for port in sorted((p["sport"], p["dport"])):
            if port in PORTS:
                return PORTS[port]
        return p["proto"]
    return p["proto"]


LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                                 "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_private(ip):
    """LAN, link-local or multicast. (ipaddress's is_private also counts test ranges, which skews the sample.)"""
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in LOCAL_NETS if n.version == a.version)
    except ValueError:
        return False


# ---------- detection ----------

def alert(rule, severity, mitre, title, detail, t, src="", evidence=None):
    return {"rule": rule, "severity": severity, "mitre": mitre, "title": title, "detail": detail,
            "time": t, "src": src, "evidence": evidence or []}


def windowed(times_items, window, need):
    """First (start time, distinct items) where `need` distinct items fall inside `window` seconds."""
    times_items.sort()
    left, seen = 0, Counter()
    for right, (t, item) in enumerate(times_items):
        seen[item] += 1
        while t - times_items[left][0] > window:
            seen[times_items[left][1]] -= 1
            if not seen[times_items[left][1]]:
                del seen[times_items[left][1]]
            left += 1
        if len(seen) >= need:
            return times_items[left][0], sorted(seen)
    return None


def detect(packets):
    alerts = []

    # 1. port scan: SYN without ACK to many ports of one host
    syns = defaultdict(list)
    for p in packets:
        if p.get("proto") == "TCP" and p["flags"] & 0x02 and not p["flags"] & 0x10:
            syns[(p["src"], p["dst"])].append((p["t"], p["dport"]))
    for (src, dst), items in syns.items():
        hit = windowed(items, SCAN_WINDOW, SCAN_PORTS)
        if hit:
            ports = sorted({port for _, port in items})
            alerts.append(alert("port-scan", "HIGH", "T1046", f"Port scan of {dst}",
                                f"{src} tried {len(ports)} different TCP ports on {dst}.", hit[0], src,
                                [f"ports: {', '.join(map(str, ports[:40]))}{' …' if len(ports) > 40 else ''}"]))

    # 2. ping sweep: echo requests to many hosts
    pings = defaultdict(list)
    for p in packets:
        if p.get("proto") == "ICMP" and p["icmp_type"] in (8, 128):
            pings[p["src"]].append((p["t"], p["dst"]))
    for src, items in pings.items():
        hit = windowed(items, SWEEP_WINDOW, SWEEP_HOSTS)
        if hit:
            hosts = sorted({h for _, h in items}, key=_ip_sort)
            alerts.append(alert("ping-sweep", "MEDIUM", "T1018", f"Ping sweep from {src}",
                                f"{src} pinged {len(hosts)} different hosts, a common first step to map a network.",
                                hit[0], src, [f"hosts: {', '.join(hosts[:30])}{' …' if len(hosts) > 30 else ''}"]))

    # 3. ARP spoofing: one IP claimed by more than one MAC
    claims = defaultdict(dict)
    for p in packets:
        if p.get("proto") == "ARP" and p["arp_op"] == 2:
            claims[p["src"]].setdefault(p["src_mac"], p["t"])
    for ip, macs in claims.items():
        if len(macs) > 1:
            alerts.append(alert("arp-spoof", "HIGH", "T1557.002", f"ARP spoofing: {ip} claimed by {len(macs)} devices",
                                f"Several MAC addresses answered for {ip}. Someone may be intercepting its traffic "
                                "(man-in-the-middle).", max(macs.values()), ip,
                                [f"{m} (first seen {fmt_t(t)})" for m, t in sorted(macs.items(), key=lambda x: x[1])]))

    # 4. cleartext logins and protocols
    creds, telnet = {}, {}
    for p in packets:
        if p.get("proto") != "TCP" or not p.get("payload"):
            continue
        text = p["payload"][:400].decode("latin-1")
        server = f"{p['dst']}:{p['dport']}"
        if p["dport"] == 21 and text.upper().startswith(("USER ", "PASS ")):
            cmd, _, arg = text.strip().partition(" ")
            line = f"{cmd.upper()} {mask(arg) if cmd.upper() == 'PASS' else arg}"
            key = ("ftp", p["src"], server)
            if key not in creds:
                creds[key] = alert("cleartext-creds", "HIGH", "T1040", f"FTP login in cleartext to {server}",
                                   f"{p['src']} sent an FTP username and password unencrypted. Anyone on the path "
                                   "can read them.", p["t"], p["src"])
            creds[key]["evidence"].append(line)
        elif "authorization: basic " in text.lower() and ("http", p["src"], server) not in creds:
            creds[("http", p["src"], server)] = alert(
                "cleartext-creds", "HIGH", "T1040", f"HTTP Basic login in cleartext to {server}",
                f"{p['src']} sent a username and password over plain HTTP (Basic auth is only base64, "
                "not encryption).", p["t"], p["src"], ["Authorization: Basic " + mask("x" * 12)])
        if 23 in (p["sport"], p["dport"]):
            client = p["src"] if p["dport"] == 23 else p["dst"]
            srv = p["dst"] if p["dport"] == 23 else p["src"]
            telnet.setdefault((client, srv), p["t"])
    alerts += creds.values()
    for (client, srv), t in telnet.items():
        alerts.append(alert("telnet", "MEDIUM", "T1040", f"Telnet session to {srv}",
                            f"{client} used Telnet, which sends everything (passwords included) unencrypted. "
                            "Use SSH instead.", t, client))

    # 5. DNS tunnelling: very long labels, or lots of unique names under one domain
    subs = defaultdict(set)
    first = {}
    for p in packets:
        d = p.get("dns")
        if not d or d["response"] or not d["name"]:
            continue
        labels = d["name"].split(".")
        base = ".".join(labels[-2:])
        subs[base].add(d["name"])
        first.setdefault(base, (p["t"], p["src"]))
        if max(map(len, labels)) >= TUNNEL_LABEL:
            subs[base].add("__long__")
    for base, names in subs.items():
        long = "__long__" in names
        names = sorted(names - {"__long__"})
        if long or len(names) >= TUNNEL_SUBS:
            t, src = first[base]
            alerts.append(alert("dns-tunnel", "MEDIUM", "T1071.004", f"Possible DNS tunnelling via {base}",
                                f"{len(names)} unusual lookups under {base}"
                                f"{' with very long, random-looking names' if long else ''}. Malware can hide data "
                                "inside DNS queries.", t, src, [n if len(n) <= 90 else n[:87] + "…" for n in names[:6]]))

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(alerts, key=lambda a: (order[a["severity"]], a["time"]))


def mask(secret):
    return "*" * min(max(len(secret.strip()), 4), 12)


def _ip_sort(ip):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def fmt_t(t):
    return datetime.fromtimestamp(t, timezone.utc).astimezone().strftime("%H:%M:%S")


# ---------- summary for the dashboard ----------

def summarize(packets, skipped=0):
    if not packets:
        return {"packets": 0, "bytes": 0, "skipped": skipped, "start": None, "end": None, "protocols": [],
                "hosts": [], "conversations": [], "dns": [], "timeline": [], "bucket": 1}
    start, end = min(p["t"] for p in packets), max(p["t"] for p in packets)
    span = max(end - start, 1)
    bucket = next(b for b in (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 21600, 86400) if span / b <= 120) \
        if span / 86400 <= 120 else 86400 * 7
    timeline = defaultdict(lambda: [0, 0])
    protos = Counter()
    proto_bytes = Counter()
    hosts = defaultdict(lambda: {"sent": 0, "recv": 0, "packets": 0, "peers": set(), "mac": ""})
    convs = defaultdict(lambda: {"packets": 0, "bytes": 0, "protos": Counter(), "first": None, "last": None})
    dns = defaultdict(lambda: {"count": 0, "types": set(), "clients": set()})
    for p in packets:
        b = timeline[int((p["t"] - start) // bucket)]
        b[0] += 1
        b[1] += p["len"]
        name = app_proto(p)
        protos[name] += 1
        proto_bytes[name] += p["len"]
        src, dst = p.get("src"), p.get("dst")
        if not src:
            continue
        hosts[src]["sent"] += p["len"]
        hosts[src]["packets"] += 1
        hosts[src]["peers"].add(dst)
        if p.get("src_mac") and not hosts[src]["mac"]:
            hosts[src]["mac"] = p["src_mac"]
        hosts[dst]["recv"] += p["len"]
        hosts[dst]["packets"] += 1
        hosts[dst]["peers"].add(src)
        a, z = sorted((src, dst), key=_ip_sort)
        c = convs[(a, z)]
        c["packets"] += 1
        c["bytes"] += p["len"]
        c["protos"][name] += 1
        c["first"] = p["t"] if c["first"] is None else min(c["first"], p["t"])
        c["last"] = p["t"] if c["last"] is None else max(c["last"], p["t"])
        d = p.get("dns")
        if d and not d["response"] and d["name"]:
            q = dns[d["name"]]
            q["count"] += 1
            q["types"].add(d["qtype"])
            q["clients"].add(src)
    return {
        "packets": len(packets), "bytes": sum(p["len"] for p in packets), "skipped": skipped,
        "start": start, "end": end, "bucket": bucket,
        "timeline": [[start + i * bucket, *timeline[i]] for i in range(int(span // bucket) + 1)],
        "protocols": [{"name": n, "packets": c, "bytes": proto_bytes[n], "cleartext": n in CLEARTEXT}
                      for n, c in protos.most_common()],
        "hosts": sorted(({"ip": ip, "mac": h["mac"], "sent": h["sent"], "recv": h["recv"], "packets": h["packets"],
                          "peers": len(h["peers"]), "local": is_private(ip)} for ip, h in hosts.items()),
                        key=lambda h: -(h["sent"] + h["recv"])),
        "conversations": sorted(({"a": a, "b": z, "packets": c["packets"], "bytes": c["bytes"],
                                  "protos": [n for n, _ in c["protos"].most_common(3)],
                                  "first": c["first"], "last": c["last"]} for (a, z), c in convs.items()),
                                key=lambda c: -c["bytes"]),
        "dns": sorted(({"name": n, "count": q["count"], "types": sorted(q["types"]), "clients": sorted(q["clients"])}
                       for n, q in dns.items()), key=lambda q: (-q["count"], q["name"])),
    }


def analyze(data):
    packets, skipped = [], 0
    for ts, link, frame in read_packets(data):
        p = decode(ts, link, frame)
        if p is None:
            skipped += 1
        else:
            packets.append(p)
    return summarize(packets, skipped), detect(packets)


def render_dashboard(report, template):
    # "</" is escaped so text from the capture can never close the <script> tag
    return template.replace("/*DATA*/null", json.dumps(report).replace("</", "<\\/"))


def pick_file():
    """File picker for double-click use; None if cancelled or no display."""
    try:
        import tkinter
        from tkinter import filedialog
        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        name = filedialog.askopenfilename(title="Pick a capture file",
                                          filetypes=[("Captures", "*.pcap *.pcapng *.cap"), ("All files", "*.*")])
        root.destroy()
        return name or None
    except Exception:
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Analyse a .pcap/.pcapng capture and show the results on a dashboard.")
    ap.add_argument("file", nargs="?", help="capture file (leave out to pick one in a window)")
    ap.add_argument("--out", default=str(HERE / "reports"), help="folder for the dashboard and JSON")
    ap.add_argument("--no-browser", action="store_true", help="don't open the dashboard when done")
    args = ap.parse_args(argv)

    name = args.file or pick_file()
    if not name:
        ap.error("no capture file given")
    source = Path(name)
    summary, alerts = analyze(source.read_bytes())
    report = {"generated": datetime.now(timezone.utc).isoformat(), "source": source.name,
              "summary": summary, "alerts": alerts}

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{source.stem}-{datetime.now():%Y%m%dT%H%M%S}"
    (out / f"{stem}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    page = out / f"{stem}.html"
    page.write_text(render_dashboard(report, (HERE / "dashboard.html").read_text(encoding="utf-8")), encoding="utf-8")

    print(f"{summary['packets']} packets, {len(summary['hosts'])} hosts, {len(alerts)} findings"
          + (f" ({summary['skipped']} frames not decoded)" if summary["skipped"] else "") + ":")
    for a in alerts:
        print(f"  [{a['severity']}] {a['mitre']:<9} {a['title']}")
    print(f"Dashboard: {page}")
    if not args.no_browser:
        webbrowser.open(page.as_uri())


if __name__ == "__main__":
    main()
