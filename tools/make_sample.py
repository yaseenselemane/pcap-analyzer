"""Builds samples/sample.pcap: about 20 minutes of made-up traffic on a small office network.

Normal web, DNS and NTP traffic, plus one of each thing the analyzer should catch: a port scan,
a ping sweep, ARP spoofing, an FTP login, an HTTP Basic login, a Telnet session and DNS tunnelling.
All addresses are private or documentation ranges; nothing comes from a real network.
Checksums are left at zero (the analyzer doesn't need them).
"""
import random
import socket
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"
T0 = 1765363200.0  # a fixed start time so the sample is the same every run
rng = random.Random(7)

MACS = {}


def mac_of(ip):
    if ip not in MACS:
        MACS[ip] = bytes([0x02, 0x00, 0x5E, 0x10, rng.randrange(256), rng.randrange(256)])  # locally administered
    return MACS[ip]


GW = "192.168.50.1"
LAPTOPS = ["192.168.50.21", "192.168.50.22", "192.168.50.23", "192.168.50.24"]
PRINTER, NAS, ATTACKER = "192.168.50.40", "192.168.50.50", "192.168.50.66"
WEB = ["203.0.113.10", "203.0.113.25", "198.51.100.7", "198.51.100.44"]
DNS_SERVER, NTP = "192.168.50.1", "198.51.100.123"
SITES = ["news.example.com", "mail.example.org", "cdn.example.net", "docs.example.com", "api.example.org",
         "video.example.net", "shop.example.com", "updates.example.org"]

packets = []


def eth(src_ip, dst_ip, etype, payload, src_mac=None):
    dst = mac_of(GW) if not dst_ip.startswith("192.168.50.") else mac_of(dst_ip)
    src = src_mac or (mac_of(GW) if not src_ip.startswith("192.168.50.") else mac_of(src_ip))
    return dst + src + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, payload):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), rng.randrange(65536), 0x4000, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head + payload


def tcp(t, src, sport, dst, dport, flags, data=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, rng.randrange(2**32), rng.randrange(2**32), 5 << 4, flags,
                      64240, 0, 0) + data
    packets.append((t, eth(src, dst, 0x0800, ipv4(src, dst, 6, seg))))


def udp(t, src, sport, dst, dport, data):
    dgram = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    packets.append((t, eth(src, dst, 0x0800, ipv4(src, dst, 17, dgram))))


def icmp_echo(t, src, dst, reply=False):
    packets.append((t, eth(src, dst, 0x0800, ipv4(src, dst, 1, bytes([0 if reply else 8, 0]) + b"\0" * 38))))


def dns_query(t, client, name, qtype=1):
    tid = rng.randrange(65536)
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    sport = rng.randrange(49152, 65535)
    udp(t, client, sport, DNS_SERVER, 53, struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q)
    udp(t + 0.02, DNS_SERVER, 53, client, sport, struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + q
        + b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, 4) + socket.inet_aton(rng.choice(WEB)))


def session(t, client, server, port, up, down, data=None):
    """A TCP connection: handshake, some data each way, close."""
    sport = rng.randrange(49152, 65535)
    tcp(t, client, sport, server, port, 0x02)
    tcp(t + 0.03, server, port, client, sport, 0x12)
    tcp(t + 0.06, client, sport, server, port, 0x10)
    t += 0.1
    for line in data or []:
        tcp(t, client, sport, server, port, 0x18, line)
        tcp(t + 0.04, server, port, client, sport, 0x18, b"200 OK\r\n" if port != 80 else b"HTTP/1.1 200 OK\r\n\r\n")
        t += 0.3
    for _ in range(up):
        tcp(t, client, sport, server, port, 0x18, bytes(rng.randrange(200, 600)))
        t += 0.05
    for _ in range(down):
        tcp(t, server, port, client, sport, 0x18, bytes(1400))
        t += 0.01
    tcp(t, client, sport, server, port, 0x11)
    tcp(t + 0.03, server, port, client, sport, 0x11)


def arp_reply(t, ip, sender_mac, target_ip):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, sender_mac, socket.inet_aton(ip),
                       mac_of(target_ip), socket.inet_aton(target_ip))
    packets.append((t, mac_of(target_ip) + sender_mac + b"\x08\x06" + body))


# --- normal traffic for 20 minutes ---
for minute in range(20):
    for laptop in LAPTOPS:
        for _ in range(rng.randrange(2, 5)):
            t = T0 + minute * 60 + rng.uniform(0, 58)
            site = rng.choice(SITES)
            dns_query(t, laptop, site)
            session(t + 0.1, laptop, rng.choice(WEB), 443, rng.randrange(3, 10), rng.randrange(10, 60))
    if minute % 5 == 0:
        udp(T0 + minute * 60 + 3, rng.choice(LAPTOPS), 123, NTP, 123, bytes(48))
    session(T0 + minute * 60 + 20, LAPTOPS[1], NAS, 445, 30, 80)  # file share backup
    udp(T0 + minute * 60 + 30, PRINTER, 5353, "224.0.0.251", 5353,
        struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\x08_printer\x04_tcp\x05local\x00\x00\x0c\x00\x01")
    arp_reply(T0 + minute * 60 + 1, GW, mac_of(GW), LAPTOPS[minute % 4])

# --- plain HTTP site with a Basic-auth login (minute 4) ---
dns_query(T0 + 240, LAPTOPS[2], "intranet.example.com")
session(T0 + 240.2, LAPTOPS[2], WEB[3], 80, 2, 10,
        [b"GET /admin HTTP/1.1\r\nHost: intranet.example.com\r\nAuthorization: Basic YWRtaW46c3VtbWVyMjAyNg==\r\n\r\n"])

# --- FTP login to the NAS (minute 6) ---
session(T0 + 360, LAPTOPS[0], NAS, 21, 1, 3, [b"USER backup\r\n", b"PASS Winter2026!\r\n", b"LIST\r\n"])

# --- Telnet to the printer (minute 7) ---
session(T0 + 420, LAPTOPS[3], PRINTER, 23, 15, 15)

# --- attacker: ping sweep (minute 9), then a port scan of the NAS (minute 10) ---
for i in range(1, 60):
    target = f"192.168.50.{i}"
    icmp_echo(T0 + 540 + i * 0.2, ATTACKER, target)
    if target in LAPTOPS + [GW, PRINTER, NAS]:
        icmp_echo(T0 + 540 + i * 0.2 + 0.01, target, ATTACKER, reply=True)
for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900,
                          8080, 8443]):
    tcp(T0 + 600 + i * 0.05, ATTACKER, 40000 + i, NAS, port, 0x02)
    open_port = port in (21, 445, 80)
    tcp(T0 + 600 + i * 0.05 + 0.01, NAS, port, ATTACKER, 40000 + i, 0x12 if open_port else 0x14)

# --- attacker: ARP spoofing the gateway (minute 12-14) ---
for i in range(12):
    arp_reply(T0 + 720 + i * 10, GW, mac_of(ATTACKER), LAPTOPS[i % 4])

# --- DNS tunnelling from one laptop (minute 15-17) ---
for i in range(30):
    chunk = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(48))
    dns_query(T0 + 900 + i * 4, LAPTOPS[1], f"{chunk}.t{i}.exfil-example.net", qtype=16)

packets.sort(key=lambda x: x[0])
OUT.parent.mkdir(exist_ok=True)
with OUT.open("wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for t, frame in packets:
        sec = int(t)
        f.write(struct.pack("<IIII", sec, int((t - sec) * 1e6), len(frame), len(frame)) + frame)
print(f"Wrote {len(packets)} packets to {OUT}")
