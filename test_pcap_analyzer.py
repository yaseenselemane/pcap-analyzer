import json
import socket
import struct
import unittest
from pathlib import Path

import pcap_analyzer as pa

SAMPLE = Path(__file__).resolve().parent / "samples" / "sample.pcap"
MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")


# ---- tiny packet builders ----
def ip4(src, dst, proto, payload):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + payload


def eth(payload, etype=0x0800, src=MAC_A):
    return MAC_B + src + struct.pack("!H", etype) + payload


def tcp(src, dst, sport, dport, flags=0x18, data=b""):
    return eth(ip4(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 0, 0, 0) + data))


def dns_q(name, qtype=1):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + q


def udp(src, dst, sport, dport, data):
    return eth(ip4(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data))


def arp_reply(ip, sender_mac):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, sender_mac, socket.inet_aton(ip),
                       MAC_B, socket.inet_aton("10.0.0.9"))
    return eth(body, 0x0806, sender_mac)


def pcap(frames, magic=0xA1B2C3D4, end="<", linktype=1):
    out = struct.pack(end + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for t, f in frames:
        out += struct.pack(end + "IIII", int(t), int(round((t % 1) * 1e6)), len(f), len(f)) + f
    return out


def packets(frames):
    return [pa.decode(t, 1, f) for t, f in frames]


class ReadTests(unittest.TestCase):
    def test_pcap_little_and_big_endian(self):
        frame = tcp("10.0.0.1", "10.0.0.2", 1234, 80)
        for end, magic in (("<", 0xA1B2C3D4), (">", 0xA1B2C3D4)):
            (t, link, f), = pa.read_packets(pcap([(100.5, frame)], magic, end))
            self.assertEqual((t, link, f), (100.5, 1, frame))

    def test_nanosecond_pcap(self):
        data = struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 7, 500_000_000, 1, 1) + b"x"
        (t, _, _), = pa.read_packets(data)
        self.assertEqual(t, 7.5)

    def test_pcapng(self):
        frame = tcp("10.0.0.1", "10.0.0.2", 1234, 443)

        def block(btype, body):
            body += b"\0" * (-len(body) % 4)
            n = 12 + len(body)
            return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
        shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = block(1, struct.pack("<HHI", 1, 0, 65535))
        ts = 1_700_000_000_250_000
        epb = block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame)
        (t, link, f), = pa.read_packets(shb + idb + epb)
        self.assertEqual((link, f), (1, frame))
        self.assertAlmostEqual(t, 1_700_000_000.25)

    def test_rejects_other_files(self):
        with self.assertRaises(ValueError):
            list(pa.read_packets(b"%PDF-1.7" + b"\0" * 40))


class DecodeTests(unittest.TestCase):
    def test_tcp_over_ipv4(self):
        p = pa.decode(1, 1, tcp("10.0.0.1", "10.0.0.2", 50000, 22, 0x02))
        self.assertEqual((p["proto"], p["src"], p["dst"], p["sport"], p["dport"], p["flags"]),
                         ("TCP", "10.0.0.1", "10.0.0.2", 50000, 22, 0x02))
        self.assertEqual(pa.app_proto(p), "SSH")

    def test_vlan_tag_is_skipped(self):
        inner = tcp("10.0.0.1", "10.0.0.2", 1, 80)
        frame = inner[:12] + b"\x81\x00\x00\x0a" + inner[12:]
        self.assertEqual(pa.decode(1, 1, frame)["dport"], 80)

    def test_ipv6_udp_dns(self):
        q = dns_q("example.com", 28)
        body = struct.pack("!IHBB", 0x60000000, 8 + len(q), 17, 64) + socket.inet_pton(socket.AF_INET6, "fe80::1") \
            + socket.inet_pton(socket.AF_INET6, "fe80::2") + struct.pack("!HHHH", 5000, 53, 8 + len(q), 0) + q
        p = pa.decode(1, 1, eth(body, 0x86DD))
        self.assertEqual((p["src"], p["dns"]), ("fe80::1", {"name": "example.com", "qtype": "AAAA", "response": False}))

    def test_arp(self):
        p = pa.decode(1, 1, arp_reply("10.0.0.1", MAC_A))
        self.assertEqual((p["proto"], p["arp_op"], p["src"], p["src_mac"]), ("ARP", 2, "10.0.0.1", "02:00:00:00:00:01"))

    def test_raw_ip_linktype(self):
        p = pa.decode(1, 101, ip4("10.0.0.1", "10.0.0.2", 1, b"\x08\x00" + b"\0" * 6))
        self.assertEqual((p["proto"], p["icmp_type"]), ("ICMP", 8))

    def test_bad_dns_does_not_crash(self):
        self.assertIsNone(pa.parse_dns(b"\0" * 5))
        self.assertIsNone(pa.parse_dns(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x3fabc"))  # label runs off the end
        self.assertIsNone(pa.parse_dns(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c"))  # pointer loop

    def test_short_frames_are_skipped(self):
        self.assertIsNone(pa.decode(1, 1, b"\0" * 10))
        self.assertIsNone(pa.decode(1, 147, b"\0" * 60))  # unknown link type

    def test_local_addresses(self):
        self.assertTrue(pa.is_private("192.168.1.5"))
        self.assertTrue(pa.is_private("fe80::1"))
        self.assertFalse(pa.is_private("8.8.8.8"))
        self.assertFalse(pa.is_private("203.0.113.10"))  # documentation range: treated as internet


class DetectTests(unittest.TestCase):
    def rules(self, frames):
        return [a["rule"] for a in pa.detect(packets(frames))]

    def test_port_scan_threshold(self):
        syns = [(i * 0.1, tcp("10.0.0.66", "10.0.0.5", 40000, 1 + i, 0x02)) for i in range(pa.SCAN_PORTS)]
        self.assertEqual(self.rules(syns), ["port-scan"])
        self.assertEqual(self.rules(syns[:-1]), [])  # one port short

    def test_slow_scan_outside_window_is_not_flagged(self):
        syns = [(i * 10.0, tcp("10.0.0.66", "10.0.0.5", 40000, 1 + i, 0x02)) for i in range(pa.SCAN_PORTS)]
        self.assertEqual(self.rules(syns), [])

    def test_ping_sweep(self):
        pings = [(i, eth(ip4("10.0.0.66", f"10.0.0.{i}", 1, b"\x08\x00" + b"\0" * 6))) for i in range(1, pa.SWEEP_HOSTS + 1)]
        self.assertEqual(self.rules(pings), ["ping-sweep"])

    def test_arp_spoof_needs_two_macs(self):
        normal = [(i, arp_reply("10.0.0.1", MAC_A)) for i in range(5)]
        self.assertEqual(self.rules(normal), [])
        self.assertEqual(self.rules(normal + [(9, arp_reply("10.0.0.1", MAC_B))]), ["arp-spoof"])

    def test_ftp_password_is_masked(self):
        frames = [(1, tcp("10.0.0.2", "10.0.0.5", 5000, 21, data=b"USER bob\r\n")),
                  (2, tcp("10.0.0.2", "10.0.0.5", 5000, 21, data=b"PASS hunter2\r\n"))]
        a, = pa.detect(packets(frames))
        self.assertEqual(a["evidence"], ["USER bob", "PASS *******"])
        self.assertNotIn("hunter2", json.dumps(a))

    def test_http_basic_auth(self):
        req = b"GET / HTTP/1.1\r\nAuthorization: Basic Ym9iOnNlY3JldA==\r\n\r\n"
        a, = pa.detect(packets([(1, tcp("10.0.0.2", "203.0.113.1", 5000, 80, data=req))]))
        self.assertEqual(a["rule"], "cleartext-creds")
        self.assertNotIn("Ym9iOnNlY3JldA", json.dumps(a))

    def test_telnet_needs_data_not_just_a_syn(self):
        self.assertEqual(self.rules([(1, tcp("10.0.0.2", "10.0.0.7", 5000, 23, data=b"login: admin\r\n"))]), ["telnet"])
        self.assertEqual(self.rules([(1, tcp("10.0.0.2", "10.0.0.7", 5000, 23, 0x02))]), [])  # e.g. one probe of a scan

    def test_dns_tunnel_long_label_and_normal_lookups(self):
        long = "a" * pa.TUNNEL_LABEL
        self.assertEqual(self.rules([(1, udp("10.0.0.2", "10.0.0.1", 5000, 53, dns_q(f"{long}.evil.example")))]), ["dns-tunnel"])
        normal = [(i, udp("10.0.0.2", "10.0.0.1", 5000, 53, dns_q(f"www{i % 3}.example.com"))) for i in range(30)]
        self.assertEqual(self.rules(normal), [])

    def test_high_findings_come_first(self):
        frames = [(1, tcp("10.0.0.2", "10.0.0.7", 5000, 23, data=b"x"))] + \
                 [(i * 0.1, tcp("10.0.0.66", "10.0.0.5", 40000, 1 + i, 0x02)) for i in range(20)]
        self.assertEqual(self.rules(frames), ["port-scan", "telnet"])


class SampleAndRenderTests(unittest.TestCase):
    def test_sample_capture_finds_every_planted_problem(self):
        summary, alerts = pa.analyze(SAMPLE.read_bytes())
        self.assertGreater(summary["packets"], 10000)
        self.assertEqual(summary["skipped"], 0)
        self.assertEqual(sorted(a["rule"] for a in alerts),
                         ["arp-spoof", "cleartext-creds", "cleartext-creds", "dns-tunnel", "ping-sweep", "port-scan", "telnet"])
        self.assertEqual(sum(b[1] for b in summary["timeline"]), summary["packets"])
        self.assertNotIn("Winter2026", json.dumps(alerts))

    def test_empty_capture(self):
        summary, alerts = pa.analyze(pcap([]))
        self.assertEqual((summary["packets"], alerts), (0, []))

    def test_dashboard_escapes_script_close(self):
        page = pa.render_dashboard({"x": "</script><b>"}, "<script>const D = /*DATA*/null;</script>")
        self.assertEqual(page.count("</script>"), 1)


if __name__ == "__main__":
    unittest.main()
