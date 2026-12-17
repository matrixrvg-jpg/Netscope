"""Unit tests for packet dissection and thread-safe traffic store."""

import unittest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from netscope.dissector import dissect_packet
from netscope.store import TrafficStore


class TestDissector(unittest.TestCase):
    def test_tcp_https_packet(self) -> None:
        pkt = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="172.20.0.2", dst="140.82.121.4")
            / TCP(sport=54321, dport=443)
        )
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.src_ip, "172.20.0.2")
        self.assertEqual(record.dst_ip, "140.82.121.4")
        self.assertEqual(record.ip_version, 4)
        self.assertEqual(record.protocol, "TCP")
        self.assertEqual(record.service, "HTTPS")
        self.assertEqual(record.src_port, 54321)
        self.assertEqual(record.dst_port, 443)
        self.assertIsNone(record.dns_query)
        self.assertGreater(record.length, 0)

    def test_dns_query_packet(self) -> None:
        pkt = (
            IP(src="172.20.0.2", dst="10.255.255.254")
            / UDP(sport=49152, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="GitHub.COM."))
        )
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.protocol, "UDP")
        self.assertEqual(record.service, "DNS")
        self.assertEqual(record.dns_query, "github.com")

    def test_dns_response_does_not_duplicate_query(self) -> None:
        pkt = (
            IP(src="10.255.255.254", dst="172.20.0.2")
            / UDP(sport=53, dport=49152)
            / DNS(qr=1, qd=DNSQR(qname="github.com."))
        )
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.service, "DNS")
        self.assertIsNone(record.dns_query)

    def test_icmp_packet_has_no_ports(self) -> None:
        pkt = IP(src="172.20.0.2", dst="8.8.8.8") / ICMP()
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.protocol, "ICMP")
        self.assertIsNone(record.src_port)
        self.assertIsNone(record.dst_port)
        self.assertIsNone(record.service)

    def test_ipv6_packet(self) -> None:
        pkt = IPv6(src="::1", dst="::1") / TCP(sport=12345, dport=80)
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.ip_version, 6)
        self.assertEqual(record.protocol, "TCP")
        self.assertEqual(record.service, "HTTP")

    def test_non_ip_packet_returns_none(self) -> None:
        pkt = Ether() / ARP()
        self.assertIsNone(dissect_packet(pkt))


class TestTrafficStore(unittest.TestCase):
    def test_circular_buffer_eviction_and_totals(self) -> None:
        store = TrafficStore(max_recent=3)
        for i in range(5):
            pkt = IP(src=f"10.0.0.{i}", dst="8.8.8.8") / UDP(sport=5000 + i, dport=53) / DNS(
                qr=0, qd=DNSQR(qname=f"site{i}.example.com")
            )
            record = dissect_packet(pkt)
            assert record is not None
            store.record(record)

        recent = store.get_recent_packets(limit=10)
        self.assertEqual(len(recent), 3)
        # Newest first
        self.assertEqual(recent[0].src_ip, "10.0.0.4")
        self.assertEqual(recent[-1].src_ip, "10.0.0.2")

        stats = store.get_stats(top_n=5)
        self.assertEqual(stats.total_packets, 5)
        self.assertEqual(stats.recent_buffer_size, 3)
        self.assertEqual(stats.recent_buffer_capacity, 3)
        self.assertEqual(stats.protocol_counts, {"UDP": 5})
        self.assertEqual(stats.service_counts, {"DNS": 5})
        self.assertEqual(stats.top_talkers[0].ip, "8.8.8.8")
        self.assertEqual(stats.top_talkers[0].packet_count, 5)

    def test_loopback_not_double_counted(self) -> None:
        store = TrafficStore(max_recent=10)
        pkt = IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=1111, dport=8000)
        record = dissect_packet(pkt)
        assert record is not None
        store.record(record)
        stats = store.get_stats()
        self.assertEqual(len(stats.top_talkers), 1)
        self.assertEqual(stats.top_talkers[0].packet_count, 1)


if __name__ == "__main__":
    unittest.main()
