"""Unit tests for packet dissection and thread-safe traffic store."""

import unittest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netscope.dissector import dissect_packet, extract_tls_sni
from netscope.store import TrafficStore


def _build_tls_client_hello(
    hostname: str | bytes,
    *,
    record_version: bytes = b"\x03\x01",
    client_version: bytes = b"\x03\x03",
    session_id: bytes = b"\xaa" * 32,
    extra_prefix_ext: bytes = b"",
    declared_extra_len: int = 0,
    trailing_truncated_ext: bytes = b"",
    handshake_type: int = 0x01,
    name_type: int = 0x00,
) -> bytes:
    """Build a synthetic TLS ClientHello (or other handshake) record for testing."""
    host_bytes = hostname.encode("ascii") if isinstance(hostname, str) else hostname
    sni_entry = bytes([name_type]) + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list

    extensions = extra_prefix_ext + sni_ext + trailing_truncated_ext
    extensions_block = (
        (len(extensions) + declared_extra_len).to_bytes(2, "big") + extensions
    )

    cipher_suites = b"\x13\x01\x13\x02\xc0\x2f"
    body = (
        client_version
        + b"\x01" * 32  # random
        + bytes([len(session_id)])
        + session_id
        + len(cipher_suites).to_bytes(2, "big")
        + cipher_suites
        + b"\x01\x00"  # compression methods: null
        + extensions_block
    )
    hs_len = len(body) + declared_extra_len
    handshake = bytes([handshake_type]) + hs_len.to_bytes(3, "big") + body
    rec_len = len(handshake) + declared_extra_len
    return b"\x16" + record_version + rec_len.to_bytes(2, "big") + handshake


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

    def test_tls_client_hello_sni_https(self) -> None:
        payload = _build_tls_client_hello(
            "GitHub.COM.",
            # Preceding GREASE/dummy extension to ensure extension walking works.
            extra_prefix_ext=b"\x00\x0b\x00\x02\x01\x00",
        )
        pkt = IP(src="172.20.0.2", dst="140.82.121.4") / TCP(sport=54321, dport=443) / Raw(payload)
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.service, "HTTPS")
        self.assertEqual(record.tls_sni, "github.com")
        self.assertIsNone(record.dns_query)

    def test_tls_client_hello_on_custom_port_sets_tls_service(self) -> None:
        payload = _build_tls_client_hello("api.internal.example")
        pkt = IP(src="10.0.0.5", dst="10.0.0.10") / TCP(sport=45000, dport=9443) / Raw(payload)
        record = dissect_packet(pkt)
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.service, "TLS")
        self.assertEqual(record.tls_sni, "api.internal.example")

    def test_tls_sni_from_segmented_first_tcp_packet(self) -> None:
        # Simulate a large TLS 1.3 ClientHello (e.g., ML-KEM key share) split across segments.
        truncated_key_share = b"\x00\x33\x04\x00" + b"\x55" * 100
        payload = _build_tls_client_hello(
            "example.org",
            declared_extra_len=900,
            trailing_truncated_ext=truncated_key_share,
        )
        self.assertEqual(extract_tls_sni(payload), "example.org")

    def test_tls_sni_rejects_non_client_hello_and_malformed_inputs(self) -> None:
        # ServerHello (handshake_type=0x02) must return None.
        server_hello = _build_tls_client_hello("example.com", handshake_type=0x02)
        self.assertIsNone(extract_tls_sni(server_hello))

        # Bare IPv4 literal in SNI is forbidden by RFC 6066.
        ip_literal = _build_tls_client_hello("140.82.121.4")
        self.assertIsNone(extract_tls_sni(ip_literal))

        # Invalid/non-ASCII hostname bytes must return None without crashing.
        bad_bytes = _build_tls_client_hello(b"\xff\xfeexample.com")
        self.assertIsNone(extract_tls_sni(bad_bytes))

        # Unknown name_type (not host_name 0x00) must return None.
        wrong_name_type = _build_tls_client_hello("example.com", name_type=0x01)
        self.assertIsNone(extract_tls_sni(wrong_name_type))

        # Truncated records, random bytes, and odd cipher_suites length must return None.
        self.assertIsNone(extract_tls_sni(b""))
        self.assertIsNone(extract_tls_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        self.assertIsNone(extract_tls_sni(b"\x16\x03\x01\x00\x05\x01\x00"))
        valid = bytearray(_build_tls_client_hello("example.com"))
        # Corrupt cipher_suites_len (offset: 5 rec + 4 hs + 2 ver + 32 rand + 1 sid_len + 32 sid = 76)
        valid[76] = 0x00
        valid[77] = 0x03  # odd length
        self.assertIsNone(extract_tls_sni(bytes(valid)))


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

    def test_tls_sni_recorded_in_recent_tls_and_top_domains(self) -> None:
        store = TrafficStore(max_recent=10)
        tls_pkt = dissect_packet(
            IP(src="10.0.0.2", dst="140.82.121.4")
            / TCP(sport=50001, dport=443)
            / Raw(_build_tls_client_hello("github.com"))
        )
        assert tls_pkt is not None
        store.record(tls_pkt)

        # Synthetic record carrying both matching DNS and TLS domain should count once.
        both_pkt = tls_pkt.model_copy(update={"dns_query": "github.com"})
        store.record(both_pkt)

        recent_tls = store.get_recent_tls(limit=10)
        self.assertEqual(len(recent_tls), 2)
        self.assertEqual(recent_tls[0].tls_sni, "github.com")

        stats = store.get_stats()
        self.assertEqual(stats.top_domains[0].domain, "github.com")
        self.assertEqual(stats.top_domains[0].query_count, 2)

        store.reset()
        self.assertEqual(store.get_recent_tls(limit=10), [])


if __name__ == "__main__":
    unittest.main()
