"""Dissect raw Scapy packets into clean, JSON-ready PacketRecord models."""

from datetime import datetime, timezone
import time

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.packet import Packet

from netscope.models import PacketRecord

# Common port-to-service names for human-readable output.
PORT_SERVICES: dict[int, str] = {
    22: "SSH",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP",
    853: "DoT",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    5353: "mDNS",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _extract_dns_query(pkt: Packet) -> str | None:
    """Return the queried domain name if the packet is a DNS query, else None."""
    if not pkt.haslayer(DNS):
        return None
    dns_layer = pkt[DNS]
    # qr == 0 indicates a DNS query (qr == 1 is a response).
    if getattr(dns_layer, "qr", 1) != 0 or not pkt.haslayer(DNSQR):
        return None
    raw_qname = getattr(pkt[DNSQR], "qname", None)
    if not raw_qname:
        return None
    if isinstance(raw_qname, bytes):
        if len(raw_qname) > 512:
            return None
        domain = raw_qname.decode("utf-8", errors="replace")
    else:
        domain = str(raw_qname)
        if len(domain) > 512:
            return None
    domain = domain.strip().rstrip(".").lower()
    if not domain or len(domain) > 253 or ".." in domain:
        return None
    if any(not label or len(label) > 63 for label in domain.split(".")):
        return None
    return domain


def _is_valid_hostname(value: str) -> bool:
    """Return True if value looks like a safe ASCII hostname (not an IP or garbage)."""
    if not value or len(value) > 253 or ".." in value:
        return False
    labels = value.split(".")
    # Reject bare IPv4 literals (RFC 6066 forbids IP addresses in SNI host_name).
    if all(label.isdigit() for label in labels):
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def extract_tls_sni(data: bytes) -> str | None:
    """Extract the plaintext SNI hostname from a TLS ClientHello record, else None.

    Parses TLS Handshake (0x16) / ClientHello (0x01) records safely with strict
    bounds checking, including when a large TLS 1.3 ClientHello is split across
    multiple TCP segments and only the opening segment is present.
    """
    # Minimum TLS record header (5 bytes) + handshake header (4 bytes).
    if len(data) < 9:
        return None
    # ContentType must be Handshake (0x16), legacy version 3.0-3.4 (SSL 3.0-TLS 1.3).
    if data[0] != 0x16 or data[1] != 0x03 or data[2] > 0x04:
        return None

    record_len = int.from_bytes(data[3:5], "big")
    if record_len < 4:
        return None
    record_end = min(5 + record_len, len(data))

    # HandshakeType must be ClientHello (0x01).
    if data[5] != 0x01:
        return None
    handshake_len = int.from_bytes(data[6:9], "big")
    if handshake_len < 38:
        return None
    hs_end = min(9 + handshake_len, record_end)

    pos = 9
    # ClientHello legacy_version (2 bytes) + random (32 bytes).
    if pos + 34 > hs_end:
        return None
    if data[pos] != 0x03 or data[pos + 1] > 0x04:
        return None
    pos += 34

    # legacy_session_id: 1-byte length prefix + bytes.
    if pos + 1 > hs_end:
        return None
    session_id_len = data[pos]
    pos += 1 + session_id_len

    # cipher_suites: 2-byte length prefix (must be even) + bytes.
    if pos + 2 > hs_end:
        return None
    cipher_suites_len = int.from_bytes(data[pos : pos + 2], "big")
    if cipher_suites_len % 2 != 0:
        return None
    pos += 2 + cipher_suites_len

    # legacy_compression_methods: 1-byte length prefix + bytes.
    if pos + 1 > hs_end:
        return None
    compression_len = data[pos]
    pos += 1 + compression_len

    # extensions: 2-byte total length prefix + list of (type, length, data).
    if pos + 2 > hs_end:
        return None
    extensions_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    ext_total_end = min(pos + extensions_len, hs_end)

    while pos + 4 <= ext_total_end:
        ext_type = int.from_bytes(data[pos : pos + 2], "big")
        ext_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
        pos += 4
        ext_end = pos + ext_len
        if ext_end > ext_total_end:
            break

        if ext_type == 0x0000:  # server_name extension (RFC 6066)
            if pos + 2 > ext_end:
                return None
            sni_list_len = int.from_bytes(data[pos : pos + 2], "big")
            sni_pos = pos + 2
            sni_list_end = sni_pos + sni_list_len
            if sni_list_end > ext_end:
                return None

            while sni_pos + 3 <= sni_list_end:
                name_type = data[sni_pos]
                name_len = int.from_bytes(data[sni_pos + 1 : sni_pos + 3], "big")
                sni_pos += 3
                if sni_pos + name_len > sni_list_end:
                    return None
                if name_type == 0x00:  # host_name
                    raw_host = data[sni_pos : sni_pos + name_len]
                    try:
                        host = raw_host.decode("ascii").strip().rstrip(".").lower()
                    except UnicodeDecodeError:
                        return None
                    return host if _is_valid_hostname(host) else None
                sni_pos += name_len
            return None

        pos = ext_end

    return None


def _extract_tls_sni(pkt: Packet) -> str | None:
    """Return the TLS ClientHello SNI hostname from a TCP packet, else None."""
    if TCP not in pkt:
        return None
    tcp_payload = pkt[TCP].payload
    if not tcp_payload:
        return None
    raw_bytes = bytes(tcp_payload)
    # Fast reject before running full TLS ClientHello parser.
    if len(raw_bytes) < 9 or raw_bytes[0] != 0x16:
        return None
    return extract_tls_sni(raw_bytes)


def _infer_service(
    pkt: Packet,
    src_port: int | None,
    dst_port: int | None,
    dns_query: str | None,
    tls_sni: str | None,
) -> str | None:
    """Infer an application-layer service name from Scapy layers or well-known ports."""
    if dns_query is not None or pkt.haslayer(DNS):
        return "DNS"
    if dst_port in PORT_SERVICES:
        return PORT_SERVICES[dst_port]
    if src_port in PORT_SERVICES:
        return PORT_SERVICES[src_port]
    if tls_sni is not None:
        return "TLS"
    return None


def _packet_timestamp(pkt: Packet) -> datetime:
    """Convert a Scapy packet timestamp (or current time fallback) to UTC datetime."""
    raw_time = getattr(pkt, "time", None)
    epoch = float(raw_time) if raw_time is not None else time.time()
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def dissect_packet(pkt: Packet) -> PacketRecord | None:
    """Convert a Scapy packet into a PacketRecord, or None for non-IP frames."""
    if IP in pkt:
        ip_layer = pkt[IP]
        ip_version = 4
    elif IPv6 in pkt:
        ip_layer = pkt[IPv6]
        ip_version = 6
    else:
        return None

    src_port: int | None = None
    dst_port: int | None = None

    if TCP in pkt:
        protocol = "TCP"
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
    elif UDP in pkt:
        protocol = "UDP"
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)
    elif ICMP in pkt:
        protocol = "ICMP"
    elif ICMPv6EchoRequest in pkt or ICMPv6EchoReply in pkt or (
        ip_version == 6 and getattr(ip_layer, "nh", None) == 58
    ):
        protocol = "ICMPv6"
    else:
        protocol = f"IPv{ip_version}"

    dns_query = _extract_dns_query(pkt)
    tls_sni = _extract_tls_sni(pkt)
    service = _infer_service(pkt, src_port, dst_port, dns_query, tls_sni)

    return PacketRecord(
        timestamp=_packet_timestamp(pkt),
        src_ip=str(ip_layer.src),
        dst_ip=str(ip_layer.dst),
        ip_version=ip_version,
        protocol=protocol,
        service=service,
        src_port=src_port,
        dst_port=dst_port,
        length=len(pkt),
        dns_query=dns_query,
        tls_sni=tls_sni,
    )
