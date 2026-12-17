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
        domain = raw_qname.decode("utf-8", errors="replace")
    else:
        domain = str(raw_qname)
    domain = domain.strip().rstrip(".").lower()
    return domain or None


def _infer_service(
    pkt: Packet,
    src_port: int | None,
    dst_port: int | None,
    dns_query: str | None,
) -> str | None:
    """Infer an application-layer service name from Scapy layers or well-known ports."""
    if dns_query is not None or pkt.haslayer(DNS):
        return "DNS"
    if dst_port in PORT_SERVICES:
        return PORT_SERVICES[dst_port]
    if src_port in PORT_SERVICES:
        return PORT_SERVICES[src_port]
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
    service = _infer_service(pkt, src_port, dst_port, dns_query)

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
    )
