"""Thread-safe circular buffer and aggregated traffic statistics store."""

from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import heapq
import threading

from netscope.models import DomainStat, PacketRecord, TalkerStat, TrafficStats


class TrafficStore:
    """Bounded, thread-safe in-memory store for captured packets and live stats."""

    def __init__(
        self,
        max_recent: int = 500,
        max_talkers: int = 10_000,
        max_domains: int = 10_000,
    ) -> None:
        if max_recent < 1:
            raise ValueError("max_recent must be at least 1")
        if max_talkers < 1:
            raise ValueError("max_talkers must be at least 1")
        if max_domains < 1:
            raise ValueError("max_domains must be at least 1")
        self._lock = threading.Lock()
        self._max_recent = max_recent
        self._max_talkers = max_talkers
        self._max_domains = max_domains
        self._recent: deque[PacketRecord] = deque(maxlen=max_recent)
        self._recent_dns: deque[PacketRecord] = deque(maxlen=max_recent)
        self._recent_tls: deque[PacketRecord] = deque(maxlen=max_recent)
        self._protocol_counts: Counter[str] = Counter()
        self._service_counts: Counter[str] = Counter()
        # Paired LRU maps keep memory bounded and prevent count/metadata drift on eviction.
        self._talkers: OrderedDict[str, tuple[int, int]] = OrderedDict()
        self._domains: OrderedDict[str, tuple[int, datetime]] = OrderedDict()
        self._total_packets = 0
        self._total_bytes = 0
        self._started_at = datetime.now(timezone.utc)

    def record(self, packet: PacketRecord) -> None:
        """Record one dissected packet into the ring buffer and bounded stats maps."""
        with self._lock:
            self._recent.append(packet)
            self._total_packets += 1
            self._total_bytes += packet.length
            self._protocol_counts[packet.protocol] += 1
            if packet.service:
                self._service_counts[packet.service] += 1

            # Avoid double-counting when source and destination are identical (e.g. loopback).
            ips = {packet.src_ip, packet.dst_ip}
            for ip in ips:
                prev_talker = self._talkers.get(ip)
                if prev_talker is None:
                    if len(self._talkers) >= self._max_talkers:
                        self._talkers.popitem(last=False)
                    self._talkers[ip] = (1, packet.length)
                else:
                    self._talkers[ip] = (prev_talker[0] + 1, prev_talker[1] + packet.length)
                    self._talkers.move_to_end(ip)

            seen_domains: set[str] = set()
            if packet.dns_query:
                self._recent_dns.append(packet)
                seen_domains.add(packet.dns_query)
            if packet.tls_sni:
                self._recent_tls.append(packet)
                seen_domains.add(packet.tls_sni)
            for domain in seen_domains:
                prev_domain = self._domains.get(domain)
                if prev_domain is None:
                    if len(self._domains) >= self._max_domains:
                        self._domains.popitem(last=False)
                    self._domains[domain] = (1, packet.timestamp)
                else:
                    self._domains[domain] = (prev_domain[0] + 1, packet.timestamp)
                    self._domains.move_to_end(domain)

    def get_recent_packets(
        self,
        limit: int = 50,
        protocol: str | None = None,
        ip: str | None = None,
    ) -> list[PacketRecord]:
        """Return the newest captured packets matching optional filters (newest first)."""
        proto_upper = protocol.upper() if protocol else None
        with self._lock:
            items = list(reversed(self._recent))

        if proto_upper:
            items = [p for p in items if p.protocol.upper() == proto_upper]
        if ip:
            items = [p for p in items if p.src_ip == ip or p.dst_ip == ip]
        return items[:limit]

    def get_recent_dns(self, limit: int = 50) -> list[PacketRecord]:
        """Return the newest DNS query packets (newest first)."""
        with self._lock:
            items = list(reversed(self._recent_dns))
        return items[:limit]

    def get_recent_tls(self, limit: int = 50) -> list[PacketRecord]:
        """Return the newest TLS ClientHello packets with SNI (newest first)."""
        with self._lock:
            items = list(reversed(self._recent_tls))
        return items[:limit]

    def get_stats(self, top_n: int = 10) -> TrafficStats:
        """Return a consistent snapshot of aggregated traffic statistics."""
        now = datetime.now(timezone.utc)
        with self._lock:
            uptime = max((now - self._started_at).total_seconds(), 0.0)
            pps = round(self._total_packets / uptime, 2) if uptime > 0 else 0.0
            top_talkers = [
                TalkerStat(
                    ip=ip,
                    packet_count=pkt_count,
                    byte_count=byte_count,
                )
                for ip, (pkt_count, byte_count) in heapq.nlargest(
                    top_n,
                    self._talkers.items(),
                    key=lambda item: item[1][1],
                )
            ]
            top_domains = [
                DomainStat(
                    domain=domain,
                    query_count=count,
                    last_seen=last_seen,
                )
                for domain, (count, last_seen) in heapq.nlargest(
                    top_n,
                    self._domains.items(),
                    key=lambda item: item[1][0],
                )
            ]
            return TrafficStats(
                started_at=self._started_at,
                uptime_seconds=round(uptime, 2),
                total_packets=self._total_packets,
                total_bytes=self._total_bytes,
                packets_per_second=pps,
                protocol_counts=dict(self._protocol_counts),
                service_counts=dict(self._service_counts),
                top_talkers=top_talkers,
                top_domains=top_domains,
                recent_buffer_size=len(self._recent),
                recent_buffer_capacity=self._max_recent,
            )

    def reset(self) -> None:
        """Clear all buffered packets and reset counters."""
        with self._lock:
            self._recent.clear()
            self._recent_dns.clear()
            self._recent_tls.clear()
            self._protocol_counts.clear()
            self._service_counts.clear()
            self._talkers.clear()
            self._domains.clear()
            self._total_packets = 0
            self._total_bytes = 0
            self._started_at = datetime.now(timezone.utc)
