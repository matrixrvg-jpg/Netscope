"""Pydantic models representing dissected packets and traffic statistics."""

from datetime import datetime
from pydantic import BaseModel, Field


class PacketRecord(BaseModel):
    """Human-readable representation of a single captured IP packet."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    ip_version: int = Field(ge=4, le=6)
    protocol: str
    service: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    length: int = Field(ge=0)
    dns_query: str | None = None
    tls_sni: str | None = None


class TalkerStat(BaseModel):
    """Traffic volume attributed to a single IP address."""

    ip: str
    packet_count: int = Field(ge=0)
    byte_count: int = Field(ge=0)


class DomainStat(BaseModel):
    """Lookup count and recency for a domain seen in DNS queries or TLS SNI."""

    domain: str
    query_count: int = Field(ge=0)
    last_seen: datetime


class TrafficStats(BaseModel):
    """Aggregated live traffic statistics."""

    started_at: datetime
    uptime_seconds: float = Field(ge=0.0)
    total_packets: int = Field(ge=0)
    total_bytes: int = Field(ge=0)
    packets_per_second: float = Field(ge=0.0)
    protocol_counts: dict[str, int]
    service_counts: dict[str, int]
    top_talkers: list[TalkerStat]
    top_domains: list[DomainStat]
    recent_buffer_size: int = Field(ge=0)
    recent_buffer_capacity: int = Field(ge=1)


class InterfaceInfo(BaseModel):
    """Network interface metadata and assigned IP addresses."""

    name: str
    is_up: bool
    addresses: list[str]


class CaptureStatus(BaseModel):
    """Current background packet sniffer state."""

    is_running: bool
    iface: str | None = None
    bpf_filter: str | None = None
    last_error: str | None = None


class CaptureStartRequest(BaseModel):
    """Optional configuration overrides when starting packet capture."""

    iface: str | None = None
    bpf_filter: str | None = "ip or ip6"
o

class ResetResponse(BaseModel):
    """Confirmation returned after clearing stored traffic statistics."""

    status: str = "ok"
