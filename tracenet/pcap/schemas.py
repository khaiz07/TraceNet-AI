"""Pydantic schemas for PCAP packet extraction, flows, and traffic summaries."""

from pydantic import BaseModel, Field


class HttpMetadata(BaseModel):
    """HTTP metadata extracted passively from TCP payloads."""

    message_type: str  # "request" or "response"
    method: str | None = None
    path: str | None = None
    host: str | None = None
    user_agent: str | None = None
    status_code: int | None = None
    reason: str | None = None
    content_type: str | None = None
    version: str | None = None


class PacketRecord(BaseModel):
    """Normalized packet metadata extracted from a capture file."""

    packet_index: int
    timestamp: str
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str
    packet_size: int
    tcp_flags: str | None = None
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_qr: int | None = None
    http_metadata: HttpMetadata | None = None


class TopIpStat(BaseModel):
    """Packet and byte counters for an IP address."""

    ip: str
    packets_sent: int
    packets_received: int
    total_packets: int
    total_bytes: int


class TopPortStat(BaseModel):
    """Packet and byte counters for a destination port."""

    port: int
    protocol: str
    packet_count: int
    total_bytes: int


class FlowRecord(BaseModel):
    """Aggregated 5-tuple network communication flow."""

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str
    packet_count: int
    total_bytes: int
    first_seen: str
    last_seen: str


class TrafficSummary(BaseModel):
    """Aggregated traffic summary computed from real capture packets."""

    total_packets: int = 0
    total_bytes: int = 0
    unique_src_ips: int = 0
    unique_dst_ips: int = 0
    protocol_distribution: dict[str, int] = Field(default_factory=dict)
    top_communicating_ips: list[TopIpStat] = Field(default_factory=list)
    top_destination_ports: list[TopPortStat] = Field(default_factory=list)


class PcapUploadResponse(BaseModel):
    """Response returned after uploading and analyzing a PCAP/PCAPNG file."""

    analysis_id: str
    filename: str
    file_size_bytes: int
    created_at: str
    summary: TrafficSummary
    flow_count: int


class PcapSummaryResponse(BaseModel):
    """Response returned by GET /api/pcap/{analysis_id}/summary."""

    analysis_id: str
    filename: str
    file_size_bytes: int
    created_at: str
    capture_start: str | None = None
    capture_end: str | None = None
    summary: TrafficSummary
    flow_count: int
    flows: list[FlowRecord] = Field(default_factory=list)


class PcapPacketsResponse(BaseModel):
    """Paginated packet list returned by GET /api/pcap/{analysis_id}/packets."""

    analysis_id: str
    total_packets: int
    limit: int
    offset: int
    packets: list[PacketRecord] = Field(default_factory=list)
