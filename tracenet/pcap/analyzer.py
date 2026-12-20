"""Packet-level protocol, DNS, and passive HTTP metadata extraction."""

from datetime import datetime, timezone
import logging

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, Raw, TCP, UDP  # type: ignore[import-untyped]
from scapy.packet import Packet  # type: ignore[import-untyped]

from tracenet.pcap.schemas import HttpMetadata, PacketRecord

# Suppress noisy Scapy runtime warnings when inspecting offline captures.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

_DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

_HTTP_METHODS = (
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "CONNECT",
    "TRACE",
)
_MAX_HTTP_INSPECT_BYTES = 4096


def _format_timestamp(epoch_value: object) -> str:
    """Convert Scapy's packet timestamp to a UTC ISO-8601 string."""
    try:
        ts_float = float(epoch_value)  # type: ignore[arg-type]
        return datetime.fromtimestamp(ts_float, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return datetime.now(timezone.utc).isoformat()


def _extract_ip_and_protocol(pkt: Packet) -> tuple[str | None, str | None, str]:
    """Extract source/destination addresses and normalized protocol label."""
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif pkt.haslayer(IPv6):
        ipv6_layer = pkt[IPv6]
        src_ip = str(ipv6_layer.src)
        dst_ip = str(ipv6_layer.dst)
    elif pkt.haslayer(ARP):
        arp_layer = pkt[ARP]
        return str(arp_layer.psrc), str(arp_layer.pdst), "ARP"
    else:
        return None, None, "OTHER"

    if pkt.haslayer(TCP):
        return src_ip, dst_ip, "TCP"
    if pkt.haslayer(UDP):
        return src_ip, dst_ip, "UDP"
    if pkt.haslayer(ICMP):
        return src_ip, dst_ip, "ICMP"
    if pkt.haslayer(IPv6) and getattr(pkt[IPv6], "nh", None) == 58:
        return src_ip, dst_ip, "ICMPv6"
    return src_ip, dst_ip, "OTHER"


def _extract_dns(pkt: Packet) -> tuple[str | None, str | None, int | None]:
    """Extract DNS query name, record type, and QR flag (0=query, 1=response)."""
    if not pkt.haslayer(DNS):
        return None, None, None

    qr_raw = getattr(pkt[DNS], "qr", 0)
    try:
        dns_qr = 1 if int(qr_raw) == 1 else 0
    except (TypeError, ValueError):
        dns_qr = 0

    if not pkt.haslayer(DNSQR):
        return None, None, dns_qr

    qname_raw = pkt[DNSQR].qname
    if isinstance(qname_raw, bytes):
        qname = qname_raw.decode("utf-8", errors="replace")
    else:
        qname = str(qname_raw)
    qname = qname.rstrip(".")

    qtype_code = getattr(pkt[DNSQR], "qtype", None)
    qtype = _DNS_QTYPES.get(int(qtype_code), str(qtype_code)) if qtype_code is not None else None
    return (qname or None), qtype, dns_qr


def _parse_http_headers(lines: list[str]) -> dict[str, str]:
    """Parse HTTP/1.x header lines into lowercase-keyed dictionary."""
    headers: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


def _extract_http(pkt: Packet) -> HttpMetadata | None:
    """Passively inspect TCP Raw payload for HTTP/1.x request or response metadata."""
    if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
        return None

    raw_load = bytes(pkt[Raw].load)[:_MAX_HTTP_INSPECT_BYTES]
    if not raw_load:
        return None

    header_block = raw_load.split(b"\r\n\r\n", 1)[0]
    try:
        text = header_block.decode("ascii")
    except UnicodeDecodeError:
        return None

    lines = [line for line in text.split("\r\n") if line]
    if not lines:
        return None

    start_line = lines[0]
    parts = start_line.split(" ", 2)
    if len(parts) < 3:
        return None

    headers = _parse_http_headers(lines[1:])

    if parts[0] in _HTTP_METHODS and parts[2].startswith("HTTP/"):
        return HttpMetadata(
            message_type="request",
            method=parts[0],
            path=parts[1],
            version=parts[2],
            host=headers.get("host"),
            user_agent=headers.get("user-agent"),
            content_type=headers.get("content-type"),
        )

    if parts[0].startswith("HTTP/") and parts[1].isdigit():
        return HttpMetadata(
            message_type="response",
            version=parts[0],
            status_code=int(parts[1]),
            reason=parts[2],
            content_type=headers.get("content-type"),
        )

    return None


def extract_packet_record(pkt: Packet, packet_index: int) -> PacketRecord:
    """Extract normalized packet fields from a Scapy Packet object."""
    src_ip, dst_ip, protocol = _extract_ip_and_protocol(pkt)

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None

    if pkt.haslayer(TCP):
        tcp_layer = pkt[TCP]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        tcp_flags = str(tcp_layer.flags)
    elif pkt.haslayer(UDP):
        udp_layer = pkt[UDP]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)

    dns_query, dns_qtype, dns_qr = _extract_dns(pkt)
    http_metadata = _extract_http(pkt)

    return PacketRecord(
        packet_index=packet_index,
        timestamp=_format_timestamp(getattr(pkt, "time", None)),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_size=len(pkt),
        tcp_flags=tcp_flags,
        dns_query=dns_query,
        dns_qtype=dns_qtype,
        dns_qr=dns_qr,
        http_metadata=http_metadata,
    )
