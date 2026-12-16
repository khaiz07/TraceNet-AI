"""Tests for the Phase 2 PCAP analysis engine, storage, and API endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from scapy.all import (  # type: ignore[import-untyped]
    DNS,
    DNSQR,
    Ether,
    IP,
    PcapNgWriter,
    Raw,
    TCP,
    UDP,
    wrpcap,
)

from tracenet.backend.main import create_app
from tracenet.config import Settings, get_settings
from tracenet.pcap.processor import (
    CaptureTooLargeError,
    InvalidCaptureError,
    analyze_capture_file,
    build_safe_upload_path,
)


def _build_synthetic_packets() -> list:
    """Create deterministic synthetic TCP, HTTP, and UDP/DNS packets."""
    pkt1 = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51500, dport=80, flags="S")
    )
    pkt1.time = 1700000001.0

    pkt2 = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51500, dport=80, flags="PA")
        / Raw(b"GET /login HTTP/1.1\r\nHost: example.com\r\nUser-Agent: TraceNetTest\r\n\r\n")
    )
    pkt2.time = 1700000002.0

    pkt3 = (
        Ether()
        / IP(src="93.184.216.34", dst="192.168.1.10")
        / TCP(sport=80, dport=51500, flags="PA")
        / Raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
    )
    pkt3.time = 1700000003.0

    pkt4 = (
        Ether()
        / IP(src="192.168.1.20", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="suspicious.example.org", qtype="A"))
    )
    pkt4.time = 1700000004.0

    return [pkt1, pkt2, pkt3, pkt4]


@pytest.fixture()
def synthetic_pcap(tmp_path: Path) -> Path:
    """Write a small synthetic .pcap file and return its path."""
    pcap_path = tmp_path / "sample.pcap"
    wrpcap(str(pcap_path), _build_synthetic_packets())
    return pcap_path


@pytest.fixture()
def synthetic_pcapng(tmp_path: Path) -> Path:
    """Write a small synthetic .pcapng file and return its path."""
    pcapng_path = tmp_path / "sample.pcapng"
    writer = PcapNgWriter(str(pcapng_path))
    for pkt in _build_synthetic_packets():
        writer.write(pkt)
    writer.close()
    return pcapng_path


@pytest.fixture()
def api_client(tmp_path: Path) -> TestClient:
    """Provide a FastAPI TestClient isolated to temporary data directories."""
    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "test_tracenet.db",
        upload_dir=tmp_path / "data" / "uploads",
        max_upload_size_bytes=1024 * 1024,
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app)


def test_packet_extraction_tcp_udp_dns_http(synthetic_pcap: Path) -> None:
    """Verify TCP, UDP, DNS, HTTP, summary, and flow extraction from a PCAP."""
    packets, summary, flows = analyze_capture_file(synthetic_pcap)

    assert len(packets) == 4
    assert summary.total_packets == 4
    assert summary.total_bytes == sum(p.packet_size for p in packets)
    assert summary.unique_src_ips == 3
    assert summary.unique_dst_ips == 3
    assert summary.protocol_distribution == {"TCP": 3, "UDP": 1}

    # TCP SYN packet
    tcp_syn = packets[0]
    assert tcp_syn.protocol == "TCP"
    assert tcp_syn.src_ip == "192.168.1.10"
    assert tcp_syn.dst_ip == "93.184.216.34"
    assert tcp_syn.src_port == 51500
    assert tcp_syn.dst_port == 80
    assert tcp_syn.tcp_flags == "S"

    # TCP HTTP request & response metadata
    http_req = packets[1]
    assert http_req.http_metadata is not None
    assert http_req.http_metadata.message_type == "request"
    assert http_req.http_metadata.method == "GET"
    assert http_req.http_metadata.path == "/login"
    assert http_req.http_metadata.host == "example.com"

    http_resp = packets[2]
    assert http_resp.http_metadata is not None
    assert http_resp.http_metadata.message_type == "response"
    assert http_resp.http_metadata.status_code == 200

    # UDP + DNS extraction
    dns_pkt = packets[3]
    assert dns_pkt.protocol == "UDP"
    assert dns_pkt.src_port == 53000
    assert dns_pkt.dst_port == 53
    assert dns_pkt.dns_query == "suspicious.example.org"
    assert dns_pkt.dns_qtype == "A"

    # Flows: (192.168.1.10:51500 -> 93.184.216.34:80 TCP) has 2 packets;
    # reverse HTTP response has 1; DNS query has 1.
    assert len(flows) == 3
    assert flows[0].packet_count == 2
    assert flows[0].protocol == "TCP"
    assert flows[0].dst_port == 80

    # Top destination ports
    assert summary.top_destination_ports[0].port == 80
    assert summary.top_destination_ports[0].packet_count == 2


def test_pcapng_parsing(synthetic_pcapng: Path) -> None:
    """Verify PCAPNG captures are parsed identically to PCAP."""
    packets, summary, flows = analyze_capture_file(synthetic_pcapng)
    assert len(packets) == 4
    assert summary.total_packets == 4
    assert len(flows) == 3
    assert packets[3].dns_query == "suspicious.example.org"


def test_empty_pcap_handling(tmp_path: Path, api_client: TestClient) -> None:
    """Verify valid empty PCAP and PCAPNG captures produce 0-packet summaries."""
    empty_pcap = tmp_path / "empty.pcap"
    wrpcap(str(empty_pcap), [])

    packets, summary, flows = analyze_capture_file(empty_pcap)
    assert packets == []
    assert summary.total_packets == 0
    assert summary.total_bytes == 0
    assert flows == []

    response = api_client.post(
        "/api/pcap/upload",
        files={"file": ("empty.pcap", empty_pcap.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["summary"]["total_packets"] == 0
    assert data["flow_count"] == 0


def test_invalid_file_handling(tmp_path: Path, api_client: TestClient) -> None:
    """Reject wrong extensions, 0-byte files, corrupted captures, and oversized files."""
    # Wrong extension
    bad_ext = api_client.post(
        "/api/pcap/upload",
        files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # 0-byte empty file
    zero_bytes = api_client.post(
        "/api/pcap/upload",
        files={"file": ("zero.pcap", b"", "application/octet-stream")},
    )
    assert zero_bytes.status_code == 400

    # Corrupted / non-PCAP content with .pcap extension
    corrupt = api_client.post(
        "/api/pcap/upload",
        files={"file": ("corrupt.pcap", b"not a valid pcap capture at all", "application/octet-stream")},
    )
    assert corrupt.status_code == 400

    # Truncated mid-packet PCAP
    valid_pcap = tmp_path / "valid.pcap"
    wrpcap(str(valid_pcap), _build_synthetic_packets())
    truncated_bytes = valid_pcap.read_bytes()[:40]
    truncated_resp = api_client.post(
        "/api/pcap/upload",
        files={"file": ("truncated.pcap", truncated_bytes, "application/octet-stream")},
    )
    assert truncated_resp.status_code == 400

    # Oversized upload (>1 MB test limit)
    oversized = b"\xd4\xc3\xb2\xa1" + b"\x00" * (1024 * 1024 + 64)
    oversized_resp = api_client.post(
        "/api/pcap/upload",
        files={"file": ("huge.pcap", oversized, "application/octet-stream")},
    )
    assert oversized_resp.status_code == 413

    # Direct processor checks
    corrupt_path = tmp_path / "bad.pcap"
    corrupt_path.write_bytes(b"corrupt")
    with pytest.raises(InvalidCaptureError):
        analyze_capture_file(corrupt_path)


def test_safe_upload_path_prevents_traversal(tmp_path: Path) -> None:
    """Verify build_safe_upload_path rejects traversal outside upload_dir."""
    upload_dir = tmp_path / "data" / "uploads"
    safe = build_safe_upload_path(upload_dir, "abc123", ".pcap")
    assert safe.is_relative_to(upload_dir.resolve())

    with pytest.raises(InvalidCaptureError):
        build_safe_upload_path(upload_dir, "../../outside", ".pcap")


def test_api_upload_summary_and_packets_endpoints(
    synthetic_pcap: Path,
    api_client: TestClient,
) -> None:
    """Verify upload, summary, packet pagination, and 404 responses on the API."""
    upload_resp = api_client.post(
        "/api/pcap/upload",
        files={"file": ("../../evil_name.pcap", synthetic_pcap.read_bytes(), "application/octet-stream")},
    )
    assert upload_resp.status_code == 201
    upload_data = upload_resp.json()
    analysis_id = upload_data["analysis_id"]

    # Path traversal stripped to safe basename in metadata
    assert upload_data["filename"] == "evil_name.pcap"
    assert upload_data["summary"]["total_packets"] == 4
    assert upload_data["flow_count"] == 3

    # Summary endpoint
    summary_resp = api_client.get(f"/api/pcap/{analysis_id}/summary")
    assert summary_resp.status_code == 200
    summary_data = summary_resp.json()
    assert summary_data["analysis_id"] == analysis_id
    assert summary_data["summary"]["protocol_distribution"] == {"TCP": 3, "UDP": 1}
    assert len(summary_data["flows"]) == 3

    # Packets pagination endpoint
    page1 = api_client.get(f"/api/pcap/{analysis_id}/packets?limit=2&offset=0")
    assert page1.status_code == 200
    page1_data = page1.json()
    assert page1_data["total_packets"] == 4
    assert len(page1_data["packets"]) == 2
    assert page1_data["packets"][0]["packet_index"] == 1
    assert page1_data["packets"][1]["http_metadata"]["method"] == "GET"

    page2 = api_client.get(f"/api/pcap/{analysis_id}/packets?limit=2&offset=2")
    assert page2.status_code == 200
    page2_data = page2.json()
    assert len(page2_data["packets"]) == 2
    assert page2_data["packets"][1]["dns_query"] == "suspicious.example.org"

    # Missing analysis_id returns 404
    assert api_client.get("/api/pcap/nonexistent/summary").status_code == 404
    assert api_client.get("/api/pcap/nonexistent/packets").status_code == 404
