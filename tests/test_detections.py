"""Synthetic PCAP-based tests for the Phase 3 threat detection engine and API."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from scapy.all import (  # type: ignore[import-untyped]
    DNS,
    DNSQR,
    DNSRR,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
)

from tracenet.backend.main import create_app
from tracenet.config import Settings, get_settings
from tracenet.detection.engine import DetectionEngine
from tracenet.storage.database import InvestigationStore


def _ip_pkt(src: str, dst: str):
    """Build an Ethernet/IP header with static MACs to skip OS ARP resolution."""
    return Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(src=src, dst=dst)


@pytest.fixture()
def detection_client(tmp_path: Path) -> tuple[TestClient, Settings]:
    """Provide an isolated FastAPI TestClient and Settings for detection tests."""
    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "test_detections.db",
        upload_dir=tmp_path / "data" / "uploads",
        max_upload_size_bytes=5 * 1024 * 1024,
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app), test_settings


def _upload_packets(client: TestClient, tmp_path: Path, name: str, packets: list) -> str:
    """Write packets to a synthetic PCAP, upload via API, and return analysis_id."""
    pcap_path = tmp_path / name
    wrpcap(str(pcap_path), packets)
    resp = client.post(
        "/api/pcap/upload",
        files={"file": (name, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert resp.status_code == 201
    return resp.json()["analysis_id"]


def test_syn_scan_and_udp_port_scan_detection(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect TCP SYN scanning and UDP multi-port scanning with traceable packet refs."""
    client, _ = detection_client
    packets = []
    # 12 TCP SYN probes without ACK -> triggers TCP SYN Port Scan
    for idx, port in enumerate(range(20, 32)):
        pkt = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=40000 + idx, dport=port, flags="S")
        pkt.time = 1700000100.0 + idx * 0.1
        packets.append(pkt)

    # 16 UDP probes from non-service source port -> triggers Multi-Port Scan Activity
    for idx, port in enumerate(range(1000, 1016)):
        pkt = _ip_pkt("10.0.0.60", "10.0.0.10") / UDP(sport=45000 + idx, dport=port)
        pkt.time = 1700000200.0 + idx * 0.1
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "scans.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    findings = resp.json()["findings"]

    names = {f["detection_name"]: f for f in findings}
    assert "TCP SYN Port Scan" in names
    assert "Multi-Port Scan Activity" in names
    assert names["TCP SYN Port Scan"]["src_ip"] == "10.0.0.50"
    assert len(names["TCP SYN Port Scan"]["packet_references"]) == 12
    assert names["Multi-Port Scan Activity"]["src_ip"] == "10.0.0.60"


def test_brute_force_http_vs_generic_tcp(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect HTTP auth brute-force attempts while ignoring generic TCP port 22 traffic."""
    client, _ = detection_client
    packets = []

    # Repeated HTTP POST /login + 401 Unauthorized responses
    for idx in range(5):
        req = (
            _ip_pkt("192.168.1.99", "10.0.0.25")
            / TCP(sport=50000 + idx, dport=80, flags="PA")
            / Raw(b"POST /login HTTP/1.1\r\nHost: portal.local\r\n\r\n")
        )
        req.time = 1700000300.0 + idx * 1.0
        resp_pkt = (
            _ip_pkt("10.0.0.25", "192.168.1.99")
            / TCP(sport=80, dport=50000 + idx, flags="PA")
            / Raw(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        )
        resp_pkt.time = 1700000300.2 + idx * 1.0
        packets.extend([req, resp_pkt])

    # Generic TCP connections to port 22 (SSH) without auth metadata -> must NOT trigger brute_force
    for idx in range(6):
        ssh_syn = _ip_pkt("192.168.1.77", "10.0.0.25") / TCP(sport=52000 + idx, dport=22, flags="S")
        ssh_syn.time = 1700000400.0 + idx * 1.0
        packets.append(ssh_syn)

    analysis_id = _upload_packets(client, tmp_path, "bruteforce.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    bf_findings = [f for f in resp.json()["findings"] if f["category"] == "brute_force"]

    assert len(bf_findings) == 1
    assert bf_findings[0]["src_ip"] == "192.168.1.99"
    assert bf_findings[0]["dst_ip"] == "10.0.0.25"
    assert "encrypted protocols" in bf_findings[0]["evidence_summary"].lower()


def test_dns_anomaly_and_tunneling_indicators(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect long high-entropy DNS queries and high-frequency DNS bursts."""
    client, _ = detection_client
    packets = []
    # 22 high-entropy, long subdomain queries under tunnel.badactor.org
    for idx in range(22):
        sub = f"a9f3k2m8q7z1x4p{idx:02d}w9v6n3c5b8l0r2t4y7u1i6o9"
        qname = f"{sub}.tunnel.badactor.org"
        pkt = (
            _ip_pkt("192.168.1.40", "8.8.8.8")
            / UDP(sport=54000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
        )
        pkt.time = 1700000500.0 + idx * 0.2
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "dns_tunnel.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    dns_names = {
        f["detection_name"]
        for f in resp.json()["findings"]
        if f["category"] == "dns_anomaly"
    }
    assert "Potential DNS Tunneling Indicators" in dns_names
    assert "High-Frequency DNS Query Activity" in dns_names


def test_c2_periodic_beaconing_detection(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect regular-interval outbound connections to an external destination."""
    client, _ = detection_client
    packets = []
    # 6 TCP SYN connections every 5.0 seconds to external IP 45.33.32.156:443
    for idx in range(6):
        pkt = _ip_pkt("192.168.1.15", "45.33.32.156") / TCP(sport=55000 + idx, dport=443, flags="S")
        pkt.time = 1700000600.0 + idx * 5.0
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "beacon.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    c2_findings = [f for f in resp.json()["findings"] if f["category"] == "c2_beaconing"]

    assert len(c2_findings) == 1
    assert c2_findings[0]["dst_ip"] == "45.33.32.156"
    assert "mean=5.00s" in c2_findings[0]["evidence_summary"]


def test_large_outbound_transfer_detection(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Flag unusually large outbound transfers without falsely claiming confirmed theft."""
    client, _ = detection_client
    packets = []
    # 400 packets * ~1414 bytes = ~565 KB (> 500 KB default threshold) to external IP
    payload = Raw(b"X" * 1360)
    for idx in range(400):
        pkt = (
            _ip_pkt("192.168.1.80", "93.184.216.34")
            / TCP(sport=56000, dport=443, flags="PA")
            / payload
        )
        pkt.time = 1700000700.0 + idx * 0.005
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "exfil.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    exfil_findings = [
        f for f in resp.json()["findings"] if f["category"] == "data_exfiltration"
    ]

    assert len(exfil_findings) == 1
    assert exfil_findings[0]["detection_name"] == "Suspicious Large Outbound Transfer"
    assert "not confirmed data theft" in exfil_findings[0]["evidence_summary"].lower()


def test_suspicious_http_requests_detection(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect directory traversal, SQL injection, and command injection in HTTP paths."""
    client, _ = detection_client
    attack_paths = [
        "/download?file=../../etc/passwd",
        "/items?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
        "/diag?host=127.0.0.1;cat%20/etc/passwd",
    ]
    packets = []
    for idx, path in enumerate(attack_paths):
        pkt = (
            _ip_pkt("198.51.100.77", "10.0.0.80")
            / TCP(sport=61000 + idx, dport=80, flags="PA")
            / Raw(f"GET {path} HTTP/1.1\r\nHost: web.local\r\n\r\n".encode("ascii"))
        )
        pkt.time = 1700000800.0 + idx * 1.0
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "http_attacks.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    http_names = {
        f["detection_name"]
        for f in resp.json()["findings"]
        if f["category"] == "suspicious_http"
    }
    assert "HTTP Directory Traversal Attempt" in http_names
    assert "HTTP SQL Injection Indicator" in http_names
    assert "HTTP Command Injection Indicator" in http_names


def test_icmp_anomalies_detection(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Detect ICMP host sweeps, high-volume ICMP floods, and oversized ICMP payloads."""
    client, _ = detection_client
    packets = []

    # 32 oversized ICMP packets (>= 200 bytes) to one destination
    for idx in range(32):
        pkt = _ip_pkt("10.0.0.200", "10.0.0.1") / ICMP() / Raw(b"Z" * 240)
        pkt.time = 1700000900.0 + idx * 0.05
        packets.append(pkt)

    # ICMP sweep across 10 unique targets from a second source
    for idx in range(10):
        pkt = _ip_pkt("10.0.0.201", f"10.0.1.{idx + 1}") / ICMP()
        pkt.time = 1700000950.0 + idx * 0.1
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "icmp.pcap", packets)
    resp = client.get(f"/api/detections/{analysis_id}")
    assert resp.status_code == 200
    icmp_names = {
        f["detection_name"]
        for f in resp.json()["findings"]
        if f["category"] == "icmp_anomaly"
    }
    assert "High-Volume ICMP Traffic" in icmp_names
    assert "Oversized ICMP Payload Pattern" in icmp_names
    assert "ICMP Host Sweep" in icmp_names


def test_normal_traffic_produces_no_alerts(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify legitimate everyday HTTP, DNS, and ICMP traffic triggers 0 findings."""
    client, _ = detection_client
    packets = []

    p1 = _ip_pkt("192.168.1.5", "93.184.216.34") / TCP(sport=50100, dport=80, flags="S")
    p2 = _ip_pkt("93.184.216.34", "192.168.1.5") / TCP(sport=80, dport=50100, flags="SA")
    p3 = _ip_pkt("192.168.1.5", "93.184.216.34") / TCP(sport=50100, dport=80, flags="A")
    p4 = (
        _ip_pkt("192.168.1.5", "93.184.216.34")
        / TCP(sport=50100, dport=80, flags="PA")
        / Raw(b"GET /home HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    p5 = (
        _ip_pkt("93.184.216.34", "192.168.1.5")
        / TCP(sport=80, dport=50100, flags="PA")
        / Raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello")
    )
    p6 = (
        _ip_pkt("192.168.1.5", "8.8.8.8")
        / UDP(sport=51234, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A"))
    )
    p7 = _ip_pkt("192.168.1.5", "8.8.8.8") / ICMP()
    p8 = _ip_pkt("192.168.1.5", "8.8.8.8") / ICMP()

    for idx, pkt in enumerate([p1, p2, p3, p4, p5, p6, p7, p8]):
        pkt.time = 1700001000.0 + idx * 0.1
        packets.append(pkt)

    analysis_id = _upload_packets(client, tmp_path, "normal.pcap", packets)
    det_resp = client.get(f"/api/detections/{analysis_id}")
    sum_resp = client.get(f"/api/detections/{analysis_id}/summary")

    assert det_resp.status_code == 200
    assert det_resp.json()["total_findings"] == 0
    assert det_resp.json()["findings"] == []

    assert sum_resp.status_code == 200
    assert sum_resp.json()["highest_severity"] == "None"
    assert sum_resp.json()["overall_risk_score"] == 0


def test_insufficient_evidence_missing_analysis_and_no_duplicates(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify empty PCAP, 404 on unknown analysis, and idempotent finding storage."""
    client, settings = detection_client

    assert client.get("/api/detections/missing_id").status_code == 404
    assert client.get("/api/detections/missing_id/summary").status_code == 404

    empty_id = _upload_packets(client, tmp_path, "empty_det.pcap", [])
    empty_summary = client.get(f"/api/detections/{empty_id}/summary")
    assert empty_summary.status_code == 200
    assert empty_summary.json()["total_findings"] == 0

    packets = [
        _ip_pkt("10.0.0.99", "10.0.0.10") / TCP(sport=41000 + i, dport=100 + i, flags="S")
        for i in range(12)
    ]
    for i, pkt in enumerate(packets):
        pkt.time = 1700001100.0 + i * 0.05

    scan_id = _upload_packets(client, tmp_path, "dedup.pcap", packets)
    store = InvestigationStore(settings.database_path)
    engine = DetectionEngine(settings.detection_thresholds)
    second_run = engine.analyze(store, scan_id)
    store.save_findings(scan_id, second_run)

    det_resp = client.get(f"/api/detections/{scan_id}")
    assert det_resp.status_code == 200
    assert det_resp.json()["total_findings"] == 1

    sum_resp = client.get(f"/api/detections/{scan_id}/summary")
    assert sum_resp.status_code == 200
    assert sum_resp.json()["total_findings"] == 1
    assert sum_resp.json()["highest_severity"] in {"Medium", "High", "Critical"}
    assert sum_resp.json()["overall_risk_score"] > 0


def test_dns_responses_from_resolver_are_not_counted_as_queries(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify QR=1 DNS responses from a resolver across multiple clients never trigger query alerts."""
    client, _ = detection_client
    resolver_ip = "192.0.2.53"
    client_one = "192.0.2.11"
    client_two = "192.0.2.12"
    packets = []

    # Two clients each send 15 queries (< 20 threshold); resolver sends 30 responses (>= 20 total).
    for idx in range(15):
        for c_idx, src_ip in enumerate((client_one, client_two)):
            qname = f"host{idx}.example.org"
            sport = 51000 + idx * 10 + c_idx
            q_pkt = (
                _ip_pkt(src_ip, resolver_ip)
                / UDP(sport=sport, dport=53)
                / DNS(id=100 + idx * 2 + c_idx, qr=0, rd=1, qd=DNSQR(qname=qname, qtype="A"))
            )
            q_pkt.time = 1700001200.0 + idx * 0.2 + c_idx * 0.05
            r_pkt = (
                _ip_pkt(resolver_ip, src_ip)
                / UDP(sport=53, dport=sport)
                / DNS(
                    id=100 + idx * 2 + c_idx,
                    qr=1,
                    aa=1,
                    rd=1,
                    ra=1,
                    qd=DNSQR(qname=qname, qtype="A"),
                    an=DNSRR(rrname=qname, type="A", ttl=60, rdata="93.184.216.34"),
                )
            )
            r_pkt.time = q_pkt.time + 0.01
            packets.extend([q_pkt, r_pkt])

    analysis_id = _upload_packets(client, tmp_path, "dns_resolver_normal.pcap", packets)

    # Extracted packets preserve QR flag (0=query, 1=response)
    pkt_resp = client.get(f"/api/pcap/{analysis_id}/packets?limit=100")
    assert pkt_resp.status_code == 200
    pkt_items = pkt_resp.json()["packets"]
    assert pkt_items[0]["dns_qr"] == 0
    assert pkt_items[1]["dns_qr"] == 1

    # Neither client nor the resolver (30 responses) triggers any DNS anomaly
    det_resp = client.get(f"/api/detections/{analysis_id}")
    assert det_resp.status_code == 200
    dns_findings = [f for f in det_resp.json()["findings"] if f["category"] == "dns_anomaly"]
    assert dns_findings == []

    # Investigation timeline does not classify DNS responses as DNS queries
    tl_resp = client.get(f"/api/investigations/{analysis_id}/timeline")
    assert tl_resp.status_code == 200
    events = tl_resp.json()["events"]
    resolver_events = [e for e in events if e["src_ip"] == resolver_ip]
    assert all(e["event_category"] != "dns_query" for e in resolver_events)
    assert any(e["event_category"] == "dns_response" for e in resolver_events)


def test_genuine_high_frequency_dns_client_flagged_while_resolver_excluded(
    detection_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Flag genuine high-frequency DNS client (QR=0) and exclude resolver responses (QR=1)."""
    client, _ = detection_client
    resolver_ip = "198.51.100.53"
    burst_client = "198.51.100.21"
    quiet_client = "198.51.100.22"
    packets = []

    # Burst client: 25 queries (>= 20 threshold); quiet client: 10 queries (< 20 threshold).
    # Resolver responds (QR=1) to all 35 queries (35 responses total), including a long query echo.
    long_label = "a9f3k2m8q7z1x4p0w9v6n3c5b8l0r2t4y7u1i6o9"
    for idx in range(25):
        qname = (
            f"{long_label}.{idx}.tunnel.example.net"
            if idx == 0
            else f"svc-{idx}.internal.example.net"
        )
        sport = 52000 + idx
        q_pkt = (
            _ip_pkt(burst_client, resolver_ip)
            / UDP(sport=sport, dport=53)
            / DNS(id=200 + idx, qr=0, rd=1, qd=DNSQR(qname=qname, qtype="A"))
        )
        q_pkt.time = 1700001300.0 + idx * 0.1
        r_pkt = (
            _ip_pkt(resolver_ip, burst_client)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=200 + idx,
                qr=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname=qname, qtype="A"),
                an=DNSRR(rrname=qname, type="A", ttl=60, rdata="198.51.100.80"),
            )
        )
        r_pkt.time = q_pkt.time + 0.01
        packets.extend([q_pkt, r_pkt])

    for idx in range(10):
        qname = f"quiet-{idx}.example.net"
        sport = 53000 + idx
        q_pkt = (
            _ip_pkt(quiet_client, resolver_ip)
            / UDP(sport=sport, dport=53)
            / DNS(id=300 + idx, qr=0, rd=1, qd=DNSQR(qname=qname, qtype="A"))
        )
        q_pkt.time = 1700001310.0 + idx * 0.1
        r_pkt = (
            _ip_pkt(resolver_ip, quiet_client)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=300 + idx,
                qr=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname=qname, qtype="A"),
                an=DNSRR(rrname=qname, type="A", ttl=60, rdata="198.51.100.81"),
            )
        )
        r_pkt.time = q_pkt.time + 0.01
        packets.extend([q_pkt, r_pkt])

    analysis_id = _upload_packets(client, tmp_path, "dns_mixed_clients.pcap", packets)
    det_resp = client.get(f"/api/detections/{analysis_id}")
    assert det_resp.status_code == 200
    dns_findings = [f for f in det_resp.json()["findings"] if f["category"] == "dns_anomaly"]

    # Resolver and quiet client must never be flagged
    flagged_sources = {f["src_ip"] for f in dns_findings}
    assert resolver_ip not in flagged_sources
    assert quiet_client not in flagged_sources
    assert flagged_sources == {burst_client}

    high_freq = [
        f for f in dns_findings if f["detection_name"] == "High-Frequency DNS Query Activity"
    ]
    assert len(high_freq) == 1
    assert high_freq[0]["src_ip"] == burst_client
    assert high_freq[0]["dst_ip"] == resolver_ip
    assert "25 DNS queries" in high_freq[0]["evidence_summary"]
