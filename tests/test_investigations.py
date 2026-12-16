"""Synthetic PCAP-based tests for Phase 4 investigation timeline and reconstruction."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from scapy.all import (  # type: ignore[import-untyped]
    DNS,
    DNSQR,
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
from tracenet.investigation.engine import InvestigationEngine
from tracenet.storage.database import InvestigationStore


def _ip_pkt(src: str, dst: str):
    """Build an Ethernet/IP packet with static MACs to skip OS ARP resolution."""
    return Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(src=src, dst=dst)


@pytest.fixture()
def inv_client(tmp_path: Path) -> tuple[TestClient, Settings]:
    """Provide an isolated FastAPI TestClient and Settings for investigation tests."""
    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "test_investigations.db",
        upload_dir=tmp_path / "data" / "uploads",
        max_upload_size_bytes=5 * 1024 * 1024,
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app), test_settings


def _upload_pcap(client: TestClient, tmp_path: Path, filename: str, packets: list) -> str:
    pcap_path = tmp_path / filename
    wrpcap(str(pcap_path), packets)
    resp = client.post(
        "/api/pcap/upload",
        files={"file": (filename, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert resp.status_code == 201
    return resp.json()["analysis_id"]


def test_timeline_chronological_ordering_and_traceability(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify chronological timeline generation, ordering, and evidence traceability."""
    client, _ = inv_client
    packets = []

    # Out-of-order timestamps? No, chronological PCAP with DNS, SYN scan, and HTTP
    dns_pkt = (
        _ip_pkt("10.0.0.50", "8.8.8.8")
        / UDP(sport=51000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="target.local", qtype="A"))
    )
    dns_pkt.time = 1700002000.0
    packets.append(dns_pkt)

    for i, port in enumerate(range(80, 92)):
        syn = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=42000 + i, dport=port, flags="S")
        syn.time = 1700002010.0 + i * 0.5
        packets.append(syn)

    http_req = (
        _ip_pkt("10.0.0.50", "10.0.0.10")
        / TCP(sport=43000, dport=80, flags="PA")
        / Raw(b"GET /admin?cmd=;cat%20/etc/passwd HTTP/1.1\r\nHost: 10.0.0.10\r\n\r\n")
    )
    http_req.time = 1700002030.0
    packets.append(http_req)

    analysis_id = _upload_pcap(client, tmp_path, "timeline.pcap", packets)
    resp = client.get(f"/api/investigations/{analysis_id}/timeline")
    assert resp.status_code == 200
    body = resp.json()
    events = body["events"]

    assert body["total_events"] == len(events) > 0
    timestamps = [ev["timestamp"] for ev in events]
    assert timestamps == sorted(timestamps)

    sources = {ev["evidence_source"] for ev in events}
    assert {"packet", "flow", "detection_finding"}.issubset(sources)

    # Every packet reference must exist within 1..len(packets)
    for ev in events:
        assert ev["event_id"].startswith("evt_")
        assert ev["analysis_id"] == analysis_id
        for ref in ev["packet_references"]:
            assert 1 <= ref <= len(packets)


def test_recon_followed_by_suspicious_http_correlation_and_stages(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Correlate port scan followed by suspicious HTTP activity via shared IPs and time."""
    client, _ = inv_client
    packets = []

    # Port scan from 10.0.0.50 -> 10.0.0.10
    for i, port in enumerate(range(20, 32)):
        syn = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=40000 + i, dport=port, flags="S")
        syn.time = 1700003000.0 + i * 0.2
        packets.append(syn)

    # Followed 10 seconds later by SQLi and Command Injection from same source to same target
    sqli = (
        _ip_pkt("10.0.0.50", "10.0.0.10")
        / TCP(sport=41000, dport=80, flags="PA")
        / Raw(b"GET /items?id=1%20UNION%20SELECT%201,2 HTTP/1.1\r\nHost: app.local\r\n\r\n")
    )
    sqli.time = 1700003012.0
    cmdi = (
        _ip_pkt("10.0.0.50", "10.0.0.10")
        / TCP(sport=41001, dport=80, flags="PA")
        / Raw(b"GET /run?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1\r\nHost: app.local\r\n\r\n")
    )
    cmdi.time = 1700003015.0
    packets.extend([sqli, cmdi])

    analysis_id = _upload_pcap(client, tmp_path, "recon_http.pcap", packets)

    corr_resp = client.get(f"/api/investigations/{analysis_id}/correlations")
    assert corr_resp.status_code == 200
    corrs = corr_resp.json()["correlations"]
    assert len(corrs) >= 1
    assert any(
        "shared_source_ip" in c["relationship_types"]
        and "temporal_proximity" in c["relationship_types"]
        and "category_progression" in c["relationship_types"]
        and "10.0.0.50" in c["linking_ips"]
        and len(c["packet_references"]) > 0
        for c in corrs
    )

    recon_resp = client.get(f"/api/investigations/{analysis_id}/reconstruction")
    assert recon_resp.status_code == 200
    recon = recon_resp.json()
    stages_by_name = {s["stage_name"]: s for s in recon["stages"]}

    assert "Reconnaissance" in stages_by_name
    assert stages_by_name["Reconnaissance"]["classification_status"] == "Potential Attack Stage"

    assert "Attempted Initial Access" in stages_by_name
    assert stages_by_name["Attempted Initial Access"]["classification_status"] == "Observed Activity"

    assert "Attempted Execution" in stages_by_name
    assert stages_by_name["Attempted Execution"]["classification_status"] == "Observed Activity"

    # Must never claim confirmed compromise, successful Initial Access, or Lateral Movement
    assert "Initial Access" not in stages_by_name
    assert "Execution" not in stages_by_name
    assert "Lateral Movement" not in stages_by_name
    assert "Potential Lateral Movement" not in stages_by_name
    assert all(s["classification_status"] != "Confirmed" for s in recon["stages"])


def test_c2_and_outbound_transfer_sequence(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Correlate periodic C2 beaconing followed by a large outbound transfer to same external IP."""
    client, _ = inv_client
    packets = []

    # 6 periodic TCP SYN beacons every 4s from 192.168.1.15 -> 45.33.32.156:443
    for i in range(6):
        beacon = _ip_pkt("192.168.1.15", "45.33.32.156") / TCP(sport=52000 + i, dport=443, flags="S")
        beacon.time = 1700004000.0 + i * 4.0
        packets.append(beacon)

    # Followed 10s later by ~565 KB outbound transfer from 192.168.1.15 -> 45.33.32.156
    payload = Raw(b"E" * 1360)
    for i in range(400):
        xfer = (
            _ip_pkt("192.168.1.15", "45.33.32.156")
            / TCP(sport=53000, dport=443, flags="PA")
            / payload
        )
        xfer.time = 1700004030.0 + i * 0.005
        packets.append(xfer)

    analysis_id = _upload_pcap(client, tmp_path, "c2_exfil.pcap", packets)
    recon = client.get(f"/api/investigations/{analysis_id}/reconstruction").json()

    stages_by_name = {s["stage_name"]: s for s in recon["stages"]}
    assert "Potential Command and Control" in stages_by_name
    assert "Potential Exfiltration" in stages_by_name
    assert "Execution" not in stages_by_name
    assert "does not prove malware execution" in stages_by_name["Potential Command and Control"]["explanation"].lower()
    assert "not confirmed data theft" in stages_by_name["Potential Exfiltration"]["explanation"].lower()
    assert all(s["classification_status"] != "Confirmed" for s in recon["stages"])

    assert recon["correlation_count"] >= 1
    c2_exfil_corr = recon["correlations"][0]
    assert "192.168.1.15" in c2_exfil_corr["linking_ips"]
    assert "45.33.32.156" in c2_exfil_corr["linking_ips"]
    assert "category_progression" in c2_exfil_corr["relationship_types"]


def test_unrelated_findings_are_not_correlated(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Findings on disjoint hosts occurring near the same time must NOT correlate."""
    client, _ = inv_client
    packets = []

    # Finding 1: 10.0.0.50 -> 10.0.0.10 SYN scan
    for i, port in enumerate(range(200, 212)):
        syn = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=44000 + i, dport=port, flags="S")
        syn.time = 1700005000.0 + i * 0.1
        packets.append(syn)

    # Finding 2: completely unrelated 192.168.99.99 -> 8.8.8.8 long DNS query at the same time
    for i in range(4):
        sub = f"k8m2p9q4z7x1c5v3b6n0l2r4t8y1u3i5o7a9s2d4f{i:02d}"
        dns = (
            _ip_pkt("192.168.99.99", "8.8.8.8")
            / UDP(sport=55000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{sub}.unrelated.org", qtype="TXT"))
        )
        dns.time = 1700005001.0 + i * 0.1
        packets.append(dns)

    analysis_id = _upload_pcap(client, tmp_path, "unrelated.pcap", packets)

    det_resp = client.get(f"/api/detections/{analysis_id}").json()
    assert det_resp["total_findings"] == 2

    corr_resp = client.get(f"/api/investigations/{analysis_id}/correlations").json()
    assert corr_resp["total_correlations"] == 0
    assert corr_resp["correlations"] == []


def test_temporal_gap_breaks_weak_shared_dst_correlation(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Two disjoint sources probing the same server far apart in time must not correlate."""
    client, _ = inv_client
    packets = []

    # Source A scans server 10.0.0.10 at t=1700006000
    for i, port in enumerate(range(300, 312)):
        pkt = _ip_pkt("10.0.0.51", "10.0.0.10") / TCP(sport=46000 + i, dport=port, flags="S")
        pkt.time = 1700006000.0 + i * 0.1
        packets.append(pkt)

    # Source B sends HTTP directory traversal to 10.0.0.10 1 hour later (3600s > 300s window)
    pkt_b = (
        _ip_pkt("10.0.0.99", "10.0.0.10")
        / TCP(sport=47000, dport=80, flags="PA")
        / Raw(b"GET /../../etc/passwd HTTP/1.1\r\nHost: 10.0.0.10\r\n\r\n")
    )
    pkt_b.time = 1700009600.0
    packets.append(pkt_b)

    analysis_id = _upload_pcap(client, tmp_path, "far_apart.pcap", packets)
    corr_resp = client.get(f"/api/investigations/{analysis_id}/correlations").json()
    assert corr_resp["total_correlations"] == 0


def test_insufficient_evidence_and_missing_analysis_and_no_duplicates(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify empty/benign captures, 404 responses, summary structure, and deduplication."""
    client, settings = inv_client

    # Missing analysis_id -> 404 on all 4 investigation endpoints
    for suffix in ("timeline", "correlations", "reconstruction", "summary"):
        resp = client.get(f"/api/investigations/does_not_exist/{suffix}")
        assert resp.status_code == 404

    # Normal benign traffic -> Insufficient Evidence, 0 correlations
    benign_pkt = _ip_pkt("192.168.1.5", "8.8.8.8") / ICMP()
    benign_pkt.time = 1700007000.0
    benign_id = _upload_pcap(client, tmp_path, "benign.pcap", [benign_pkt])

    summary_resp = client.get(f"/api/investigations/{benign_id}/summary")
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["potential_stages"][0]["stage_name"] == "Insufficient Evidence"
    assert len(summary["observed_facts"]) >= 2
    assert len(summary["detection_conclusions"]) == 1
    assert len(summary["uncertainties_and_limitations"]) >= 2

    # Duplicate prevention: manually re-run InvestigationEngine & save_investigation
    packets = [
        _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=48000 + i, dport=400 + i, flags="S")
        for i in range(12)
    ]
    for i, pkt in enumerate(packets):
        pkt.time = 1700008000.0 + i * 0.1
    scan_id = _upload_pcap(client, tmp_path, "dedup_inv.pcap", packets)

    first_recon = client.get(f"/api/investigations/{scan_id}/reconstruction")
    assert first_recon.status_code == 200
    first_counts = (
        first_recon.json()["timeline_event_count"],
        first_recon.json()["correlation_count"],
        first_recon.json()["stage_count"],
    )

    store = InvestigationStore(settings.database_path)
    pcap_sum = store.get_summary(scan_id)
    assert pcap_sum is not None
    findings = store.get_findings(scan_id)
    re_result = InvestigationEngine(settings.correlation_config).reconstruct(
        store=store,
        analysis_id=scan_id,
        pcap_summary=pcap_sum,
        findings=findings,
    )
    store.save_investigation(
        analysis_id=scan_id,
        events=re_result.timeline,
        correlations=re_result.correlations,
        stages=re_result.stages,
    )

    second_recon = client.get(f"/api/investigations/{scan_id}/reconstruction")
    assert second_recon.status_code == 200
    second_counts = (
        second_recon.json()["timeline_event_count"],
        second_recon.json()["correlation_count"],
        second_recon.json()["stage_count"],
    )
    assert second_counts == first_counts


def test_syn_scan_and_sqli_private_ips_do_not_claim_initial_access_or_lateral_movement(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Private-to-private TCP SYN scan + HTTP SQLi must not claim Initial Access or Lateral Movement."""
    client, _ = inv_client
    packets = []

    for i, port in enumerate(range(20, 31)):
        syn = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=40000 + i, dport=port, flags="S")
        syn.time = 1700009000.0 + i
        packets.append(syn)

    sqli = (
        _ip_pkt("10.0.0.50", "10.0.0.10")
        / TCP(sport=41000, dport=80, flags="PA")
        / Raw(b"GET /items?id=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: app.local\r\n\r\n")
    )
    sqli.time = 1700009020.0
    packets.append(sqli)

    analysis_id = _upload_pcap(client, tmp_path, "private_scan_sqli.pcap", packets)
    summary = client.get(f"/api/investigations/{analysis_id}/summary").json()

    stage_names = {s["stage_name"] for s in summary["potential_stages"]}
    assert "Initial Access" not in stage_names
    assert "Lateral Movement" not in stage_names
    assert "Potential Lateral Movement" not in stage_names
    assert all(s["classification_status"] != "Confirmed" for s in summary["potential_stages"])

    attempt_stage = next(
        s for s in summary["potential_stages"] if s["stage_name"] == "Attempted Initial Access"
    )
    assert attempt_stage["classification_status"] == "Observed Activity"
    assert "does not confirm a successful compromise" in summary["possible_interpretations"][0].lower()


def test_c2_beaconing_alone_does_not_claim_malware_execution(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """C2 beaconing indicators alone must not claim confirmed malware execution."""
    client, _ = inv_client
    packets = []
    for i in range(6):
        beacon = _ip_pkt("192.168.1.30", "45.33.32.156") / TCP(sport=52100 + i, dport=443, flags="S")
        beacon.time = 1700010000.0 + i * 5.0
        packets.append(beacon)

    analysis_id = _upload_pcap(client, tmp_path, "beacon_only.pcap", packets)
    recon = client.get(f"/api/investigations/{analysis_id}/reconstruction").json()
    stages_by_name = {s["stage_name"]: s for s in recon["stages"]}

    assert "Potential Command and Control" in stages_by_name
    assert "Execution" not in stages_by_name
    assert "Attempted Execution" not in stages_by_name
    assert stages_by_name["Potential Command and Control"]["classification_status"] == "Potential Attack Stage"


def test_timeline_sampling_distributes_events_and_retains_detections_under_limits(
    inv_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Timeline keeps 60/50 caps while distributing events and retaining late detections."""
    client, _ = inv_client
    packets = []

    # 140 benign HTTP GET requests across distinct source ports (>60 packet cap and >50 flow cap)
    for i in range(140):
        pkt = (
            _ip_pkt("192.168.1.5", "93.184.216.34")
            / TCP(sport=30000 + i, dport=80, flags="PA")
            / Raw(f"GET /page/{i} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode("ascii"))
        )
        pkt.time = 1700020000.0 + i * 2.0
        packets.append(pkt)

    # Late suspicious SQL injection packet at the very end (packet #141)
    late_sqli = (
        _ip_pkt("192.168.1.5", "93.184.216.34")
        / TCP(sport=39999, dport=80, flags="PA")
        / Raw(b"GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    late_sqli.time = 1700020000.0 + 140 * 2.0
    packets.append(late_sqli)

    analysis_id = _upload_pcap(client, tmp_path, "distributed_timeline.pcap", packets)
    timeline = client.get(f"/api/investigations/{analysis_id}/timeline").json()["events"]

    packet_events = [ev for ev in timeline if ev["evidence_source"] == "packet"]
    flow_events = [ev for ev in timeline if ev["evidence_source"] == "flow"]
    finding_events = [ev for ev in timeline if ev["evidence_source"] == "detection_finding"]

    # Memory limits preserved
    assert len(packet_events) <= 60
    assert len(flow_events) <= 50
    assert len(finding_events) >= 1

    # Strictly chronological
    timestamps = [ev["timestamp"] for ev in timeline]
    assert timestamps == sorted(timestamps)

    # First packet (#1), late detection packet (#141), and middle packets are all represented
    selected_pkt_indices = {ref for ev in packet_events for ref in ev["packet_references"]}
    assert 1 in selected_pkt_indices
    assert 141 in selected_pkt_indices
    assert any(50 <= idx <= 100 for idx in selected_pkt_indices)

    # Detection-linked packet event retains related_finding_ids
    late_events = [ev for ev in packet_events if 141 in ev["packet_references"]]
    assert len(late_events) == 1
    assert len(late_events[0]["related_finding_ids"]) >= 1

    # Earliest and latest flows represented within the 50-flow limit
    flow_timestamps = [ev["timestamp"] for ev in flow_events]
    assert packet_events[0]["timestamp"] == flow_timestamps[0]
    late_sqli_ts = late_events[0]["timestamp"]
    assert flow_timestamps[-1] == late_sqli_ts

