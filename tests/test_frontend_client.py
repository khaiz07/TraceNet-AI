"""Tests for Stage 5.5 Streamlit frontend API client helpers and app import."""

from pathlib import Path

from fastapi.testclient import TestClient
import httpx
from scapy.all import Ether, IP, Raw, TCP, wrpcap  # type: ignore[import-untyped]

from tracenet.ai.config import AIConfig
from tracenet.backend.main import create_app
from tracenet.config import Settings, get_settings
from tracenet.frontend import app as frontend_app
from tracenet.frontend.client import (
    ask_investigation_question,
    explain_finding,
    fetch_ai_progression,
    fetch_ai_report,
    fetch_backend_health,
    fetch_detection_summary,
    fetch_detections,
    fetch_investigation_reconstruction,
    fetch_investigation_timeline,
    fetch_pcap_packets,
    fetch_pcap_summary,
    upload_pcap_file,
)


def _bridge_transport(test_client: TestClient) -> httpx.MockTransport:
    """Bridge httpx.Client calls from frontend helpers to FastAPI TestClient."""

    def handler(request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode("ascii")
        resp = test_client.request(
            method=request.method,
            url=target,
            content=request.content,
            headers={
                k: v
                for k, v in request.headers.items()
                if k.lower() not in {"host", "content-length"}
            },
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
        )

    return httpx.MockTransport(handler)


def test_frontend_client_end_to_end_against_backend(tmp_path: Path) -> None:
    """Verify all Streamlit client helpers integrate cleanly with Phase 1-5 backend APIs."""
    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "fe_test.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(provider="none", allow_external_llm=False),
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    transport = _bridge_transport(TestClient(app))
    base_url = "http://127.0.0.1:8000"

    # Health check
    ok_h, health = fetch_backend_health(base_url, transport=transport)
    assert ok_h is True and isinstance(health, dict)
    assert health["status"] == "ok"

    # Build synthetic PCAP (SYN scan + SQLi)
    pkts = []
    for i, port in enumerate(range(20, 32)):
        syn = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(
            src="10.0.0.50", dst="10.0.0.10"
        ) / TCP(sport=40000 + i, dport=port, flags="S")
        syn.time = 1700070000.0 + i
        pkts.append(syn)
    sqli = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="10.0.0.50", dst="10.0.0.10")
        / TCP(sport=41000, dport=80, flags="PA")
        / Raw(b"GET /items?id=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: app.local\r\n\r\n")
    )
    sqli.time = 1700070020.0
    pkts.append(sqli)
    pcap_path = tmp_path / "fe_demo.pcap"
    wrpcap(str(pcap_path), pkts)

    # Upload & Phase 2 summary/packets
    ok_up, up_res = upload_pcap_file(base_url, "fe_demo.pcap", pcap_path.read_bytes(), transport=transport)
    assert ok_up is True and isinstance(up_res, dict)
    analysis_id = up_res["analysis_id"]

    ok_sum, sum_res = fetch_pcap_summary(base_url, analysis_id, transport=transport)
    assert ok_sum is True and isinstance(sum_res, dict)
    assert sum_res["summary"]["total_packets"] == 13

    ok_pkts, pkts_res = fetch_pcap_packets(base_url, analysis_id, limit=5, offset=0, transport=transport)
    assert ok_pkts is True and isinstance(pkts_res, dict)
    assert len(pkts_res["packets"]) == 5

    # Phase 3 detections & risk summary
    ok_dsum, dsum_res = fetch_detection_summary(base_url, analysis_id, transport=transport)
    assert ok_dsum is True and isinstance(dsum_res, dict)
    assert dsum_res["total_findings"] >= 2

    ok_det, det_res = fetch_detections(base_url, analysis_id, transport=transport)
    assert ok_det is True and isinstance(det_res, dict)
    finding_id = det_res["findings"][0]["finding_id"]

    # Phase 4 timeline & reconstruction
    ok_tl, tl_res = fetch_investigation_timeline(base_url, analysis_id, transport=transport)
    assert ok_tl is True and isinstance(tl_res, dict)
    assert tl_res["total_events"] >= 1

    ok_rec, rec_res = fetch_investigation_reconstruction(base_url, analysis_id, transport=transport)
    assert ok_rec is True and isinstance(rec_res, dict)
    assert rec_res["correlation_count"] >= 1

    # Phase 5 AI explain, ask, progression, JSON & Markdown reports
    ok_exp, exp_res = explain_finding(base_url, analysis_id, finding_id=finding_id, transport=transport)
    assert ok_exp is True and isinstance(exp_res, dict)
    assert exp_res["finding_id"] == finding_id

    ok_ask, ask_res = ask_investigation_question(
        base_url, analysis_id, "What suspicious activities were detected?", transport=transport
    )
    assert ok_ask is True and isinstance(ask_res, dict)
    assert "10.0.0.50" in ask_res["answer"]

    ok_prog, prog_res = fetch_ai_progression(base_url, analysis_id, transport=transport)
    assert ok_prog is True and isinstance(prog_res, dict)

    ok_rj, rj_res = fetch_ai_report(base_url, analysis_id, report_format="json", transport=transport)
    assert ok_rj is True and isinstance(rj_res, dict)

    ok_rm, rm_res = fetch_ai_report(base_url, analysis_id, report_format="markdown", transport=transport)
    assert ok_rm is True and isinstance(rm_res, str)
    assert "## Executive Overview" in rm_res

    # Error handling check on missing analysis_id
    ok_err, err_msg = fetch_detections(base_url, "missing_id", transport=transport)
    assert ok_err is False and isinstance(err_msg, str)
    assert "404" in err_msg

    # Verify Streamlit app module exposes render_app cleanly with zero nested st.expander calls
    import ast

    assert callable(frontend_app.render_app)
    assert frontend_app._category_label("dns_anomaly") == "DNS Anomaly"

    app_src = Path(frontend_app.__file__).read_text(encoding="utf-8")
    tree = ast.parse(app_src)

    def _is_expander_with(node: ast.With) -> bool:
        for item in node.items:
            ctx = item.context_expr
            if (
                isinstance(ctx, ast.Call)
                and isinstance(ctx.func, ast.Attribute)
                and isinstance(ctx.func.value, ast.Name)
                and ctx.func.value.id == "st"
                and ctx.func.attr == "expander"
            ):
                return True
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.With) and _is_expander_with(node):
            for child in node.body:
                for desc in ast.walk(child):
                    if isinstance(desc, ast.With):
                        assert not _is_expander_with(desc), "Nested st.expander is forbidden in Streamlit"

    # Empty/placeholder analyst actions and uncertainties must be excluded without inventing items
    assert frontend_app._clean_display_bullets(["", "   ", "-", "*", "•", "N/A", "none"]) == []
    assert frontend_app._clean_display_bullets(["**N/A**", "*none*", "`null`", "\u00a0", "\u200b", "1."]) == []
    assert frontend_app._clean_display_bullets(["-", "Verify DNS client logs.", "  "]) == [
        "Verify DNS client logs."
    ]
    assert frontend_app._clean_packet_refs([0, -1, True, False, "3", 5, 5, 1]) == [5, 1]
    assert "no packet citations could be verified" in frontend_app._format_verified_packet_refs([]).lower()
    assert frontend_app._format_verified_packet_refs([1, 3]) == "[1, 3]"


def test_detections_ui_hides_empty_elements_and_shows_copyable_refs(monkeypatch) -> None:
    """Verify Threat Detections renders copyable packet refs and skips blank bullets/numbered actions."""

    class _Ctx:
        def __init__(self, recorder, kind: str, label: str = "", expanded: bool | None = None) -> None:
            self.recorder = recorder
            self.kind = kind
            self.label = label
            self.expanded = expanded

        def __enter__(self):
            self.recorder.events.append(("enter", self.kind, self.label, self.expanded))
            return self

        def __exit__(self, exc_type, exc, tb):
            self.recorder.events.append(("exit", self.kind, self.label, self.expanded))
            return False

    class _FakeStreamlit:
        def __init__(self) -> None:
            self.events: list[tuple] = []
            self.session_state: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def subheader(self, text: str) -> None:
            self.events.append(("subheader", text))

        def caption(self, text: str) -> None:
            self.events.append(("caption", text))

        def metric(self, label: str, value, help: str | None = None) -> None:
            pass

        def columns(self, count: int):
            return [self for _ in range(count)]

        def markdown(self, text: str) -> None:
            self.events.append(("markdown", text))

        def write(self, text: str) -> None:
            self.events.append(("write", text))

        def code(self, body: str, language: str | None = None, wrap_lines: bool = False) -> None:
            self.events.append(("code", body, language, wrap_lines))

        def progress(self, val: float) -> None:
            pass

        def divider(self) -> None:
            pass

        def success(self, text: str) -> None:
            self.events.append(("success", text))

        def warning(self, text: str) -> None:
            self.events.append(("warning", text))

        def error(self, text: str) -> None:
            self.events.append(("error", text))

        def button(self, label: str, key: str | None = None) -> bool:
            return False

        def container(self, border: bool = False):
            return _Ctx(self, "container")

        def expander(self, label: str, expanded: bool = False):
            return _Ctx(self, "expander", label, expanded)

    fake_st = _FakeStreamlit()
    monkeypatch.setattr(frontend_app, "st", fake_st)

    # 1. Explain All and individual explanations share identical cleanup
    raw_expl = {
        "provider_used": "gemini",
        "model_used": "gemini-2.5-flash-lite",
        "is_fallback": False,
        "grounding_warnings": [],
        "explanation": "### Observed Facts\n-\n*\n1.\n- **N/A**\n- Valid finding detail.",
        "cited_finding_ids": ["fnd_aaaa1111"],
        "packet_references": [1, 91, 240],
        "uncertainties": ["", "   ", "-", "**N/A**", "none"],
    }
    fake_st.session_state["ai_explanations"] = {
        "aid_ui:all": dict(raw_expl),
        "aid_ui:fnd_aaaa1111": dict(raw_expl),
    }

    det_summary = {
        "total_findings": 3,
        "highest_severity": "High",
        "overall_risk_score": 60,
        "severity_counts": {"High": 3},
        "category_counts": {"dns_anomaly": 3},
        "affected_source_ips": ["10.42.10.21"],
        "affected_destination_ips": ["10.42.20.53"],
    }
    det_data = {
        "findings": [
            # Finding 1: valid packet refs, ONLY blank/placeholder analyst actions -> hide actions subsection
            {
                "finding_id": "fnd_aaaa1111",
                "category": "dns_anomaly",
                "detection_name": "High-Frequency DNS Query Activity",
                "severity": "High",
                "src_ip": "10.42.10.21",
                "dst_ip": "10.42.20.53",
                "first_observed": "2026-09-02T14:06:00+00:00",
                "last_observed": "2026-09-02T14:17:58+00:00",
                "evidence_summary": "75 DNS queries observed.",
                "packet_references": [1, 91, 240],
                "confidence_score": 0.72,
                "recommended_steps": ["", "  ", "-", "**N/A**"],
            },
            # Finding 2: NO packet refs and NO meaningful actions -> hide entire details expander
            {
                "finding_id": "fnd_bbbb2222",
                "category": "dns_anomaly",
                "detection_name": "Empty Detail Finding",
                "severity": "Low",
                "src_ip": "10.42.10.22",
                "dst_ip": "10.42.20.53",
                "first_observed": "2026-09-02T14:06:00+00:00",
                "last_observed": "2026-09-02T14:17:58+00:00",
                "evidence_summary": "Placeholder edge test.",
                "packet_references": [0, -1, True],
                "confidence_score": 0.50,
                "recommended_steps": ["", "*", "none"],
            },
            # Finding 3: valid packet refs AND mixed valid/empty analyst actions -> clean numbered list
            {
                "finding_id": "fnd_cccc3333",
                "category": "dns_anomaly",
                "detection_name": "Mixed Actions Finding",
                "severity": "Medium",
                "src_ip": "10.42.10.23",
                "dst_ip": "10.42.20.53",
                "first_observed": "2026-09-02T14:06:00+00:00",
                "last_observed": "2026-09-02T14:17:58+00:00",
                "evidence_summary": "DNS burst observed.",
                "packet_references": [3, 93],
                "confidence_score": 0.65,
                "recommended_steps": ["-", "Review DNS client logs.", "  ", "Check NXDOMAIN counts."],
            },
        ]
    }
    monkeypatch.setattr(frontend_app, "fetch_detection_summary", lambda *args, **kwargs: (True, det_summary))
    monkeypatch.setattr(frontend_app, "fetch_detections", lambda *args, **kwargs: (True, det_data))

    frontend_app._render_detections_tab("http://127.0.0.1:8000", "aid_ui")

    expander_labels = [ev[2] for ev in fake_st.events if ev[0] == "enter" and ev[1] == "expander"]
    # Empty Uncertainties & Limitations must never render for Explain All or individual finding
    assert "Uncertainties & Limitations" not in expander_labels
    # Detailed AI narrative and verified packet lists move into collapsed expanders
    assert expander_labels.count("Full AI Technical Explanation") == 2
    assert expander_labels.count("Verified Packet References (3)") == 2
    # Finding 1 shows packet refs only (actions subsection hidden)
    assert "Detailed Packet References (3)" in expander_labels
    # Finding 2 has zero details expander
    assert expander_labels.count("Detailed Packet References (2) & Analyst Actions") == 1
    assert not any("Empty Detail" in lbl for lbl in expander_labels)
    assert len(expander_labels) == 6
    # All expanders start collapsed so the main Threat Detections page is readable in 20-30s
    assert all(ev[3] is False for ev in fake_st.events if ev[0] == "enter" and ev[1] == "expander")

    # Valid packet references render via copyable wrapped st.code blocks (both Explain All and individual)
    code_bodies = [ev[1] for ev in fake_st.events if ev[0] == "code"]
    assert "1, 91, 240" in code_bodies
    assert "3, 93" in code_bodies

    markdown_blocks = [ev[1] for ev in fake_st.events if ev[0] == "markdown"]
    # Explain All shows short 4-part summary first
    assert any("**Is it necessarily malicious?**" in block for block in markdown_blocks)
    # Prose empty bullets stripped in both Explain All and individual explanation
    assert not any("\n-\n" in f"\n{block}\n" or "\n*\n" in f"\n{block}\n" or "\n1.\n" in f"\n{block}\n" for block in markdown_blocks)
    assert not any("**N/A**" in block for block in markdown_blocks)
    # Legitimate analyst recommendations preserved as clean contiguous numbered list
    assert "1. Review DNS client logs.\n2. Check NXDOMAIN counts." in markdown_blocks
    # Heading for empty analyst actions rendered only once (for Finding 3, not Finding 1 or 2)
    assert markdown_blocks.count("**Recommended Analyst Actions:**") == 1
    # Beginner-friendly 5-part guide present for every finding (Explain All also adds What happened?)
    assert sum("**What happened?**" in block for block in markdown_blocks) == 4
    for label in (
        "**What does it mean?**",
        "**Why was it detected?**",
        "**Should I be worried?**",
        "**What should I do next?**",
    ):
        assert sum(label in block for block in markdown_blocks) == 3
    assert any("75 DNS queries observed." in block for block in markdown_blocks)


def test_protocol_wording_and_empty_uncertainty_heading_cleanup() -> None:
    """UDP-only packet evidence must not be labeled UDP/TCP and empty uncertainty headings are dropped."""
    udp_only = (
        "### Finding `fnd_11112222`: High-Frequency DNS Query Activity\n"
        "- Observed Facts: Representative unencrypted plaintext UDP/TCP port 53 traffic includes "
        "packet #1 (size: 83 bytes, src_port: 53213, dst_port: 53, protocol: UDP, dns_query: `a.example`, dns_qtype: A).\n\n"
        "### Shared Uncertainties and Limitations\n"
        "-\n"
        "*\n"
    )
    cleaned = frontend_app._clean_explanation_markdown(udp_only)
    assert "Uncertainties and Limitations" not in cleaned
    normalized = frontend_app._normalize_protocol_wording(cleaned)
    assert "UDP/TCP" not in normalized
    assert "unencrypted UDP DNS traffic on port 53" in normalized

    # Real mixed UDP + TCP evidence must retain UDP/TCP wording untouched
    mixed = (
        "Representative unencrypted plaintext UDP/TCP port 53 traffic includes "
        "packet #1 (protocol: UDP, dst_port: 53) and packet #2 (protocol: TCP, dst_port: 53)."
    )
    assert "UDP/TCP" in frontend_app._normalize_protocol_wording(mixed)

    # Genuine uncertainty prose must be preserved
    with_real_lim = (
        "### Observed Facts\n- Packet #1 observed.\n\n"
        "### Uncertainties and Limitations\n"
        "- Endpoint process IDs are unavailable from passive PCAP telemetry."
    )
    kept = frontend_app._clean_explanation_markdown(with_real_lim)
    assert "Uncertainties and Limitations" in kept
    assert "Endpoint process IDs are unavailable" in kept

    # Overall quick summary stays concise (no raw packet/timestamp/port dump)
    findings = [
        {
            "finding_id": "fnd_11112222",
            "category": "dns_anomaly",
            "detection_name": "High-Frequency DNS Query Activity",
            "severity": "High",
            "src_ip": "10.42.10.21",
            "dst_ip": "10.42.20.53",
            "evidence_summary": "Host 10.42.10.21 issued 75 DNS queries (threshold: 20).",
        }
    ]
    summary_md = frontend_app._build_overall_quick_summary(findings, normalized)
    assert "unencrypted UDP DNS traffic on port 53" in summary_md
    assert "src_port" not in summary_md
    assert "packet #1" not in summary_md
    assert "2026-" not in summary_md


def test_beginner_friendly_summary_glossary_and_finding_guide() -> None:
    """Verify plain-English guides and dashboard summaries use real data without exaggerating risk."""
    sample_summary = {
        "filename": "netmetria-focused-scenario.pcap",
        "file_size_bytes": 250000,
        "flow_count": 42,
        "summary": {
            "total_packets": 1570,
            "total_bytes": 220000,
            "protocol_distribution": {"UDP": 400, "TCP": 1170},
            "top_communicating_ips": [
                {"ip": "10.42.10.21", "packet_count": 500},
                {"ip": "10.42.20.53", "packet_count": 300},
            ],
        },
    }
    sample_det_summary = {
        "total_findings": 2,
        "highest_severity": "High",
        "overall_risk_score": 60,
        "affected_source_ips": ["10.42.10.21", "10.42.10.22"],
        "affected_destination_ips": ["10.42.20.53"],
    }
    sample_findings = [
        {
            "finding_id": "fnd_c4683e8e7d0d799d",
            "category": "dns_anomaly",
            "detection_name": "High-Frequency DNS Query Activity",
            "severity": "High",
            "src_ip": "10.42.10.21",
            "dst_ip": "10.42.20.53",
            "first_observed": "2026-09-02T14:06:00.103816+00:00",
            "last_observed": "2026-09-02T14:17:58.340821+00:00",
            "evidence_summary": "Host 10.42.10.21 issued 75 DNS queries (threshold: 20).",
            "confidence_score": 0.72,
            "recommended_steps": [
                "Determine which application on 10.42.10.21 generated the DNS burst.",
                "Check for NXDOMAIN failures indicating DGA or misconfigured services.",
            ],
        },
        {
            "finding_id": "fnd_b5b5b13b4d0c45a1",
            "category": "dns_anomaly",
            "detection_name": "High-Frequency DNS Query Activity",
            "severity": "High",
            "src_ip": "10.42.10.22",
            "dst_ip": "10.42.20.53",
            "first_observed": "2026-09-02T14:06:00.267714+00:00",
            "last_observed": "2026-09-02T14:17:58.129727+00:00",
            "evidence_summary": "Host 10.42.10.22 issued 75 DNS queries (threshold: 20).",
            "confidence_score": 0.72,
            "recommended_steps": ["Verify DNS client logs on 10.42.10.22."],
        },
    ]

    guide = frontend_app._build_finding_plain_guide(sample_findings[0])
    assert "10.42.10.21" in guide["what_happened"]
    assert "10.42.20.53" in guide["what_happened"]
    assert "translates domain names into IP addresses" in guide["what_it_means"]
    assert "75 DNS queries (threshold: 20)" in guide["why_detected"]
    assert "0.72" in guide["why_detected"]
    assert "not" in guide["should_i_worry"].lower() or "still trigger it" in guide["should_i_worry"].lower()
    assert len(guide["what_to_do_next"]) == 2

    quick = frontend_app._build_dashboard_quick_summary(
        sample_summary, sample_det_summary, sample_findings
    )
    assert "1,570 packets" in quick["activity"]
    assert "2 alert(s)" in quick["suspicious"]
    assert "60 / 100" in quick["suspicious"]
    assert "not confirmed attacks" in quick["suspicious"]
    assert "10.42.10.21" in quick["devices"]
    assert "10.42.20.53" in quick["devices"]
    assert len(quick["important_findings"]) == 2
    assert "Threat Detections" in quick["investigate_first"]

    # Zero-finding capture handled honestly
    quick_clean = frontend_app._build_dashboard_quick_summary(
        sample_summary,
        {"total_findings": 0, "highest_severity": "None", "overall_risk_score": 0},
        [],
    )
    assert "No suspicious activities triggered" in quick_clean["suspicious"]
    assert quick_clean["important_findings"] == []
    assert "No alerts require urgent triage" in quick_clean["investigate_first"]

    # Unavailable detection summary never fabricates "0 alerts"
    quick_unavail = frontend_app._build_dashboard_quick_summary(sample_summary, None, None)
    assert "could not be loaded" in quick_unavail["suspicious"]

    # Glossary covers required beginner terms accurately
    glossary = dict(frontend_app._GLOSSARY_TERMS)
    for term in ("DNS", "Source IP", "Destination IP", "Confidence", "Severity"):
        assert term in glossary and len(glossary[term]) > 20


def test_reconstruction_ui_beginner_friendly_and_preserves_evidence(monkeypatch) -> None:
    """Verify Attack Reconstruction shows plain-English summaries and preserves technical evidence."""

    class _Ctx:
        def __init__(self, recorder, kind: str, label: str = "", expanded: bool | None = None) -> None:
            self.recorder = recorder
            self.kind = kind
            self.label = label
            self.expanded = expanded

        def __enter__(self):
            self.recorder.events.append(("enter", self.kind, self.label, self.expanded))
            return self

        def __exit__(self, exc_type, exc, tb):
            self.recorder.events.append(("exit", self.kind, self.label, self.expanded))
            return False

    class _FakeStreamlit:
        def __init__(self) -> None:
            self.events: list[tuple] = []
            self.session_state: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def subheader(self, text: str) -> None:
            self.events.append(("subheader", text))

        def info(self, text: str) -> None:
            self.events.append(("info", text))

        def caption(self, text: str) -> None:
            self.events.append(("caption", text))

        def metric(self, label: str, value, help: str | None = None) -> None:
            pass

        def columns(self, count: int):
            return [self for _ in range(count)]

        def markdown(self, text: str) -> None:
            self.events.append(("markdown", text))

        def write(self, text: str) -> None:
            self.events.append(("write", text))

        def code(self, body: str, language: str | None = None, wrap_lines: bool = False) -> None:
            self.events.append(("code", body, language, wrap_lines))

        def warning(self, text: str) -> None:
            self.events.append(("warning", text))

        def error(self, text: str) -> None:
            self.events.append(("error", text))

        def button(self, label: str, key: str | None = None) -> bool:
            return False

        def container(self, border: bool = False):
            return _Ctx(self, "container")

        def expander(self, label: str, expanded: bool = False):
            return _Ctx(self, "expander", label, expanded)

    fake_st = _FakeStreamlit()
    monkeypatch.setattr(frontend_app, "st", fake_st)

    recon = {
        "analysis_id": "aid_recon",
        "timeline_event_count": 40,
        "correlation_count": 1,
        "stage_count": 1,
        "stages": [
            {
                "stage_id": "stg_00112233",
                "stage_name": "Insufficient Evidence",
                "classification_status": "Insufficient Evidence",
                "confidence": 0.50,
                "explanation": "Detected anomalous volume or pattern(s), but network evidence is insufficient to attribute a specific attack stage.",
                "supporting_evidence": "High-Frequency DNS Query Activity; High-Frequency DNS Query Activity",
                "supporting_finding_ids": ["fnd_b47f682a07e030cd", "fnd_88150ccb18fc347b"],
                "limitations": "Correlate with host logs before attributing an attack stage.",
            }
        ],
        "correlations": [
            {
                "correlation_id": "cor_f8ac1c8e176002ea",
                "correlation_score": 0.50,
                "duration_seconds": 718.24,
                "interval_start": "2026-09-02T14:06:00+00:00",
                "interval_end": "2026-09-02T14:17:58+00:00",
                "linking_ips": ["10.42.20.53"],
                "relationship_types": ["shared_destination_ip", "temporal_proximity"],
                "finding_ids": ["fnd_b47f682a07e030cd", "fnd_88150ccb18fc347b"],
                "packet_references": [1, 3, 91, 93],
                "explanation": "High-Frequency DNS Query Activity findings share 10.42.20.53.",
            }
        ],
        "narrative": {
            "observed_facts": [
                "Capture 'demo.pcap' contains 1592 packet(s) across 520 flow(s).",
            ],
            "detection_conclusions": [
                "[High] High-Frequency DNS Query Activity (fnd_b47f682a07e030cd): 75 DNS queries.",
                "[High] High-Frequency DNS Query Activity (fnd_88150ccb18fc347b): 75 DNS queries.",
            ],
            "possible_interpretations": [
                "Correlated sequence suggests possibly related DNS activity.",
            ],
            "uncertainties_and_limitations": [
                "Passive PCAP telemetry lacks endpoint process logs.",
                "-",
                "**N/A**",
            ],
            "important_source_ips": ["10.42.10.21", "10.42.10.22"],
            "important_destination_ips": ["10.42.20.53"],
            "evidence_references": {
                "fnd_b47f682a07e030cd": [1, 91],
                "fnd_88150ccb18fc347b": [3, 93],
            },
            "recommended_steps": ["Check DNS client logs on 10.42.10.21.", "  ", "-"],
        },
    }
    fake_st.session_state["ai_progression_result"] = {
        "aid_recon": {
            "provider_used": "gemini",
            "model_used": "gemini-2.5-flash-lite",
            "is_fallback": False,
            "grounding_warnings": ["Packet reference(s) not found in retrieved packets: 9999"],
            "progression_summary": (
                "Both hosts queried www.msftconnecttest.com and download.windowsupdate.com. "
                "This could be legitimate background activity.\n-\n*\n"
            ),
            "observed_stages": recon["stages"],
            "uncertainties": ["", "DNS RCODEs are not stored."],
        }
    }
    monkeypatch.setattr(
        frontend_app, "fetch_investigation_reconstruction", lambda *args, **kwargs: (True, recon)
    )
    monkeypatch.setattr(
        frontend_app,
        "fetch_detections",
        lambda *args, **kwargs: (
            True,
            {
                "findings": [
                    {
                        "finding_id": "fnd_b47f682a07e030cd",
                        "src_ip": "10.42.10.21",
                        "dst_ip": "10.42.20.53",
                    },
                    {
                        "finding_id": "fnd_88150ccb18fc347b",
                        "src_ip": "10.42.10.22",
                        "dst_ip": "10.42.20.53",
                    },
                ]
            },
        ),
    )

    frontend_app._render_reconstruction_tab("http://127.0.0.1:8000", "aid_recon")

    expander_labels = [ev[2] for ev in fake_st.events if ev[0] == "enter" and ev[1] == "expander"]
    assert "Technical Stage Details & Limitations" in expander_labels
    assert "Technical Correlation Details" in expander_labels
    assert "Full Technical Narrative & Evidence" in expander_labels
    assert "Full AI Analysis & Technical Details" in expander_labels
    assert "View Reference Verification Details" in expander_labels
    # All technical expanders start collapsed for beginner readability
    assert all(ev[3] is False for ev in fake_st.events if ev[0] == "enter" and ev[1] == "expander")

    all_text = "\n".join(str(ev[1]) for ev in fake_st.events if ev[0] in ("markdown", "write", "warning", "code"))
    # Stage assessment keeps original status/confidence & dynamic source IP count wording
    assert "[Insufficient Evidence] Insufficient Evidence (confidence 0.50)" in all_text
    assert "TraceNet detected unusual DNS activity from two source IP addresses." in all_text
    assert "does not establish that an attack occurred" in all_text
    # Ensure non-finding PCAP hosts never inflate the source IP count (e.g., 5 hosts vs 2 finding src_ips)
    two_ip_findings = [
        {"finding_id": "fnd_b47f682a07e030cd", "src_ip": "10.42.10.21", "dst_ip": "10.42.20.53"},
        {"finding_id": "fnd_88150ccb18fc347b", "src_ip": "10.42.10.22", "dst_ip": "10.42.20.53"},
    ]
    inflated_narrative = {
        **recon["narrative"],
        "important_source_ips": ["10.42.10.21", "10.42.10.22", "10.42.10.23", "10.42.10.24", "10.42.10.25"],
    }
    assert (
        "from two source IP addresses"
        in frontend_app._build_stage_plain_summary(
            recon["stages"][0], inflated_narrative, findings=two_ip_findings
        )
    )
    # Fallback regex path also extracts distinct source IPs from matching detection_conclusions only
    fallback_narrative = {
        **inflated_narrative,
        "detection_conclusions": [
            "[High] High-Frequency DNS Query Activity (fnd_b47f682a07e030cd): Host 10.42.10.21 issued 75 DNS queries.",
            "[High] High-Frequency DNS Query Activity (fnd_88150ccb18fc347b): Host 10.42.10.22 issued 75 DNS queries.",
        ],
    }
    assert (
        "from two source IP addresses"
        in frontend_app._build_stage_plain_summary(recon["stages"][0], fallback_narrative)
    )
    # Dynamic count for 3 distinct source IPs (not hardcoded to two)
    three_ip_findings = [
        {"finding_id": "fnd_1", "src_ip": "10.0.0.1"},
        {"finding_id": "fnd_2", "src_ip": "10.0.0.2"},
        {"finding_id": "fnd_3", "src_ip": "10.0.0.3"},
    ]
    three_stage = {**recon["stages"][0], "supporting_finding_ids": ["fnd_1", "fnd_2", "fnd_3"]}
    assert "from 3 source IP addresses" in frontend_app._build_stage_plain_summary(
        three_stage, inflated_narrative, findings=three_ip_findings
    )
    # Correlation plain-English summary uses source IP wording & dynamic destination IP
    assert (
        "Two source IP addresses generated unusually frequent DNS requests to the same DNS server (`10.42.20.53`) during the capture."
        in all_text
    )
    assert "Both alerts sent" not in all_text
    assert "cor_f8ac1c8e176002ea" in all_text
    assert "718.24s" in all_text
    assert "shared_destination_ip" in all_text
    assert "1, 3, 91, 93" in all_text
    # All four narrative categories present
    for cat in (
        "**Observed Facts:**",
        "**Detection Engine Conclusions:**",
        "**Possible Interpretations:**",
        "**Uncertainties & Limitations:**",
    ):
        assert cat in all_text
    # Concise AI conclusion first + stage/finding/correlation IDs preserved in expander
    assert "**AI Conclusion:**" in all_text
    assert "Windows connectivity checks and updates" in all_text
    assert "legitimate background activity" in all_text
    assert "stg_00112233" in all_text
    assert "fnd_b47f682a07e030cd" in all_text
    # Grounding warnings remain visible & never hidden
    assert any("**Reference Check:**" in ev[1] for ev in fake_st.events if ev[0] == "warning")
    assert "9999" in all_text
    # Empty placeholders removed
    assert "\n-\n" not in f"\n{all_text}\n"
    assert "**N/A**" not in all_text


def test_ai_assistant_ui_summary_expander_and_notices(monkeypatch) -> None:
    """Verify AI Assistant shows plain-English summary first and organizes full evidence cleanly."""

    class _Ctx:
        def __init__(self, recorder, kind: str, label: str = "", expanded: bool | None = None) -> None:
            self.recorder = recorder
            self.kind = kind
            self.label = label
            self.expanded = expanded

        def __enter__(self):
            self.recorder.events.append(("enter", self.kind, self.label, self.expanded))
            return self

        def __exit__(self, exc_type, exc, tb):
            self.recorder.events.append(("exit", self.kind, self.label, self.expanded))
            return False

    class _FakeStreamlit:
        def __init__(self) -> None:
            self.events: list[tuple] = []
            self.session_state: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def subheader(self, text: str) -> None:
            self.events.append(("subheader", text))

        def info(self, text: str) -> None:
            self.events.append(("info", text))

        def caption(self, text: str) -> None:
            self.events.append(("caption", text))

        def markdown(self, text: str) -> None:
            self.events.append(("markdown", text))

        def write(self, text: str) -> None:
            self.events.append(("write", text))

        def code(self, body: str, language: str | None = None, wrap_lines: bool = False) -> None:
            self.events.append(("code", body, language, wrap_lines))

        def warning(self, text: str) -> None:
            self.events.append(("warning", text))

        def error(self, text: str) -> None:
            self.events.append(("error", text))

        def divider(self) -> None:
            pass

        def columns(self, count: int):
            return [self for _ in range(count)]

        def button(
            self,
            label: str,
            key: str | None = None,
            type: str | None = None,
            use_container_width: bool = False,
        ) -> bool:
            return False

        def text_area(self, label: str, key: str | None = None, max_chars: int = 1000, placeholder: str = "") -> str:
            return ""

        def container(self, border: bool = False):
            return _Ctx(self, "container")

        def expander(self, label: str, expanded: bool = False):
            return _Ctx(self, "expander", label, expanded)

    fake_st = _FakeStreamlit()
    monkeypatch.setattr(frontend_app, "st", fake_st)
    monkeypatch.setattr(
        frontend_app,
        "fetch_detections",
        lambda *args, **kwargs: (
            True,
            {
                "findings": [
                    {
                        "finding_id": "fnd_314acd59b0a539f6",
                        "category": "dns_anomaly",
                        "src_ip": "10.42.10.21",
                        "dst_ip": "10.42.20.53",
                    },
                    {
                        "finding_id": "fnd_6e45ebb07d99b61e",
                        "category": "dns_anomaly",
                        "src_ip": "10.42.10.22",
                        "dst_ip": "10.42.20.53",
                    },
                ]
            },
        ),
    )

    dup_lim = "Endpoint process IDs are unavailable from passive PCAP telemetry."
    fake_st.session_state["ai_qa_result"] = {
        "aid_qa": {
            "provider_used": "gemini",
            "model_used": "gemini-2.5-flash-lite",
            "is_fallback": False,
            "grounding_warnings": ["Packet reference(s) not found in retrieved packets: 9999"],
            "answer": (
                "### Observed Facts\n"
                "- Finding `fnd_314acd59b0a539f6` and `fnd_6e45ebb07d99b61e` queried "
                "`www.msftconnecttest.com` and `download.windowsupdate.com`.\n"
                "- Correlation `cor_8656570106202b97` linked both findings.\n"
                "### AI Interpretations\n"
                "- This may reflect normal background activity.\n"
                "### Recommended Verification Steps\n"
                "- Check DNS client logs.\n"
                f"### Uncertainties and Limitations\n- {dup_lim}\n-\n"
            ),
            "cited_finding_ids": ["fnd_314acd59b0a539f6", "fnd_6e45ebb07d99b61e"],
            "packet_references": [1, 91, 240],
            "confidence_note": "Grounding check flagged unsupported references in the LLM response.",
            "uncertainties": [dup_lim, "DNS RCODEs are not stored in packet metadata.", ""],
        }
    }

    frontend_app._render_ai_assistant_tab("http://127.0.0.1:8000", "aid_qa")

    expanders = [ev for ev in fake_st.events if ev[0] == "enter" and ev[1] == "expander"]
    labels = [ev[2] for ev in expanders]
    assert "Full AI Investigation & Technical Evidence" in labels
    assert "View Reference Verification Details" in labels
    assert all(ev[3] is False for ev in expanders)

    all_md = "\n".join(ev[1] for ev in fake_st.events if ev[0] == "markdown")
    all_captions = "\n".join(ev[1] for ev in fake_st.events if ev[0] == "caption")
    all_code = "\n".join(ev[1] for ev in fake_st.events if ev[0] == "code")

    # Beginner-friendly dynamic summary matches actual evidence
    assert (
        "**Summary:** TraceNet detected unusually frequent DNS requests from two source IP addresses. "
        "Both communicated with the same DNS server. Some requested domains are associated with "
        "Microsoft connectivity checks and updates. This may be normal background activity, but further "
        "investigation is needed. The available PCAP evidence does not confirm an attack."
    ) in all_md

    # Full technical evidence preserved inside expander
    for token in (
        "### Observed Facts",
        "### AI Interpretations",
        "### Recommended Verification Steps",
        "fnd_314acd59b0a539f6",
        "cor_8656570106202b97",
    ):
        assert token in all_md
    assert "1, 91, 240" in all_code

    # Verification notices preserved cleanly without repeating Assessment Note or duplicate limitations
    assert any("**Reference Check:**" in ev[1] for ev in fake_st.events if ev[0] == "warning")
    assert all_captions.count("Assessment:") == 1
    assert "Verified Findings: 2 | Verified Packet Refs: 3" in all_captions
    assert all_md.count(dup_lim) == 1
    assert "DNS RCODEs are not stored in packet metadata." in all_md
    assert "\n-\n" not in f"\n{all_md}\n"

    # Insufficient-evidence answer handled clearly without fabricating findings
    insuff_summary = frontend_app._build_qa_plain_summary(
        {"answer": "Insufficient evidence in this PCAP to determine which process sent the traffic.", "cited_finding_ids": []}
    )
    assert "does not contain enough information" in insuff_summary


def test_zero_and_nonzero_findings_timeline_and_reconstruction_wording(monkeypatch) -> None:
    """Zero-finding captures must never claim alerts or unusual activity while preserving IPP/CUPS facts."""

    class _Ctx:
        def __init__(self, recorder, kind: str, label: str = "", expanded: bool | None = None) -> None:
            self.recorder = recorder
            self.kind = kind
            self.label = label
            self.expanded = expanded

        def __enter__(self):
            self.recorder.events.append(("enter", self.kind, self.label, self.expanded))
            return self

        def __exit__(self, exc_type, exc, tb):
            self.recorder.events.append(("exit", self.kind, self.label, self.expanded))
            return False

    class _FakeStreamlit:
        def __init__(self) -> None:
            self.events: list[tuple] = []
            self.session_state: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def subheader(self, text: str) -> None:
            self.events.append(("subheader", text))

        def info(self, text: str) -> None:
            self.events.append(("info", text))

        def caption(self, text: str) -> None:
            self.events.append(("caption", text))

        def metric(self, label: str, value, help: str | None = None) -> None:
            pass

        def columns(self, count: int):
            return [self for _ in range(count)]

        def multiselect(self, label: str, options, default, key=None):
            return list(default)

        def selectbox(self, label: str, options, index: int = 0, key=None):
            return options[index]

        def dataframe(self, rows, use_container_width: bool = True, hide_index: bool = True) -> None:
            self.events.append(("dataframe", rows))

        def markdown(self, text: str) -> None:
            self.events.append(("markdown", text))

        def write(self, text: str) -> None:
            self.events.append(("write", text))

        def code(self, body: str, language: str | None = None, wrap_lines: bool = False) -> None:
            self.events.append(("code", body, language, wrap_lines))

        def warning(self, text: str) -> None:
            self.events.append(("warning", text))

        def error(self, text: str) -> None:
            self.events.append(("error", text))

        def button(self, label: str, key: str | None = None, type: str | None = None, use_container_width: bool = False) -> bool:
            return False

        def container(self, border: bool = False):
            return _Ctx(self, "container")

        def expander(self, label: str, expanded: bool = False):
            return _Ctx(self, "expander", label, expanded)

    # 1. Zero-finding capture (with real narrative.py sentinel string + IPP/CUPS telemetry)
    zero_recon = {
        "analysis_id": "aid_zero",
        "timeline_event_count": 2,
        "correlation_count": 0,
        "stage_count": 1,
        "stages": [
            {
                "stage_id": "stg_zero",
                "stage_name": "Insufficient Evidence",
                "classification_status": "Insufficient Evidence",
                "confidence": 0.0,
                "explanation": "No threat detections triggered.",
                "supporting_evidence": "No findings.",
                "supporting_finding_ids": [],
                "limitations": "Passive PCAP telemetry only.",
            }
        ],
        "correlations": [],
        "narrative": {
            "observed_facts": [
                "Capture 'ipp_cups.pcap' contains 279 packet(s) across 4 flow(s).",
                "Observed HTTP User-Agent header(s): 'CUPS/1.3.7' at packets #3, #6 (IPP communication).",
            ],
            "detection_conclusions": [
                "No rule-based threat detections were triggered for this capture.",
            ],
            "possible_interpretations": [
                "Insufficient correlated evidence to infer a multi-step attack sequence.",
            ],
            "uncertainties_and_limitations": [
                "Passive PCAP telemetry lacks endpoint process logs.",
            ],
            "important_source_ips": ["192.168.1.10"],
            "important_destination_ips": ["192.168.1.20"],
            "evidence_references": {},
            "recommended_steps": [],
        },
    }
    zero_timeline = {
        "analysis_id": "aid_zero",
        "total_events": 2,
        "events": [
            {
                "timestamp": "2008-05-16T16:05:00+00:00",
                "evidence_source": "packet",
                "event_category": "http_request",
                "severity": None,
                "src_ip": "192.168.1.10",
                "dst_ip": "192.168.1.20",
                "protocol": "TCP",
                "description": "HTTP POST /printers/IPP (CUPS/1.3.7)",
                "related_finding_ids": [],
                "packet_references": [3],
            }
        ],
    }

    fake_st = _FakeStreamlit()
    fake_st.session_state["ai_progression_result"] = {
        "aid_zero": {
            "provider_used": "deterministic_fallback",
            "model_used": "deterministic",
            "is_fallback": True,
            "grounding_warnings": [],
            "progression_summary": "Insufficient evidence.",
            "observed_stages": zero_recon["stages"],
            "uncertainties": ["Passive PCAP telemetry only."],
        }
    }
    monkeypatch.setattr(frontend_app, "st", fake_st)
    monkeypatch.setattr(
        frontend_app, "fetch_investigation_reconstruction", lambda *args, **kwargs: (True, zero_recon)
    )
    monkeypatch.setattr(
        frontend_app, "fetch_detections", lambda *args, **kwargs: (True, {"findings": []})
    )
    monkeypatch.setattr(
        frontend_app, "fetch_investigation_timeline", lambda *args, **kwargs: (True, zero_timeline)
    )

    frontend_app._render_timeline_tab("http://127.0.0.1:8000", "aid_zero")
    frontend_app._render_reconstruction_tab("http://127.0.0.1:8000", "aid_zero")

    all_text = "\n".join(
        str(ev[1]) for ev in fake_st.events if ev[0] in ("markdown", "write", "info")
    )
    assert "raised **1 alert(s)**" not in all_text
    assert "raised 1 alert(s)" not in all_text
    assert "unusual network activity" not in all_text.lower()
    assert "suspicious" not in all_text.lower()
    assert "No rule-based threat detections were triggered" in all_text
    assert "insufficient evidence" in all_text.lower()
    # Legitimate IPP/CUPS telemetry preserved in both timeline and narrative
    assert "CUPS/1.3.7" in all_text
    df_events = [ev[1] for ev in fake_st.events if ev[0] == "dataframe"]
    assert df_events and "IPP" in df_events[0][0]["Description"]

    # Also verify fallback when findings fetch returns None (relies solely on narrative sentinel)
    zero_summaries_fallback = frontend_app._build_narrative_plain_summaries(
        zero_recon["narrative"], zero_recon, findings=None
    )
    assert zero_summaries_fallback["detection_conclusions"] == (
        "No rule-based threat detections were triggered for this capture."
    )
    assert "unusual" not in frontend_app._build_stage_plain_summary(
        zero_recon["stages"][0], zero_recon["narrative"], findings=None
    ).lower()

    # 2. Non-zero findings preserve dynamic alert counts
    nonzero_narrative = {
        **zero_recon["narrative"],
        "detection_conclusions": [
            "[High] High-Frequency DNS Query Activity (fnd_1): Host 10.42.10.21 issued 75 DNS queries.",
            "[High] High-Frequency DNS Query Activity (fnd_2): Host 10.42.10.22 issued 75 DNS queries.",
        ],
    }
    nonzero_recon = {**zero_recon, "correlation_count": 1, "narrative": nonzero_narrative}
    nonzero_summaries = frontend_app._build_narrative_plain_summaries(
        nonzero_narrative, nonzero_recon, findings=[{"finding_id": "fnd_1"}, {"finding_id": "fnd_2"}]
    )
    assert "raised **2 alert(s)**" in nonzero_summaries["detection_conclusions"]
    assert "1 related sequence(s)" in nonzero_summaries["possible_interpretations"]
