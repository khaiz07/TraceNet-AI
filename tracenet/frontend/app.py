"""Streamlit SOC Analyst Dashboard entry point for TraceNet AI."""

import json
from pathlib import Path
import re
import sys

# Ensure repository root is importable when launched via `streamlit run`.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st

from tracenet.ai.grounding import clean_limitation_list
from tracenet.config import get_settings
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

_EXAMPLE_QUESTIONS = [
    "What happened during this investigation?",
    "Are there signs of malicious activity?",
    "Which IP addresses communicated?",
    "Explain the suspicious network activity.",
    "What should a SOC analyst investigate next?",
]

_SEVERITY_BADGES: dict[str, str] = {
    "Critical": "🔴 Critical",
    "High": "🟠 High",
    "Medium": "🟡 Medium",
    "Low": "🔵 Low",
    "None": "🟢 None",
}

_STAGE_STATUS_EXPLANATIONS: dict[str, str] = {
    "Observed Activity": "Direct network traffic or unconfirmed attempt observed; does not prove compromise.",
    "Potential Attack Stage": "Pattern consistent with a possible attack phase; benign explanations may still apply.",
    "Insufficient Evidence": "Available packets do not provide enough evidence to assign an attack stage.",
    "Confirmed": "Supported by verified evidence; rarely established from passive packet captures alone.",
}


_CATEGORY_LABELS: dict[str, str] = {
    "port_scan": "Port Scan",
    "brute_force": "Brute-Force Auth",
    "dns_anomaly": "DNS Anomaly",
    "c2_beaconing": "C2 Beaconing",
    "data_exfiltration": "Large Outbound Transfer",
    "suspicious_http": "Suspicious HTTP",
    "icmp_anomaly": "ICMP Anomaly",
}

_CATEGORY_EXPLANATIONS: dict[str, str] = {
    "port_scan": (
        "One device tried connecting to many numbered service ports on another device. "
        "Attackers do this to find open services, though security scanners and monitoring tools can look similar."
    ),
    "brute_force": (
        "Repeated failed login or authentication attempts were seen in unencrypted metadata. "
        "This can signal password guessing, or a misconfigured script using outdated credentials."
    ),
    "dns_anomaly": (
        "DNS is the system that translates domain names into IP addresses. "
        "This alert flags unusually frequent, long, or unusual DNS lookups—which can happen with normal OS updates, "
        "apps, or DNS-based abuse such as domain generation or tunneling."
    ),
    "c2_beaconing": (
        "Repeated outbound connections occurred at unusually regular time intervals (like a steady heartbeat). "
        "Both malware check-ins and legitimate software update or monitoring pollers can produce this pattern."
    ),
    "data_exfiltration": (
        "An unusually large volume of data left a device compared to the detection threshold. "
        "This marks a transfer worth verifying—not proof of stolen data, since backups and uploads also move large files."
    ),
    "suspicious_http": (
        "Unencrypted web (HTTP) request text contained patterns often seen in web attacks (such as path traversal or SQL syntax). "
        "It does not prove the request succeeded, and encrypted HTTPS traffic cannot be inspected here."
    ),
    "icmp_anomaly": (
        "An unusually high number or size of ICMP messages (commonly used by 'ping' diagnostics) was observed. "
        "Network troubleshooting tools can also trigger this pattern."
    ),
}

_SEVERITY_EXPLANATIONS: dict[str, str] = {
    "Critical": (
        "Check this right away. Critical severity flags high-priority behavior that needs prompt review, "
        "though passive network packets alone do not confirm a breach."
    ),
    "High": (
        "Prioritize checking this soon. High severity means the pattern strongly warrants investigation, "
        "though legitimate software or routine network tasks can still trigger it."
    ),
    "Medium": (
        "Review this during triage. Medium severity indicates unusual activity that often has benign explanations "
        "and should be checked against device logs."
    ),
    "Low": (
        "Keep in mind for context. Low severity marks minor or borderline patterns that rarely indicate danger on their own."
    ),
    "None": "No rule thresholds were exceeded in the visible capture data.",
}

_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "None": 0,
}

_GLOSSARY_TERMS: list[tuple[str, str]] = [
    ("DNS", "The system that translates domain names (like example.com) into IP addresses. Standard port 53 DNS is plaintext (unencrypted)."),
    ("Source IP", "The IP address of the device that initiated the observed communication."),
    ("Destination IP", "The IP address of the device or server receiving the observed communication."),
    ("Port", "A numbered doorway on a device for a specific service (for example, 53 for DNS, 80 for HTTP, 443 for HTTPS)."),
    ("Protocol", "The rules devices use to communicate (TCP for reliable connections, UDP for lightweight messages, ICMP for diagnostics)."),
    ("Network Flow", "Packets grouped between the same two IP addresses, ports, and protocol—similar to one conversation."),
    ("Confidence", "How strongly the observed evidence matches the detection rule (0.00–1.00). It is not the probability that an attack succeeded."),
    ("Severity", "How important the detected activity is for investigation (Low, Medium, High, or Critical)."),
    ("Risk Score", "A 0–100 summary calculated from the severities of all triggered alerts in this capture."),
    ("Threshold", "The configured limit (for example, 20 DNS queries) that must be exceeded before a rule raises an alert."),
    ("Packet / PCAP", "A packet is a single unit of network data; a PCAP file stores recorded packets from a network capture."),
    ("TCP SYN", "The opening packet sent to request a TCP connection; many SYN requests across ports can indicate port scanning."),
]


def _category_label(category: str) -> str:
    return _CATEGORY_LABELS.get(category, category.replace("_", " ").title())


def _severity_label(severity: str | None) -> str:
    if not severity:
        return "-"
    return _SEVERITY_BADGES.get(severity, severity)


def _build_finding_plain_guide(finding: dict) -> dict[str, str | list[str]]:
    """Build a beginner-friendly 5-part explanation strictly from actual finding data."""
    category = str(finding.get("category") or "")
    det_name = str(finding.get("detection_name") or _category_label(category) or "Suspicious Activity")
    severity = str(finding.get("severity") or "None")
    src_ip = finding.get("src_ip")
    dst_ip = finding.get("dst_ip")
    evidence_summary = str(finding.get("evidence_summary") or "").strip()
    conf = finding.get("confidence_score")
    conf_text = f"{conf:.2f}" if isinstance(conf, (int, float)) and not isinstance(conf, bool) else "N/A"
    first_obs = finding.get("first_observed")
    last_obs = finding.get("last_observed")

    if src_ip and dst_ip:
        actor_text = f"Device `{src_ip}` communicated with `{dst_ip}`"
    elif src_ip:
        actor_text = f"Device `{src_ip}` generated observed network activity"
    elif dst_ip:
        actor_text = f"Traffic was sent to device `{dst_ip}`"
    else:
        actor_text = "Observed network traffic matched a detection rule"

    time_note = f" between `{first_obs}` and `{last_obs}`" if first_obs and last_obs else ""
    what_happened = f"{actor_text}{time_note}, triggering **{det_name}**."

    what_it_means = _CATEGORY_EXPLANATIONS.get(
        category,
        "A rule-based check spotted a network pattern that differs from typical baseline limits and warrants review.",
    )

    why_parts = []
    if evidence_summary:
        why_parts.append(evidence_summary)
    why_parts.append(
        f"Rule confidence is `{conf_text}` (0.00–1.00: how strongly the observed evidence matches the rule)."
    )
    why_detected = " ".join(why_parts)

    should_i_worry = _SEVERITY_EXPLANATIONS.get(
        severity,
        "Review this alert in context; passive packet alerts are indicators to check, not proof of compromise.",
    )

    next_steps = _clean_display_bullets(finding.get("recommended_steps"))
    return {
        "what_happened": what_happened,
        "what_it_means": what_it_means,
        "why_detected": why_detected,
        "should_i_worry": should_i_worry,
        "what_to_do_next": next_steps,
    }


def _build_dashboard_quick_summary(
    summary_data: dict,
    det_summary: dict | None,
    findings: list[dict] | None,
) -> dict[str, str | list[str]]:
    """Summarize observed traffic and alerts in plain English using only real API data."""
    summary = summary_data.get("summary", {})
    total_packets = int(summary.get("total_packets", 0) or 0)
    total_bytes = int(summary.get("total_bytes", 0) or 0)
    flow_count = int(summary_data.get("flow_count", 0) or 0)
    proto_dist = summary.get("protocol_distribution") or {}
    proto_list = ", ".join(f"{proto} ({count})" for proto, count in list(proto_dist.items())[:5])

    activity = (
        f"Recorded **{total_packets:,} packets** ({total_bytes:,} captured packet bytes) "
        f"grouped into **{flow_count:,} conversation(s)**"
        + (f" across {proto_list}." if proto_list else ".")
    )

    if isinstance(det_summary, dict):
        total_findings = int(det_summary.get("total_findings", 0) or 0)
        if total_findings == 0:
            suspicious = (
                "No suspicious activities triggered the current detection rules. "
                "Keep in mind that encrypted payloads (HTTPS/SSH) and host-side events are not visible in passive PCAPs."
            )
        else:
            highest = _severity_label(det_summary.get("highest_severity", "None"))
            risk_score = det_summary.get("overall_risk_score", 0)
            suspicious = (
                f"Yes — **{total_findings} alert(s)** triggered (highest severity: **{highest}**, "
                f"overall Risk Score: **{risk_score} / 100**). Alerts are indicators to check, not confirmed attacks."
            )
    else:
        suspicious = "Detection summary could not be loaded right now. Open the **Threat Detections** tab to retry."

    top_ips = [
        str(item.get("ip"))
        for item in (summary.get("top_communicating_ips") or [])
        if isinstance(item, dict) and item.get("ip")
    ][:5]
    devices_parts: list[str] = []
    if top_ips:
        devices_parts.append("Most active devices: " + ", ".join(f"`{ip}`" for ip in top_ips))
    if isinstance(det_summary, dict):
        affected_src = [ip for ip in (det_summary.get("affected_source_ips") or []) if ip][:4]
        affected_dst = [ip for ip in (det_summary.get("affected_destination_ips") or []) if ip][:4]
        if affected_src or affected_dst:
            alert_devs = []
            if affected_src:
                alert_devs.append("initiating: " + ", ".join(f"`{ip}`" for ip in affected_src))
            if affected_dst:
                alert_devs.append("receiving: " + ", ".join(f"`{ip}`" for ip in affected_dst))
            devices_parts.append("Involved in alerts — " + "; ".join(alert_devs))
    devices = ". ".join(devices_parts) + "." if devices_parts else "No IP-based devices were identified."

    important_items: list[str] = []
    sorted_findings: list[dict] = []
    if findings:
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                -_SEVERITY_ORDER.get(str(f.get("severity")), 0),
                -(f.get("confidence_score") or 0.0),
                str(f.get("finding_id") or ""),
            ),
        )
        for f in sorted_findings[:3]:
            src = f.get("src_ip") or "-"
            dst = f.get("dst_ip") or "-"
            important_items.append(
                f"{_severity_label(f.get('severity'))} — **{f.get('detection_name', 'Alert')}** "
                f"(`{src}` → `{dst}`)"
            )

    if sorted_findings:
        top = sorted_findings[0]
        top_src = top.get("src_ip") or "the listed source IP"
        investigate_first = (
            f"Open **Threat Detections** and start with **{top.get('detection_name', 'the top finding')}** "
            f"involving `{top_src}` ({_severity_label(top.get('severity'))}). "
            "Then inspect its referenced packet numbers in **Extracted Packet Records** below, "
            "or check **AI Assistant & Report** for a plain-language summary."
        )
    elif isinstance(det_summary, dict) and int(det_summary.get("total_findings", 0) or 0) == 0:
        investigate_first = (
            "No alerts require urgent triage. You can review the top communicating devices below "
            "or ask the **AI Assistant & Report** tab what normal traffic was observed."
        )
    else:
        investigate_first = (
            "Open the **Threat Detections** tab to review any triggered alerts and check their packet references."
        )

    return {
        "activity": activity,
        "suspicious": suspicious,
        "devices": devices,
        "important_findings": important_items,
        "investigate_first": investigate_first,
    }


def _render_glossary_expander() -> None:
    """Render a compact, collapsed glossary of key network and security terms."""
    with st.expander("Plain-English Glossary (Key Network & Security Terms)", expanded=False):
        lines = [f"- **{term}**: {desc}" for term, desc in _GLOSSARY_TERMS]
        st.markdown("\n".join(lines))


def _format_provider_caption(payload: dict) -> str:
    provider = payload.get("provider_used", "unknown")
    model = payload.get("model_used", "unknown")
    if payload.get("is_fallback"):
        return f"AI Provider: `Deterministic Fallback (Offline)` (`{provider}` / `{model}`)"
    return f"AI Provider: `{provider}` | Model: `{model}` (Live LLM)"


def _render_grounding_warnings(warnings: list[str]) -> None:
    """Display provider fallback notices and reference verification warnings clearly."""
    if not warnings:
        return
    provider_notices = [
        w
        for w in warnings
        if "deterministic fallback was used" in w.lower()
        or w.lower().startswith("configured provider ")
    ]
    ref_warnings = [w for w in warnings if w not in provider_notices]

    for notice in provider_notices:
        st.warning(f"**AI Provider Fallback Notice:** {notice}")

    if ref_warnings:
        st.warning(
            "**Reference Check:** Some AI references could not be verified against the retrieved "
            "evidence. Treat unverified claims cautiously and rely on the verified evidence below."
        )
        with st.expander("View Reference Verification Details", expanded=False):
            details_md = _format_bullet_markdown(ref_warnings)
            if details_md:
                st.markdown(details_md)


_EMPTY_MD_LIST_LINE_RE = re.compile(
    r"^\s*(?:[-*•—–]+|\d+[.)])\s*(?:[*_`~]*(?:n/?a|none|null|unknown|not\s+applicable|not\s+available|[-*•—–:`]+)[*_`~]*\.?)?\s*$",
    re.IGNORECASE,
)
_UNCERTAINTIES_HEADING_RE = re.compile(
    r"^\s*(?:#{1,6}\s*)?(?:\*{1,2})?(?:shared\s+)?uncertainties(?:\s*(?:&|and)\s*limitations)?(?:\s*[:*])*\s*$",
    re.IGNORECASE,
)
_ANY_MD_HEADING_RE = re.compile(r"^\s*(?:#{1,6}\s+\S|\*{2}[^*\n]+:?\*{2}\s*$)")
_PKT_PROTO_UDP_RE = re.compile(
    r"(?:protocol\s*[:=]\s*[`'\"]?UDP[`'\"]?|,\s*UDP\s*,|\bUDP\s+DNS\b)",
    re.IGNORECASE,
)
_PKT_PROTO_TCP_RE = re.compile(
    r"(?:protocol\s*[:=]\s*[`'\"]?TCP[`'\"]?|,\s*TCP\s*,|\bTCP\s+DNS\b)",
    re.IGNORECASE,
)


def _clean_display_bullets(items: list[str] | None) -> list[str]:
    """Remove blank, whitespace-only, or placeholder list entries without inventing content."""
    return clean_limitation_list(items, fallback_items=[])


def _clean_explanation_markdown(text: str | None) -> str:
    """Strip empty bullets and empty Uncertainties & Limitations headings from prose."""
    if not isinstance(text, str) or not text.strip():
        return ""
    filtered: list[str] = []
    for raw_line in text.splitlines():
        normalized = raw_line.replace("\u00a0", " ").replace("\u200b", "")
        if _EMPTY_MD_LIST_LINE_RE.match(normalized):
            continue
        filtered.append(normalized)

    # Drop standalone Uncertainties & Limitations headings that have no real content beneath them.
    result: list[str] = []
    idx = 0
    while idx < len(filtered):
        line = filtered[idx]
        if _UNCERTAINTIES_HEADING_RE.match(line):
            j = idx + 1
            has_body = False
            while j < len(filtered) and not _ANY_MD_HEADING_RE.match(filtered[j]):
                if filtered[j].strip():
                    has_body = True
                    break
                j += 1
            if not has_body:
                idx = j
                continue
        result.append(line)
        idx += 1

    return re.sub(r"\n{3,}", "\n\n", "\n".join(result)).strip()


def _has_udp_only_packet_evidence(text: str) -> bool:
    """Return True when packet-level evidence mentions UDP and contains no TCP packet evidence."""
    return bool(_PKT_PROTO_UDP_RE.search(text)) and not bool(_PKT_PROTO_TCP_RE.search(text))


def _normalize_protocol_wording(text: str) -> str:
    """Avoid describing UDP-only representative packet evidence as UDP/TCP traffic."""
    if not text or not _has_udp_only_packet_evidence(text):
        return text
    updated = re.sub(
        r"\b(?:unencrypted\s+)?(?:plaintext\s+)?UDP/TCP\s+port\s+53\s+(?:DNS\s+)?traffic\b",
        "unencrypted UDP DNS traffic on port 53",
        text,
        flags=re.IGNORECASE,
    )
    updated = re.sub(r"\bUDP/TCP\s+port\s+53\s+DNS\b", "UDP port 53 DNS", updated, flags=re.IGNORECASE)
    updated = re.sub(r"\bUDP/TCP\s+port\s+53\b", "UDP port 53", updated, flags=re.IGNORECASE)
    return updated


def _build_overall_quick_summary(findings: list[dict], cleaned_expl: str) -> str:
    """Build a concise 20-second plain-English summary for Explain All Findings."""
    src_ips = sorted({str(f["src_ip"]) for f in findings if f.get("src_ip")})
    dst_ips = sorted({str(f["dst_ip"]) for f in findings if f.get("dst_ip")})
    names = list(dict.fromkeys(str(f.get("detection_name") or _category_label(str(f.get("category") or ""))) for f in findings))
    if src_ips and dst_ips:
        who = f"{', '.join(f'`{ip}`' for ip in src_ips[:4])} communicated with {', '.join(f'`{ip}`' for ip in dst_ips[:4])}"
    elif src_ips:
        who = f"{', '.join(f'`{ip}`' for ip in src_ips[:4])} generated unusual traffic"
    else:
        who = "Network traffic matched detection rules"

    what_happened = f"**{len(findings)} alert(s)** triggered ({', '.join(names[:2])}): {who}."
    if _has_udp_only_packet_evidence(cleaned_expl) and "53" in cleaned_expl:
        what_happened += " Representative packets show unencrypted UDP DNS traffic on port 53."

    triggers = [str(f.get("evidence_summary") or "").strip() for f in findings[:3] if f.get("evidence_summary")]
    why_detected = " ".join(triggers) if triggers else "Observed traffic exceeded configured rule thresholds."
    if len(findings) > 3:
        why_detected += f" (Plus {len(findings) - 3} more alert(s) below.)"

    lines = [
        f"- **What happened?** {what_happened}",
        f"- **Why did TraceNet detect it?** {why_detected}",
        "- **Is it necessarily malicious?** No. These alerts show activity that exceeded rule limits and should be checked, but normal software updates or background apps can also trigger them.",
        "- **What should you investigate?** Start with the highest-severity alert below, open its evidence section for packet numbers, and check logs on the listed device(s).",
    ]
    return "\n".join(lines)


def _extract_short_ai_takeaway(cleaned_expl: str) -> str:
    """Return a short non-verbose AI takeaway without dumping long packet lists."""
    if not cleaned_expl:
        return ""
    keep_section = False
    for raw_line in cleaned_expl.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if line.startswith("#") or _ANY_MD_HEADING_RE.match(line):
            keep_section = any(k in low for k in ("why", "false positive", "benign", "interpretation", "summary"))
            continue
        if "packet #" in low and len(line) > 180:
            continue
        if keep_section:
            cleaned = re.sub(r"^\s*[-*•]\s*", "", line).strip()
            if cleaned:
                return cleaned[:320].rstrip() + ("…" if len(cleaned) > 320 else "")
    return "Open **Full AI Technical Explanation** below to inspect the detailed AI analysis and packet-by-packet notes."


def _format_bullet_markdown(items: list[str] | None) -> str:
    """Format cleaned items as one contiguous Markdown bullet list, or empty string."""
    cleaned = _clean_display_bullets(items)
    return "\n".join(f"- {item}" for item in cleaned)


def _format_numbered_markdown(items: list[str] | None) -> str:
    """Format cleaned items as one contiguous Markdown numbered list, or empty string."""
    cleaned = _clean_display_bullets(items)
    return "\n".join(f"{idx}. {item}" for idx, item in enumerate(cleaned, start=1))


def _clean_packet_refs(refs: list | None) -> list[int]:
    """Keep only valid positive integer packet indices for display."""
    cleaned: list[int] = []
    seen: set[int] = set()
    for val in refs or []:
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1 and val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def _format_verified_packet_refs(refs: list | None) -> str:
    """Format verified packet references clearly, handling empty results explicitly."""
    cleaned = _clean_packet_refs(refs)
    if not cleaned:
        return "None (no packet citations could be verified against retrieved evidence)"
    return str(cleaned)


def _render_ai_explanation_box(
    expl: dict,
    *,
    findings: list[dict] | None = None,
    is_overall: bool = False,
) -> None:
    """Display a short plain-English summary first, with full technical details in expanders."""
    st.caption(_format_provider_caption(expl))
    _render_grounding_warnings(expl.get("grounding_warnings", []))
    cleaned_expl = _normalize_protocol_wording(_clean_explanation_markdown(expl.get("explanation")))

    if is_overall and findings:
        st.markdown(_build_overall_quick_summary(findings, cleaned_expl))
    elif cleaned_expl:
        st.markdown(f"**Quick AI Takeaway:** {_extract_short_ai_takeaway(cleaned_expl)}")

    verified_findings = [
        f for f in (expl.get("cited_finding_ids") or []) if isinstance(f, str) and f.strip()
    ]
    verified_pkts = _clean_packet_refs(expl.get("packet_references"))
    st.caption(
        f"Verified Finding IDs: {', '.join(verified_findings) if verified_findings else 'None'} | "
        f"Verified Packet Refs: {len(verified_pkts) if verified_pkts else 'None (no packet citations could be verified against retrieved evidence)'}"
    )

    if cleaned_expl:
        with st.expander("Full AI Technical Explanation", expanded=False):
            st.markdown(cleaned_expl)

    if verified_pkts:
        with st.expander(f"Verified Packet References ({len(verified_pkts)})", expanded=False):
            st.code(", ".join(str(idx) for idx in verified_pkts), language="text", wrap_lines=True)

    uncertainties_md = _format_bullet_markdown(expl.get("uncertainties"))
    if uncertainties_md:
        with st.expander("Uncertainties & Limitations", expanded=False):
            st.markdown(uncertainties_md)


def _render_sidebar(api_base_url: str, max_upload_bytes: int) -> None:
    """Render capture upload, existing analysis loader, and health check in sidebar."""
    with st.sidebar:
        st.header("Capture & Analysis")
        max_mb = max_upload_bytes // (1024 * 1024)
        uploaded = st.file_uploader(
            f"Upload PCAP / PCAPNG (max {max_mb} MB)",
            type=["pcap", "pcapng"],
            help="Uploaded captures are stored locally inside the project data directory.",
        )
        if uploaded is not None and st.button(
            "Analyze Capture", type="primary", use_container_width=True
        ):
            ok, upload_result = upload_pcap_file(
                api_base_url,
                uploaded.name,
                uploaded.getvalue(),
            )
            if ok and isinstance(upload_result, dict):
                st.session_state["active_analysis_id"] = upload_result["analysis_id"]
                st.success(f"Analyzed `{upload_result['filename']}`.")
            else:
                st.error(str(upload_result))

        st.divider()
        manual_id = st.text_input(
            "Load Existing Analysis ID",
            value=st.session_state.get("active_analysis_id", ""),
            placeholder="Paste analysis_id",
        ).strip()
        if st.button("Load Analysis", use_container_width=True) and manual_id:
            st.session_state["active_analysis_id"] = manual_id

        st.divider()
        with st.expander("Backend Health Check", expanded=False):
            st.caption(f"API Endpoint: `{api_base_url}`")
            if st.button("Check Backend Health", use_container_width=True):
                ok, result = fetch_backend_health(api_base_url)
                if ok:
                    st.success("Backend is reachable and healthy.")
                    st.json(result)
                else:
                    st.error(str(result))
                    st.caption(
                        "Start backend: `uvicorn tracenet.backend.main:app --host 127.0.0.1 --port 8000`"
                    )


def _render_overview_tab(api_base_url: str, analysis_id: str, summary_data: dict) -> None:
    """Display Phase 2 traffic summary, flows, and paginated packet table."""
    summary = summary_data.get("summary", {})
    file_size = summary_data.get("file_size_bytes", 0)
    total_bytes = summary.get("total_bytes", 0)
    cap_start = summary_data.get("capture_start")
    cap_end = summary_data.get("capture_end")

    st.subheader(f"Traffic Overview — {summary_data.get('filename', '')}")
    meta_parts = [
        f"Analysis ID: `{analysis_id}`",
        f"PCAP File Size (disk): `{file_size:,} B`",
        f"Captured Packet Bytes: `{total_bytes:,} B`",
    ]
    if cap_start and cap_end:
        meta_parts.append(f"Window: `{cap_start}` → `{cap_end}`")
    st.caption(" | ".join(meta_parts))

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric(
        "Total Packets",
        summary.get("total_packets", 0),
        help="Total number of individual network messages recorded in this capture file.",
    )
    col2.metric(
        "Packet Bytes",
        f"{total_bytes:,}",
        help=f"{total_bytes / 1024:.1f} KB (sum of packet lengths; file on disk is {file_size:,} B)",
    )
    col3.metric(
        "Unique Src IPs",
        summary.get("unique_src_ips", 0),
        help="Count of distinct devices that sent (initiated) observed traffic.",
    )
    col4.metric(
        "Unique Dst IPs",
        summary.get("unique_dst_ips", 0),
        help="Count of distinct devices or servers that received observed traffic.",
    )
    col5.metric(
        "Network Flows",
        summary_data.get("flow_count", 0),
        help="Related packets grouped into conversations by IP addresses, ports, and protocol.",
    )

    total_packets = summary.get("total_packets", 0)
    if total_packets == 0:
        st.info("This capture file contains 0 packets. No traffic or findings can be extracted.")
        return

    ok_dsum, det_sum_res = fetch_detection_summary(api_base_url, analysis_id)
    ok_det, det_res = fetch_detections(api_base_url, analysis_id)
    quick = _build_dashboard_quick_summary(
        summary_data,
        det_sum_res if ok_dsum and isinstance(det_sum_res, dict) else None,
        det_res.get("findings") if ok_det and isinstance(det_res, dict) else None,
    )
    with st.container(border=True):
        st.markdown("### Quick Investigation Summary (Plain English)")
        st.markdown(f"- **What network activity was observed?** {quick['activity']}")
        st.markdown(f"- **Were any suspicious activities detected?** {quick['suspicious']}")
        st.markdown(f"- **Which devices were involved?** {quick['devices']}")
        important_items = quick["important_findings"]
        if isinstance(important_items, list) and important_items:
            st.markdown("- **What are the most important findings?**")
            st.markdown("\n".join(f"  - {item}" for item in important_items))
        st.markdown(f"- **What should you investigate first?** {quick['investigate_first']}")

    _render_glossary_expander()

    left_col, right_col = st.columns(2)
    with left_col:
        st.markdown("**Protocol Distribution**")
        proto_dist = summary.get("protocol_distribution", {})
        if proto_dist:
            proto_rows = [{"Protocol": p, "Packets": c} for p, c in proto_dist.items()]
            st.dataframe(proto_rows, use_container_width=True, hide_index=True)
        else:
            st.write("No protocol records observed.")

    with right_col:
        st.markdown("**Top Destination Ports**")
        top_ports = summary.get("top_destination_ports", [])
        if top_ports:
            st.dataframe(top_ports, use_container_width=True, hide_index=True)
        else:
            st.write("No transport ports observed.")

    st.markdown("**Top Communicating IP Addresses**")
    top_ips = summary.get("top_communicating_ips", [])
    if top_ips:
        st.dataframe(top_ips, use_container_width=True, hide_index=True)

    with st.expander(f"Detailed Communication Flows ({summary_data.get('flow_count', 0)})", expanded=False):
        flows = summary_data.get("flows", [])
        if flows:
            st.dataframe(flows, use_container_width=True, hide_index=True)
        else:
            st.write("No flows observed.")

    with st.expander(f"Extracted Packet Records ({total_packets} total)", expanded=True):
        page_size = st.selectbox(
            "Packets per page",
            options=[25, 50, 100, 250],
            index=1,
            key=f"pkt_page_{analysis_id}",
        )
        max_offset = max(0, ((total_packets - 1) // page_size) * page_size)
        offset = int(
            st.number_input(
                "Offset",
                min_value=0,
                max_value=max_offset,
                value=0,
                step=page_size,
                key=f"pkt_offset_{analysis_id}_{page_size}",
            )
        )
        ok, packet_payload = fetch_pcap_packets(api_base_url, analysis_id, limit=page_size, offset=offset)
        if not ok or not isinstance(packet_payload, dict):
            st.error(str(packet_payload))
            return

        pkt_items = packet_payload.get("packets", [])
        if pkt_items:
            start_num = offset + 1
            end_num = offset + len(pkt_items)
            st.caption(f"Showing packets {start_num}–{end_num} of {total_packets}.")
        rows = []
        for pkt in pkt_items:
            http_info = pkt.get("http_metadata") or {}
            http_summary = ""
            if http_info.get("message_type") == "request":
                http_summary = f"{http_info.get('method', '')} {http_info.get('path', '')}".strip()
            elif http_info.get("message_type") == "response":
                http_summary = f"HTTP {http_info.get('status_code', '')} {http_info.get('reason', '')}".strip()
            dns_qr = pkt.get("dns_qr")
            dns_role = "Query" if dns_qr == 0 else ("Response" if dns_qr == 1 else "-")
            rows.append(
                {
                    "#": pkt.get("packet_index"),
                    "Timestamp": pkt.get("timestamp"),
                    "Src IP": pkt.get("src_ip") or "-",
                    "Dst IP": pkt.get("dst_ip") or "-",
                    "Src Port": pkt.get("src_port") if pkt.get("src_port") is not None else "-",
                    "Dst Port": pkt.get("dst_port") if pkt.get("dst_port") is not None else "-",
                    "Protocol": pkt.get("protocol"),
                    "Size (B)": pkt.get("packet_size"),
                    "TCP Flags": pkt.get("tcp_flags") or "-",
                    "DNS Role": dns_role,
                    "DNS Name": pkt.get("dns_query") or "-",
                    "HTTP": http_summary or "-",
                }
            )
        st.dataframe(rows, use_container_width=True, hide_index=True)


def _render_detections_tab(api_base_url: str, analysis_id: str) -> None:
    """Display Phase 3 risk summary, findings, and AI Explain actions."""
    ok_sum, det_summary = fetch_detection_summary(api_base_url, analysis_id)
    ok_det, det_data = fetch_detections(api_base_url, analysis_id)

    if not ok_sum or not isinstance(det_summary, dict):
        st.error(str(det_summary))
        return
    if not ok_det or not isinstance(det_data, dict):
        st.error(str(det_data))
        return

    st.subheader("Risk & Threat Detection Summary")
    st.caption(
        "**Severity** shows how important an alert is to investigate. "
        "**Risk Score (0–100)** combines alert severities deterministically. "
        "**Confidence (0.00–1.00)** shows how strongly observed evidence matches the rule. "
        "**Source IP** initiated the traffic; **Destination IP** received it."
    )
    if any(f.get("category") == "dns_anomaly" for f in det_data.get("findings", [])):
        st.caption(
            "**DNS** translates domain names into IP addresses. Standard port 53 DNS traffic is plaintext (unencrypted)."
        )
    sev_counts = det_summary.get("severity_counts", {})
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric(
        "Total Findings",
        det_summary.get("total_findings", 0),
        help="Total number of rule-based alerts triggered in this capture.",
    )
    c2.metric(
        "Highest Severity",
        _severity_label(det_summary.get("highest_severity", "None")),
        help="Most urgent severity level observed among triggered alerts.",
    )
    c3.metric(
        "Risk Score",
        f"{det_summary.get('overall_risk_score', 0)} / 100",
        help="Overall capture score calculated deterministically from finding severities.",
    )
    c4.metric("Critical / High", f"{sev_counts.get('Critical', 0)} / {sev_counts.get('High', 0)}")
    c5.metric("Medium / Low", f"{sev_counts.get('Medium', 0)} / {sev_counts.get('Low', 0)}")

    cat_col, ip_col = st.columns(2)
    with cat_col:
        st.markdown("**Detection Categories**")
        cat_counts = det_summary.get("category_counts", {})
        if cat_counts:
            total_cat = max(sum(cat_counts.values()), 1)
            for cat, count in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0])):
                label = _category_label(cat)
                st.markdown(f"- **{label}** (`{cat}`): **{count}** finding(s)")
                st.progress(min(count / total_cat, 1.0))
        else:
            st.write("No detection categories triggered.")

    with ip_col:
        st.markdown("**Affected IP Addresses**")
        src_ips = det_summary.get("affected_source_ips", [])
        dst_ips = det_summary.get("affected_destination_ips", [])
        st.write(f"**Source IPs:** {', '.join(src_ips) if src_ips else 'None'}")
        st.write(f"**Destination IPs:** {', '.join(dst_ips) if dst_ips else 'None'}")

    findings = det_data.get("findings", [])
    if not findings:
        st.success(
            "No suspicious threats were detected in this capture based on current rule thresholds. "
            "Note: Encrypted payloads (HTTPS, SSH) and host-side events are not visible in passive PCAPs."
        )
        return

    st.subheader(f"Detected Findings ({len(findings)})")
    explanations_cache = st.session_state.setdefault("ai_explanations", {})
    if st.button("Explain All Findings (AI)", key=f"explain_all_{analysis_id}"):
        ok_exp, exp_res = explain_finding(api_base_url, analysis_id, finding_id=None)
        if ok_exp and isinstance(exp_res, dict):
            explanations_cache[f"{analysis_id}:all"] = exp_res
        else:
            st.error(str(exp_res))

    all_expl = explanations_cache.get(f"{analysis_id}:all")
    if isinstance(all_expl, dict):
        with st.container(border=True):
            st.markdown("**Overall AI Explanation**")
            _render_ai_explanation_box(all_expl, findings=findings, is_overall=True)

    for finding in findings:
        fid = finding["finding_id"]
        sev_text = _severity_label(finding["severity"])
        pkt_refs = _clean_packet_refs(finding.get("packet_references"))
        rec_steps = _clean_display_bullets(finding.get("recommended_steps"))
        guide = _build_finding_plain_guide(finding)
        header = (
            f"{sev_text} | {finding['detection_name']} — "
            f"{finding.get('src_ip') or '-'} → {finding.get('dst_ip') or '-'} "
            f"(confidence {finding['confidence_score']:.2f})"
        )
        with st.container(border=True):
            st.markdown(f"#### {header}")
            st.caption(
                f"Finding ID: `{fid}` | Category: `{_category_label(finding['category'])}` | "
                f"Observed: `{finding['first_observed']}` → `{finding['last_observed']}`"
            )
            st.markdown(f"- **What happened?** {guide['what_happened']}")
            st.markdown(f"- **What does it mean?** {guide['what_it_means']}")
            st.markdown(f"- **Why was it detected?** {guide['why_detected']}")
            st.markdown(f"- **Should I be worried?** {guide['should_i_worry']}")
            guide_steps = guide["what_to_do_next"]
            if isinstance(guide_steps, list) and guide_steps:
                st.markdown(f"- **What should I do next?** {' '.join(guide_steps)}")
            else:
                st.markdown(
                    "- **What should I do next?** Review the referenced packets below and check logs "
                    "on the involved device(s) to confirm whether this traffic was expected."
                )

            if pkt_refs or rec_steps:
                detail_title = (
                    f"Detailed Packet References ({len(pkt_refs)}) & Analyst Actions"
                    if pkt_refs and rec_steps
                    else (
                        f"Detailed Packet References ({len(pkt_refs)})"
                        if pkt_refs
                        else "Recommended Analyst Actions"
                    )
                )
                with st.expander(detail_title, expanded=False):
                    st.markdown(
                        f"**Finding ID:** `{fid}` | **Category:** `{_category_label(finding['category'])}` | "
                        f"**Confidence:** `{finding['confidence_score']:.2f}`\n\n"
                        f"**Source → Destination:** `{finding.get('src_ip') or '-'}` → `{finding.get('dst_ip') or '-'}` | "
                        f"**Observed:** `{finding['first_observed']}` → `{finding['last_observed']}`\n\n"
                        f"**Rule Evidence & Threshold:** {finding.get('evidence_summary', '-')}"
                    )
                    if pkt_refs:
                        st.markdown(f"**Referenced Packet Indices ({len(pkt_refs)} stored):**")
                        st.code(
                            ", ".join(str(idx) for idx in pkt_refs),
                            language="text",
                            wrap_lines=True,
                        )
                        st.caption(
                            "Inspect per-packet DNS query names, ports, protocols, and packet sizes "
                            "under Overview & Traffic → Extracted Packet Records."
                        )

                    actions_md = _format_numbered_markdown(rec_steps)
                    if actions_md:
                        st.markdown("**Recommended Analyst Actions:**")
                        st.markdown(actions_md)

            if st.button("Explain Finding (AI)", key=f"explain_btn_{fid}"):
                ok_one, one_res = explain_finding(api_base_url, analysis_id, finding_id=fid)
                if ok_one and isinstance(one_res, dict):
                    explanations_cache[f"{analysis_id}:{fid}"] = one_res
                else:
                    st.error(str(one_res))

            cached_one = explanations_cache.get(f"{analysis_id}:{fid}")
            if isinstance(cached_one, dict):
                st.divider()
                _render_ai_explanation_box(cached_one, findings=[finding], is_overall=False)


def _render_timeline_tab(api_base_url: str, analysis_id: str) -> None:
    """Display Phase 4 chronological investigation timeline with safe filters."""
    ok, timeline_data = fetch_investigation_timeline(api_base_url, analysis_id)
    if not ok or not isinstance(timeline_data, dict):
        st.error(str(timeline_data))
        return

    events = timeline_data.get("events", [])
    st.subheader(f"Chronological Investigation Timeline ({len(events)} events)")
    st.caption(
        "Events combine `packet` highlights (notable HTTP, DNS, TCP SYN, or flagged packets), "
        "`flow` summaries (5-tuple conversations), and `detection_finding` alerts in chronological order."
    )
    if not events:
        st.info("No timeline events were recorded for this capture.")
        return
    if not any(ev.get("evidence_source") == "detection_finding" for ev in events):
        st.info(
            "No rule-based threat detections were triggered for this capture. "
            "The timeline below shows observed network packets and flows only."
        )

    col_f1, col_f2 = st.columns(2)
    src_options = sorted({ev.get("evidence_source", "") for ev in events if ev.get("evidence_source")})
    with col_f1:
        selected_sources = st.multiselect(
            "Filter by Evidence Source",
            options=src_options,
            default=src_options,
            key=f"tl_src_{analysis_id}",
        )
    sev_options = ["All"] + sorted({ev.get("severity") for ev in events if ev.get("severity")})
    with col_f2:
        selected_sev = st.selectbox(
            "Filter by Severity",
            options=sev_options,
            index=0,
            key=f"tl_sev_{analysis_id}",
        )

    filtered = [
        ev
        for ev in events
        if ev.get("evidence_source") in selected_sources
        and (selected_sev == "All" or ev.get("severity") == selected_sev)
    ]
    st.caption(f"Showing {len(filtered)} of {len(events)} timeline event(s).")
    if not filtered:
        st.info("No timeline events match the current filters. Adjust the filters above to view events.")
        return
    rows = [
        {
            "Timestamp": ev.get("timestamp"),
            "Source": ev.get("evidence_source"),
            "Category": ev.get("event_category"),
            "Severity": _severity_label(ev.get("severity")),
            "Src IP": ev.get("src_ip") or "-",
            "Dst IP": ev.get("dst_ip") or "-",
            "Protocol": ev.get("protocol") or "-",
            "Description": ev.get("description"),
            "Finding IDs": ", ".join(ev.get("related_finding_ids", [])) or "-",
            "Packet Refs": str(ev.get("packet_references", [])),
        }
        for ev in filtered
    ]
    st.dataframe(rows, use_container_width=True, hide_index=True)


_IPV4_SIMPLE_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _source_ips_for_findings(
    finding_ids: list[str],
    findings: list[dict] | None,
    narrative: dict,
) -> list[str]:
    """Return distinct source IP addresses associated with the given finding IDs."""
    fid_set = {f for f in finding_ids if isinstance(f, str) and f.strip()}
    if findings:
        matched = [
            str(f["src_ip"])
            for f in findings
            if f.get("src_ip") and (not fid_set or f.get("finding_id") in fid_set)
        ]
        if matched:
            return list(dict.fromkeys(matched))

    # Fallback: parse source IP from matching detection conclusion lines (never full-PCAP top IPs).
    extracted: list[str] = []
    for line in narrative.get("detection_conclusions") or []:
        if not isinstance(line, str):
            continue
        if fid_set and not any(fid in line for fid in fid_set):
            continue
        ips = _IPV4_SIMPLE_RE.findall(line)
        if ips:
            extracted.append(ips[0])
    return list(dict.fromkeys(extracted))


def _format_source_ip_count(count: int, *, capitalize: bool = False) -> str:
    """Format a dynamic count of distinct source IP addresses in plain English."""
    if count == 1:
        text = "one source IP address"
    elif count == 2:
        text = "two source IP addresses"
    else:
        text = f"{count} source IP addresses"
    return text[0].upper() + text[1:] if capitalize else text


def _count_actual_findings(
    narrative: dict,
    findings: list[dict] | None = None,
) -> int:
    """Return the actual count of triggered findings without counting zero-finding notices."""
    if findings is not None:
        return len(findings)
    det_list = _clean_display_bullets(narrative.get("detection_conclusions"))
    real = [
        item
        for item in det_list
        if not item.lower().startswith("no rule-based threat detections")
        and not item.lower().startswith("no detection rules were triggered")
    ]
    return len(real)


def _build_stage_plain_summary(
    stage: dict,
    narrative: dict,
    *,
    findings: list[dict] | None = None,
) -> str:
    """Create a cautious plain-English summary for a stage assessment without altering status."""
    status = str(stage.get("classification_status") or "Observed Activity")
    stage_name = str(stage.get("stage_name") or status)
    supporting_ev = str(stage.get("supporting_evidence") or "")
    supporting_fids = [f for f in (stage.get("supporting_finding_ids") or []) if isinstance(f, str) and f.strip()]
    finding_count = _count_actual_findings(narrative, findings)
    if finding_count == 0 or (status == "Insufficient Evidence" and not supporting_fids):
        return (
            "No rule-based threat detections were triggered for this capture. "
            "There is insufficient evidence to assign an attack stage based on the available packet metadata."
        )

    src_ips = _source_ips_for_findings(supporting_fids, findings, narrative)
    ev_low = supporting_ev.lower()

    if "dns" in ev_low:
        activity = "unusual DNS activity"
    elif "port scan" in ev_low or "syn" in ev_low:
        activity = "port-scanning activity"
    elif "http" in ev_low:
        activity = "unusual HTTP web activity"
    elif "beacon" in ev_low or "c2" in ev_low:
        activity = "repeated periodic outbound connections"
    elif "exfil" in ev_low or "transfer" in ev_low or "outbound" in ev_low:
        activity = "a large outbound data transfer"
    elif "icmp" in ev_low:
        activity = "unusual ICMP (ping) activity"
    elif "brute" in ev_low or "auth" in ev_low:
        activity = "repeated failed login attempts"
    else:
        activity = "unusual network activity"

    if src_ips:
        actor = f"from {_format_source_ip_count(len(src_ips))}"
    elif len(supporting_fids) == 1:
        actor = "in 1 alert"
    elif len(supporting_fids) > 1:
        actor = f"across {len(supporting_fids)} alerts"
    else:
        actor = "in the capture"

    if status == "Insufficient Evidence":
        return (
            f"TraceNet detected {activity} {actor}. However, the available network evidence "
            "does not establish that an attack occurred."
        )
    if status == "Potential Attack Stage":
        return (
            f"TraceNet observed {activity} {actor} consistent with possible **{stage_name}**. "
            "Benign explanations may still apply, and compromise is not confirmed."
        )
    if status == "Observed Activity":
        return (
            f"TraceNet observed {activity} {actor} related to **{stage_name}**. "
            "This reflects visible network traffic only, not proof of a successful attack."
        )
    return str(stage.get("explanation") or _STAGE_STATUS_EXPLANATIONS.get(status, ""))


def _build_correlation_plain_summary(
    corr: dict,
    *,
    findings: list[dict] | None = None,
    narrative: dict | None = None,
) -> str:
    """Explain why findings are correlated in plain English without overstating risk."""
    fids = [f for f in (corr.get("finding_ids") or []) if isinstance(f, str) and f.strip()]
    rels = set(str(r) for r in (corr.get("relationship_types") or []))
    linking_ips = [str(ip) for ip in (corr.get("linking_ips") or []) if ip]
    expl_low = str(corr.get("explanation") or "").lower()
    src_ips = _source_ips_for_findings(fids, findings, narrative or {})
    if src_ips:
        subject = _format_source_ip_count(len(src_ips), capitalize=True)
        compromise_subject = (
            "either source IP address is"
            if len(src_ips) == 2
            else ("the source IP address is" if len(src_ips) == 1 else "any source IP address is")
        )
    else:
        subject = f"{len(fids)} related alerts" if len(fids) != 1 else "1 alert"
        compromise_subject = "any involved host is"

    target = f"`{linking_ips[0]}`" if len(linking_ips) == 1 else (
        ", ".join(f"`{ip}`" for ip in linking_ips[:3]) if linking_ips else "shared network addresses"
    )

    if "shared_destination_ip" in rels and "dns" in expl_low:
        return (
            f"{subject} generated unusually frequent DNS requests to the same DNS server ({target}) "
            "during the capture. This suggests related network activity, but does not prove "
            f"that {compromise_subject} compromised."
        )
    if "shared_destination_ip" in rels:
        return (
            f"{subject} contacted the same destination ({target}) during the capture. "
            "This suggests related network activity, but does not prove compromise."
        )
    if "shared_source_ip" in rels:
        return (
            f"{subject} ({target}) triggered multiple related alerts during the capture. "
            "This may reflect connected activity, though host logs are needed to confirm intent."
        )
    if "temporal_proximity" in rels:
        return (
            f"{subject} occurred close together in time and shared network indicators ({target}). "
            "This indicates possibly related activity, not confirmed malicious coordination."
        )
    return (
        f"{subject} were linked through shared indicators ({target}). "
        "This suggests related activity worth checking, not proof of an attack."
    )


def _build_narrative_plain_summaries(
    narrative: dict,
    recon: dict,
    *,
    findings: list[dict] | None = None,
) -> dict[str, str]:
    """Build concise plain-English summaries for each of the four narrative categories."""
    obs_list = _clean_display_bullets(narrative.get("observed_facts"))
    int_list = _clean_display_bullets(narrative.get("possible_interpretations"))
    unc_list = _clean_display_bullets(narrative.get("uncertainties_and_limitations"))
    corr_count = int(recon.get("correlation_count", 0) or 0)
    finding_count = _count_actual_findings(narrative, findings)
    src_ips = [ip for ip in (narrative.get("important_source_ips") or []) if ip]
    dst_ips = [ip for ip in (narrative.get("important_destination_ips") or []) if ip]

    ip_role = "alert source IP address(es)" if finding_count > 0 else "source IP address(es)"
    obs_summary = (
        f"TraceNet analyzed recorded network packets involving {len(src_ips)} {ip_role} "
        f"and {len(dst_ips)} destination(s)."
        if (src_ips or dst_ips)
        else (obs_list[0] if obs_list else "")
    )
    if obs_list and (src_ips or dst_ips):
        # Keep key packet/flow count without dumping raw ISO timestamps or byte-header jargon
        pkt_match = re.search(r"(\d[\d,]*)\s+packet\(s\)", " ".join(obs_list))
        flow_match = re.search(r"(\d[\d,]*)\s+flow\(s\)", " ".join(obs_list))
        if pkt_match and flow_match:
            obs_summary = (
                f"Recorded **{pkt_match.group(1)} packets** across **{flow_match.group(1)} conversations**."
            )

    if finding_count > 0:
        det_summary = (
            f"Rule-based detection raised **{finding_count} alert(s)** for unusual patterns that exceeded "
            "configured thresholds."
        )
    else:
        det_summary = "No rule-based threat detections were triggered for this capture."

    if finding_count == 0:
        int_summary = (
            "Insufficient evidence exists to assign an attack stage or infer a multi-step attack sequence."
        )
    elif corr_count > 0:
        int_summary = (
            f"TraceNet found **{corr_count} related sequence(s)** connecting alerts via shared devices or timing. "
            "These connections are possible patterns to review, not proof of an attack."
        )
    elif int_list:
        int_summary = int_list[0]
    else:
        int_summary = ""

    unc_summary = (
        "Passive network captures cannot show host processes, user actions, or encrypted HTTPS/SSH contents, "
        "so they cannot confirm malware execution or compromise on their own."
        if unc_list
        else ""
    )

    return {
        "observed_facts": obs_summary,
        "detection_conclusions": det_summary,
        "possible_interpretations": int_summary,
        "uncertainties_and_limitations": unc_summary,
    }


def _build_progression_plain_summary(
    prog_data: dict,
    recon: dict,
    *,
    findings: list[dict] | None = None,
) -> str:
    """Build a concise, non-alarmist AI progression takeaway strictly from real evidence."""
    raw_text = _normalize_protocol_wording(_clean_explanation_markdown(prog_data.get("progression_summary")))
    raw_low = raw_text.lower()
    stages = prog_data.get("observed_stages") or recon.get("stages") or []
    correlations = recon.get("correlations") or []
    narrative = recon.get("narrative") or {}
    src_ips = [ip for ip in (narrative.get("important_source_ips") or []) if ip]

    if _count_actual_findings(narrative, findings) == 0:
        return (
            "No rule-based threat detections were triggered in this capture. "
            "There is insufficient evidence to assign an attack stage or describe an attack progression."
        )

    parts: list[str] = []
    if len(src_ips) == 2 and "dns" in raw_low:
        parts.append("Two devices generated unusually frequent DNS requests to the same DNS server.")
    elif correlations and "dns" in raw_low:
        parts.append("Related devices generated unusually frequent DNS requests during the capture.")
    elif correlations:
        parts.append(f"TraceNet linked {len(correlations)} correlated alert sequence(s) for review.")
    else:
        parts.append("TraceNet analyzed the observed alerts for possible connections across time.")

    if "msftconnecttest" in raw_low or "windowsupdate" in raw_low or "connectivity check" in raw_low:
        parts.append("Some queried domains are associated with Windows connectivity checks and updates.")
        parts.append("This could be legitimate background activity.")
    elif "benign" in raw_low or "false positive" in raw_low or "background" in raw_low:
        parts.append("Legitimate software or background activity could explain this pattern.")

    statuses = {str(s.get("classification_status") or "") for s in stages}
    if "Insufficient Evidence" in statuses and len(statuses) == 1:
        parts.append("Current network evidence is insufficient to establish an attack or compromise.")
    else:
        parts.append("Available network evidence alone does not confirm malware execution or compromise.")
    return " ".join(parts)


def _render_reconstruction_tab(api_base_url: str, analysis_id: str) -> None:
    """Display Phase 4 correlations, cautious stages, narrative, and AI progression."""
    ok, recon = fetch_investigation_reconstruction(api_base_url, analysis_id)
    if not ok or not isinstance(recon, dict):
        st.error(str(recon))
        return

    narrative = recon.get("narrative") or {}
    stages = recon.get("stages") or []
    correlations = recon.get("correlations") or []
    ok_det, det_data = fetch_detections(api_base_url, analysis_id)
    findings = det_data.get("findings") if ok_det and isinstance(det_data, dict) else None

    st.subheader("Attack Reconstruction & Stage Assessment")
    c1, c2, c3 = st.columns(3)
    c1.metric(
        "Timeline Events",
        recon.get("timeline_event_count", 0),
        help="Chronological packet highlights, conversations, and alerts recorded for this capture.",
    )
    c2.metric(
        "Correlated Sequences",
        recon.get("correlation_count", 0),
        help="Groups of alerts connected by shared devices, destinations, or timing.",
    )
    c3.metric(
        "Stage Assessments",
        recon.get("stage_count", 0),
        help="Cautious classifications showing whether evidence supports an attack stage.",
    )

    st.info(
        "Passive PCAP captures show observed network traffic only. "
        "Unusual patterns are never labeled as confirmed compromises without host or endpoint evidence."
    )

    with st.expander("How Stage Classifications Work", expanded=False):
        st.markdown("\n".join(f"- **{label}**: {meaning}" for label, meaning in _STAGE_STATUS_EXPLANATIONS.items()))

    st.markdown("### Potential Attack Stages")
    if stages:
        for stage in stages:
            status_label = stage.get("classification_status", "Observed Activity")
            stage_name = stage.get("stage_name", status_label)
            confidence = float(stage.get("confidence", 0.0) or 0.0)
            title = (
                f"[{status_label}] {stage_name} "
                f"(confidence {confidence:.2f})"
            )
            plain_stage = _build_stage_plain_summary(stage, narrative, findings=findings)
            with st.container(border=True):
                st.markdown(f"**{title}**")
                st.write(plain_stage)
                stage_detail_lines = [
                    f"- **Classification:** `{status_label}`",
                    f"- **Confidence:** `{confidence:.2f}` (0.00–1.00)",
                ]
                if stage.get("stage_id"):
                    stage_detail_lines.append(f"- **Stage ID:** `{stage['stage_id']}`")
                if stage.get("explanation"):
                    stage_detail_lines.append(f"- **Technical Explanation:** {stage['explanation']}")
                if stage.get("supporting_evidence"):
                    stage_detail_lines.append(f"- **Supporting Evidence:** {stage['supporting_evidence']}")
                sup_fids = [f for f in (stage.get("supporting_finding_ids") or []) if f]
                if sup_fids:
                    stage_detail_lines.append(f"- **Supporting Finding IDs:** {', '.join(f'`{f}`' for f in sup_fids)}")
                if stage.get("limitations"):
                    stage_detail_lines.append(f"- **Limitations:** {stage['limitations']}")
                with st.expander("Technical Stage Details & Limitations", expanded=False):
                    st.markdown("\n".join(stage_detail_lines))
    else:
        st.info("No attack stage assessments were recorded for this capture.")

    st.markdown("### Correlated Network Activities")
    if correlations:
        for corr in correlations:
            plain_corr = _build_correlation_plain_summary(
                corr, findings=findings, narrative=narrative
            )
            linking_ips = [str(ip) for ip in (corr.get("linking_ips") or []) if ip]
            rel_types = [str(r) for r in (corr.get("relationship_types") or []) if r]
            corr_fids = [str(f) for f in (corr.get("finding_ids") or []) if f]
            corr_pkts = _clean_packet_refs(corr.get("packet_references"))
            with st.container(border=True):
                st.markdown("**Related Network Activity**")
                st.write(plain_corr)
                tech_lines = [
                    f"- **Correlation ID:** `{corr.get('correlation_id', '-')}`",
                    f"- **Correlation Score:** `{float(corr.get('correlation_score', 0.0) or 0.0):.2f}`",
                    f"- **Duration:** `{corr.get('duration_seconds', 0)}s`",
                ]
                if corr.get("interval_start") and corr.get("interval_end"):
                    tech_lines.append(f"- **Time Interval:** `{corr['interval_start']}` → `{corr['interval_end']}`")
                if linking_ips:
                    tech_lines.append(f"- **Shared IP Addresses:** {', '.join(f'`{ip}`' for ip in linking_ips)}")
                if rel_types:
                    tech_lines.append(f"- **Relationship Types:** {', '.join(f'`{r}`' for r in rel_types)}")
                if corr_fids:
                    tech_lines.append(f"- **Finding IDs:** {', '.join(f'`{f}`' for f in corr_fids)}")
                if corr.get("explanation"):
                    tech_lines.append(f"- **Technical Explanation:** {corr['explanation']}")
                with st.expander("Technical Correlation Details", expanded=False):
                    st.markdown("\n".join(tech_lines))
                    if corr_pkts:
                        st.markdown(f"**Packet References ({len(corr_pkts)}):**")
                        st.code(", ".join(str(idx) for idx in corr_pkts), language="text", wrap_lines=True)
    else:
        if _count_actual_findings(narrative, findings) == 0:
            st.info(
                "No correlated sequences were found because no rule-based threat detections were triggered."
            )
        else:
            st.info(
                "No correlated sequences were found. Either fewer than two alerts exist, "
                "or detected events occurred on unrelated devices or outside the correlation window."
            )

    st.markdown("### Investigation Narrative")
    summaries = _build_narrative_plain_summaries(narrative, recon, findings=findings)
    with st.container(border=True):
        if summaries["observed_facts"]:
            st.markdown(f"- **Observed Facts:** {summaries['observed_facts']}")
        if summaries["detection_conclusions"]:
            st.markdown(f"- **Detection Engine Conclusions:** {summaries['detection_conclusions']}")
        if summaries["possible_interpretations"]:
            st.markdown(f"- **Possible Interpretations:** {summaries['possible_interpretations']}")
        if summaries["uncertainties_and_limitations"]:
            st.markdown(f"- **Uncertainties & Limitations:** {summaries['uncertainties_and_limitations']}")

    obs_md = _format_bullet_markdown(narrative.get("observed_facts"))
    det_md = _format_bullet_markdown(narrative.get("detection_conclusions"))
    int_md = _format_bullet_markdown(narrative.get("possible_interpretations"))
    unc_md = _format_bullet_markdown(narrative.get("uncertainties_and_limitations"))
    rec_md = _format_bullet_markdown(narrative.get("recommended_steps"))
    ev_refs = narrative.get("evidence_references") or {}
    imp_src = [ip for ip in (narrative.get("important_source_ips") or []) if ip]
    imp_dst = [ip for ip in (narrative.get("important_destination_ips") or []) if ip]

    if obs_md or det_md or int_md or unc_md or rec_md or ev_refs or imp_src or imp_dst:
        with st.expander("Full Technical Narrative & Evidence", expanded=False):
            if obs_md:
                st.markdown("**Observed Facts (Packet & Flow Telemetry)**")
                st.markdown(obs_md)
            if det_md:
                st.markdown("**Detection Engine Conclusions**")
                st.markdown(det_md)
            if int_md:
                st.markdown("**Possible Interpretations (Non-Definitive)**")
                st.markdown(int_md)
            if unc_md:
                st.markdown("**Uncertainties & Limitations**")
                st.markdown(unc_md)
            if rec_md:
                st.markdown("**Recommended Next Steps**")
                st.markdown(rec_md)
            if imp_src or imp_dst:
                ip_parts = []
                if imp_src:
                    ip_parts.append("Source IPs: " + ", ".join(f"`{ip}`" for ip in imp_src))
                if imp_dst:
                    ip_parts.append("Destination IPs: " + ", ".join(f"`{ip}`" for ip in imp_dst))
                st.markdown("**Key IP Addresses:** " + " | ".join(ip_parts))
            if ev_refs:
                st.markdown("**Evidence Packet References by Finding:**")
                for fid, refs in ev_refs.items():
                    clean_refs = _clean_packet_refs(refs)
                    if clean_refs:
                        st.caption(f"Finding `{fid}` ({len(clean_refs)} packet refs)")
                        st.code(", ".join(str(idx) for idx in clean_refs), language="text", wrap_lines=True)

    st.markdown("### AI-Assisted Attack Progression Analysis")
    prog_cache = st.session_state.setdefault("ai_progression_result", {})
    if st.button("Run AI Progression Analysis", key=f"prog_btn_{analysis_id}"):
        ok_prog, prog_res = fetch_ai_progression(api_base_url, analysis_id)
        if ok_prog and isinstance(prog_res, dict):
            prog_cache[analysis_id] = prog_res
        else:
            st.error(str(prog_res))

    prog_data = prog_cache.get(analysis_id)
    if isinstance(prog_data, dict):
        with st.container(border=True):
            st.caption(_format_provider_caption(prog_data))
            _render_grounding_warnings(prog_data.get("grounding_warnings", []))
            st.markdown(f"**AI Conclusion:** {_build_progression_plain_summary(prog_data, recon, findings=findings)}")

            cleaned_prog = _normalize_protocol_wording(
                _clean_explanation_markdown(prog_data.get("progression_summary"))
            )
            prog_unc_md = _format_bullet_markdown(prog_data.get("uncertainties"))
            prog_stages = prog_data.get("observed_stages") or stages
            stage_ids = list(dict.fromkeys(str(s["stage_id"]) for s in prog_stages if s.get("stage_id")))
            corr_ids = list(dict.fromkeys(str(c["correlation_id"]) for c in correlations if c.get("correlation_id")))
            finding_ids = list(
                dict.fromkeys(
                    fid
                    for s in prog_stages
                    for fid in (s.get("supporting_finding_ids") or [])
                    if isinstance(fid, str) and fid.strip()
                )
            )
            all_pkt_refs = _clean_packet_refs(
                [p for c in correlations for p in (c.get("packet_references") or [])]
                + [p for refs in ev_refs.values() for p in (refs or [])]
            )

            if cleaned_prog or prog_unc_md or stage_ids or corr_ids or finding_ids or all_pkt_refs:
                with st.expander("Full AI Analysis & Technical Details", expanded=False):
                    if cleaned_prog:
                        st.markdown(cleaned_prog)
                    id_lines = []
                    if finding_ids:
                        id_lines.append(f"- **Finding IDs:** {', '.join(f'`{f}`' for f in finding_ids)}")
                    if corr_ids:
                        id_lines.append(f"- **Correlation IDs:** {', '.join(f'`{c}`' for c in corr_ids)}")
                    if stage_ids:
                        id_lines.append(f"- **Stage IDs:** {', '.join(f'`{s}`' for s in stage_ids)}")
                    if id_lines:
                        st.markdown("\n".join(id_lines))
                    if all_pkt_refs:
                        st.markdown(f"**Packet References ({len(all_pkt_refs)}):**")
                        st.code(", ".join(str(idx) for idx in all_pkt_refs), language="text", wrap_lines=True)
                    if prog_unc_md:
                        st.markdown("**Missing Telemetry & Uncertainties**")
                        st.markdown(prog_unc_md)


def _build_qa_plain_summary(
    qa_data: dict,
    *,
    findings: list[dict] | None = None,
) -> str:
    """Build a concise plain-English summary strictly from actual Q&A response evidence."""
    raw_answer = _normalize_protocol_wording(_clean_explanation_markdown(qa_data.get("answer")))
    ans_low = raw_answer.lower()
    cited_fids = [
        f for f in (qa_data.get("cited_finding_ids") or []) if isinstance(f, str) and f.strip()
    ]
    matched_findings = [
        f for f in (findings or []) if not cited_fids or f.get("finding_id") in set(cited_fids)
    ] if cited_fids else []

    if not raw_answer:
        return "Insufficient information was returned to summarize this investigation."

    if "insufficient evidence" in ans_low and not cited_fids:
        return (
            "The available PCAP evidence does not contain enough information to answer this "
            "question directly. Host logs, process details, or decrypted payloads may be required."
        )

    parts: list[str] = []
    distinct_src = list(
        dict.fromkeys(str(f["src_ip"]) for f in matched_findings if f.get("src_ip"))
    )
    distinct_dst = list(
        dict.fromkeys(str(f["dst_ip"]) for f in matched_findings if f.get("dst_ip"))
    )
    categories = {str(f.get("category") or "") for f in matched_findings}

    # Observation sentence derived dynamically from findings/response evidence (no hardcoded values).
    if "dns_anomaly" in categories or ("dns" in ans_low and ("quer" in ans_low or "anomal" in ans_low)):
        if distinct_src:
            src_phrase = _format_source_ip_count(len(distinct_src))
            parts.append(
                f"TraceNet detected unusually frequent DNS requests from {src_phrase}."
            )
            if len(distinct_dst) == 1 and len(distinct_src) >= 2:
                parts.append("All listed source IP addresses communicated with the same DNS server." if len(distinct_src) > 2 else "Both communicated with the same DNS server.")
            elif len(distinct_dst) == 1:
                parts.append("Requests were directed to a single DNS server.")
        else:
            parts.append("TraceNet observed notable DNS query activity in the captured traffic.")
    elif "port_scan" in categories:
        actor = _format_source_ip_count(len(distinct_src), capitalize=True) if distinct_src else "Observed traffic"
        parts.append(f"{actor} probed multiple destination ports during the capture.")
    elif "suspicious_http" in categories:
        parts.append("TraceNet detected unusual unencrypted HTTP request patterns in the capture.")
    elif "c2_beaconing" in categories:
        parts.append("TraceNet observed repeated outbound connections at regular intervals.")
    elif "data_exfiltration" in categories:
        parts.append("TraceNet detected an unusually large outbound data transfer in the capture.")
    elif "brute_force" in categories:
        parts.append("TraceNet detected repeated authentication failure patterns in unencrypted traffic.")
    elif "icmp_anomaly" in categories:
        parts.append("TraceNet observed unusually high or large ICMP network activity.")
    elif "0 threat detection findings" in ans_low or "no suspicious" in ans_low:
        parts.append("No suspicious rule-based alerts were detected in the available PCAP evidence.")
    elif cited_fids:
        parts.append(f"TraceNet identified {len(cited_fids)} relevant alert(s) in this capture.")
    else:
        first_sentence = re.split(r"(?<=[.!?])\s+", raw_answer.replace("\n", " "), maxsplit=1)[0].strip()
        parts.append(first_sentence[:220].rstrip() + ("…" if len(first_sentence) > 220 else ""))

    # Domain-context sentence only when supported by the actual AI response text.
    has_msft_check = "msftconnecttest" in ans_low or "connectivity check" in ans_low
    has_msft_update = (
        "windowsupdate" in ans_low
        or "definitionupdates.microsoft.com" in ans_low
        or "adl.windows.com" in ans_low
    )
    if has_msft_check and has_msft_update:
        parts.append("Some requested domains are associated with Microsoft connectivity checks and updates.")
    elif has_msft_check:
        parts.append("Some requested domains are associated with Microsoft connectivity checks.")
    elif has_msft_update:
        parts.append("Some requested domains are associated with Microsoft software updates.")

    # Interpretation & cautious conclusion strictly distinguishing observations from interpretations.
    if "insufficient evidence" in ans_low:
        parts.append("Part of this question cannot be answered from passive PCAP evidence alone.")
    if any(tok in ans_low for tok in ("background", "benign", "legitimate", "false positive")):
        parts.append("This may be normal background activity, but further investigation is needed.")
    elif cited_fids:
        parts.append("This observation warrants further review to rule out benign explanations.")

    parts.append("The available PCAP evidence does not confirm an attack.")
    return " ".join(parts)


def _render_ai_assistant_tab(api_base_url: str, analysis_id: str) -> None:
    """Render natural-language Q&A assistant and JSON/Markdown report export."""
    st.subheader("AI Investigation Assistant")
    st.info(
        "Ask questions about this PCAP capture in plain language. Responses rely strictly on "
        "stored packet, flow, finding, and timeline records. If telemetry is missing (for example, "
        "encrypted HTTPS payloads or host process IDs), the assistant will report insufficient evidence."
    )

    draft_key = f"qa_draft_{analysis_id}"
    if draft_key not in st.session_state:
        st.session_state[draft_key] = ""

    st.markdown("**Suggested Analyst Questions:**")
    q_cols = st.columns(2)
    for idx, example in enumerate(_EXAMPLE_QUESTIONS):
        if q_cols[idx % 2].button(example, key=f"ex_q_{analysis_id}_{idx}", use_container_width=True):
            st.session_state[draft_key] = example

    question = st.text_area(
        "Ask a question about this PCAP investigation",
        key=draft_key,
        max_chars=1000,
        placeholder="e.g., What happened during this investigation? Or: Which IP addresses communicated?",
    )

    qa_cache = st.session_state.setdefault("ai_qa_result", {})
    if st.button("Ask Assistant", type="primary", key=f"ask_btn_{analysis_id}"):
        if len(question.strip()) < 3:
            st.warning("Please enter a question with at least 3 characters.")
        else:
            ok_q, q_res = ask_investigation_question(api_base_url, analysis_id, question.strip())
            if ok_q and isinstance(q_res, dict):
                qa_cache[analysis_id] = q_res
            else:
                st.error(str(q_res))

    qa_data = qa_cache.get(analysis_id)
    if isinstance(qa_data, dict):
        with st.container(border=True):
            st.caption(_format_provider_caption(qa_data))
            _render_grounding_warnings(qa_data.get("grounding_warnings", []))

            ok_det, det_data = fetch_detections(api_base_url, analysis_id)
            findings = det_data.get("findings") if ok_det and isinstance(det_data, dict) else None
            st.markdown(f"**Summary:** {_build_qa_plain_summary(qa_data, findings=findings)}")

            verified_findings = [
                f for f in (qa_data.get("cited_finding_ids") or []) if isinstance(f, str) and f.strip()
            ]
            verified_pkts = _clean_packet_refs(qa_data.get("packet_references"))
            confidence_note = str(qa_data.get("confidence_note") or "").strip()
            meta_parts = [
                f"Verified Findings: {len(verified_findings)}",
                f"Verified Packet Refs: {len(verified_pkts) if verified_pkts else 'None'}",
            ]
            if confidence_note:
                meta_parts.append(f"Assessment: {confidence_note}")
            st.caption(" | ".join(meta_parts))

            cleaned_answer = _normalize_protocol_wording(
                _clean_explanation_markdown(qa_data.get("answer"))
            )
            qa_unc_items = _clean_display_bullets(qa_data.get("uncertainties"))
            # Avoid repeating limitation lines that already appear verbatim in the answer text.
            ans_low = cleaned_answer.lower()
            extra_unc = [u for u in qa_unc_items if u.lower() not in ans_low]
            extra_unc_md = _format_bullet_markdown(extra_unc)

            if cleaned_answer or verified_findings or verified_pkts or extra_unc_md:
                with st.expander("Full AI Investigation & Technical Evidence", expanded=False):
                    if cleaned_answer:
                        st.markdown(cleaned_answer)
                    if verified_findings:
                        st.markdown(
                            "**Verified Finding IDs:** "
                            + ", ".join(f"`{fid}`" for fid in verified_findings)
                        )
                    if verified_pkts:
                        st.markdown(f"**Verified Packet References ({len(verified_pkts)}):**")
                        st.code(
                            ", ".join(str(idx) for idx in verified_pkts),
                            language="text",
                            wrap_lines=True,
                        )
                    if extra_unc_md:
                        st.markdown("**Uncertainties & Limitations**")
                        st.markdown(extra_unc_md)

    st.divider()
    st.subheader("Investigation Report Export")
    st.caption(
        "Generate an evidence-backed investigation report separating observed facts, "
        "detections, potential stages, uncertainties, and recommended next steps."
    )
    rep_json_cache = st.session_state.setdefault("ai_report_json", {})
    rep_md_cache = st.session_state.setdefault("ai_report_md", {})

    if st.button("Generate Investigation Report", key=f"gen_rep_{analysis_id}"):
        ok_j, rep_j = fetch_ai_report(api_base_url, analysis_id, report_format="json")
        ok_m, rep_m = fetch_ai_report(api_base_url, analysis_id, report_format="markdown")
        if ok_j and isinstance(rep_j, dict):
            rep_json_cache[analysis_id] = rep_j
        else:
            st.error(str(rep_j))
        if ok_m and isinstance(rep_m, str):
            rep_md_cache[analysis_id] = rep_m
        else:
            st.error(str(rep_m))

    rep_j = rep_json_cache.get(analysis_id)
    rep_m = rep_md_cache.get(analysis_id)
    if isinstance(rep_m, str) and isinstance(rep_j, dict):
        st.caption(_format_provider_caption(rep_j))
        _render_grounding_warnings(rep_j.get("grounding_warnings", []))
        dl_col1, dl_col2 = st.columns(2)
        dl_col1.download_button(
            "Download Markdown Report (.md)",
            data=rep_m,
            file_name=f"tracenet_report_{analysis_id}.md",
            mime="text/markdown",
            use_container_width=True,
        )
        dl_col2.download_button(
            "Download JSON Report (.json)",
            data=json.dumps(rep_j, indent=2),
            file_name=f"tracenet_report_{analysis_id}.json",
            mime="application/json",
            use_container_width=True,
        )
        with st.expander("Preview Markdown Report", expanded=True):
            st.markdown(rep_m)


def _render_onboarding() -> None:
    """Display friendly guidance when no PCAP capture has been loaded yet."""
    st.info(
        "No capture is currently loaded. Use the **Capture & Analysis** panel in the left "
        "sidebar to upload a `.pcap` or `.pcapng` file (or paste an existing `analysis_id`)."
    )
    with st.container(border=True):
        st.markdown("### How to Investigate a Capture")
        st.write("1. **Upload a PCAP/PCAPNG file** in the sidebar and click **Analyze Capture**.")
        st.write("2. **Overview & Traffic** summarizes protocols, top IPs, ports, flows, and extracted packets.")
        st.write("3. **Threat Detections** highlights rule-based alerts with deterministic risk scores and AI explanations.")
        st.write("4. **Investigation Timeline & Attack Reconstruction** correlate related alerts and classify cautious stages.")
        st.write("5. **AI Assistant & Report** lets you ask natural-language questions and export JSON/Markdown reports.")


def render_app() -> None:
    """Render the TraceNet AI SOC Analyst Dashboard."""
    settings = get_settings()
    st.set_page_config(page_title=settings.app_name, layout="wide")

    st.title(settings.app_name)
    st.caption(settings.app_full_name)

    _render_sidebar(settings.api_base_url, settings.max_upload_size_bytes)

    active_id = st.session_state.get("active_analysis_id")
    if not active_id:
        _render_onboarding()
        return

    ok, summary_data = fetch_pcap_summary(settings.api_base_url, active_id)
    if not ok or not isinstance(summary_data, dict):
        st.error(str(summary_data))
        return

    tabs = st.tabs(
        [
            "Overview & Traffic",
            "Threat Detections",
            "Investigation Timeline",
            "Attack Reconstruction",
            "AI Assistant & Report",
        ]
    )
    with tabs[0]:
        _render_overview_tab(settings.api_base_url, active_id, summary_data)
    with tabs[1]:
        _render_detections_tab(settings.api_base_url, active_id)
    with tabs[2]:
        _render_timeline_tab(settings.api_base_url, active_id)
    with tabs[3]:
        _render_reconstruction_tab(settings.api_base_url, active_id)
    with tabs[4]:
        _render_ai_assistant_tab(settings.api_base_url, active_id)


if __name__ == "__main__":
    render_app()
