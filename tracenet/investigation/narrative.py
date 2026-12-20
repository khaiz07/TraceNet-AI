"""Deterministic, evidence-grounded investigation narrative generator."""

from datetime import datetime, timezone

from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationNarrative,
    InvestigationStage,
    TimelineEvent,
)
from tracenet.pcap.schemas import PcapSummaryResponse


def build_narrative(
    *,
    pcap_summary: PcapSummaryResponse,
    findings: list[DetectionFinding],
    timeline: list[TimelineEvent],
    correlations: list[AttackCorrelation],
    stages: list[InvestigationStage],
) -> InvestigationNarrative:
    """Build a structured narrative distinguishing facts, detections, and hypotheses."""
    summary = pcap_summary.summary
    protocols = ", ".join(
        f"{proto}: {count}" for proto, count in summary.protocol_distribution.items()
    ) or "none"

    observed_facts = [
        (
            f"Capture '{pcap_summary.filename}' has a PCAP file size of "
            f"{pcap_summary.file_size_bytes:,} bytes on disk (including capture headers) "
            f"and contains {summary.total_packets} packet(s) totaling "
            f"{summary.total_bytes:,} captured packet bytes across {pcap_summary.flow_count} flow(s)."
        ),
        (
            f"Observed {summary.unique_src_ips} unique source IP(s) and "
            f"{summary.unique_dst_ips} unique destination IP(s); protocol counts: {protocols}."
        ),
    ]
    time_span_note = ""
    first_ts = pcap_summary.capture_start
    last_ts = pcap_summary.capture_end
    if first_ts is None or last_ts is None:
        candidate_starts = [f.first_seen for f in pcap_summary.flows] + (
            [timeline[0].timestamp] if timeline else []
        )
        candidate_ends = [f.last_seen for f in pcap_summary.flows] + (
            [timeline[-1].timestamp] if timeline else []
        )
        if first_ts is None and candidate_starts:
            first_ts = min(candidate_starts)
        if last_ts is None and candidate_ends:
            last_ts = max(candidate_ends)

    if first_ts is not None and last_ts is not None:
        date_note = ""
        try:
            first_dt = datetime.fromisoformat(first_ts.replace("Z", "+00:00"))
            if first_dt.year < datetime.now(timezone.utc).year:
                date_note = f" (historical capture dated {first_dt.date().isoformat()})"
        except ValueError:
            date_note = ""
        observed_facts.append(
            f"Capture time range (original timestamps preserved): {first_ts} to {last_ts}{date_note}."
        )
        time_span_note = f" spanning {first_ts} to {last_ts}{date_note}"

    detection_conclusions: list[str] = []
    if findings:
        for finding in findings:
            detection_conclusions.append(
                f"[{finding.severity}] {finding.detection_name} ({finding.finding_id}): "
                f"{finding.evidence_summary}"
            )
    else:
        detection_conclusions.append(
            "No rule-based threat detections were triggered for this capture."
        )

    possible_interpretations: list[str] = []
    if correlations:
        for corr in correlations:
            possible_interpretations.append(
                f"Correlated sequence ({corr.correlation_score:.2f} score): {corr.explanation}"
            )
    for stage in stages:
        if stage.classification_status != "Insufficient Evidence":
            possible_interpretations.append(
                f"[{stage.classification_status}] {stage.stage_name} "
                f"(confidence {stage.confidence:.2f}): {stage.explanation}"
            )
    if not possible_interpretations:
        possible_interpretations.append(
            "Insufficient correlated evidence to infer a multi-step attack sequence."
        )

    chronological_sequence = [
        f"[{ev.timestamp}] ({ev.evidence_source}) {ev.src_ip or '-'} -> {ev.dst_ip or '-'}: {ev.description}"
        for ev in timeline[:25]
    ]

    related_activities = [corr.explanation for corr in correlations]
    potential_stages = [
        f"[{stage.classification_status}] {stage.stage_name} (confidence {stage.confidence:.2f})"
        for stage in stages
    ]

    important_src = sorted(
        {f.src_ip for f in findings if f.src_ip}
        | {ip.ip for ip in summary.top_communicating_ips[:5] if ip.packets_sent > 0}
    )
    important_dst = sorted(
        {f.dst_ip for f in findings if f.dst_ip}
        | {ip.ip for ip in summary.top_communicating_ips[:5] if ip.packets_received > 0}
    )

    evidence_references: dict[str, list[int]] = {
        f.finding_id: list(f.packet_references) for f in findings
    }

    uncertainties = [
        "Passive PCAP telemetry lacks endpoint process information and host/EDR logs, so malware execution, credential validity, host roles, or compromise outcome cannot be confirmed.",
        "Encrypted payloads (TLS/HTTPS, SSH, RDP, DoH) and activity outside the captured time window are not observable.",
    ]
    has_dns = (
        "DNS" in summary.protocol_distribution
        or any(f.category == "dns_anomaly" for f in findings)
        or any(fl.dst_port in (53, 5353) or fl.src_port in (53, 5353) for fl in pcap_summary.flows)
    )
    if has_dns:
        uncertainties.append(
            "DNS metadata inspection covers query names, types, and QR flags; DNS response-code (RCODE/NXDOMAIN) and authoritative answer analysis may be incomplete."
        )
    if findings or any(s.classification_status != "Insufficient Evidence" for s in stages):
        uncertainties.append(
            "Correlated detections, port scans, suspicious HTTP patterns, private-to-private traffic, C2 intervals, and large outbound transfers are network indicators rather than proof of compromise or confirmed data theft."
        )
    for stage in stages:
        if not stage.limitations or stage.limitations in uncertainties:
            continue
        low = stage.limitations.lower()
        if (
            ("host/edr" in low or "endpoint" in low)
            and any("host/edr" in u.lower() for u in uncertainties)
        ) or (
            ("encrypt" in low or "tls" in low)
            and any("encrypt" in u.lower() for u in uncertainties)
        ):
            continue
        uncertainties.append(stage.limitations)

    recommended_steps: list[str] = []
    seen_steps: set[str] = set()
    for finding in findings:
        for step in finding.recommended_steps:
            if step not in seen_steps:
                seen_steps.add(step)
                recommended_steps.append(step)
    if not recommended_steps:
        recommended_steps.append(
            "No remediation actions are warranted because no threat findings were triggered; "
            "retain capture metadata only if needed for baseline reference or external host-log correlation."
        )

    if findings:
        overview = (
            f"Analyzed {summary.total_packets} captured packet(s) in '{pcap_summary.filename}' "
            f"(PCAP file size {pcap_summary.file_size_bytes:,} bytes on disk; "
            f"{summary.total_bytes:,} captured packet bytes){time_span_note}. "
            f"Detected {len(findings)} finding(s), {len(correlations)} correlation(s), "
            f"and {len(stages)} classified investigation stage(s)."
        )
    else:
        overview = (
            f"Analyzed {summary.total_packets} captured packet(s) in '{pcap_summary.filename}' "
            f"(PCAP file size {pcap_summary.file_size_bytes:,} bytes on disk; "
            f"{summary.total_bytes:,} captured packet bytes){time_span_note}. "
            "No rule-based threat detections or correlated attack sequences were triggered; "
            "absence of triggered rules indicates no matched signatures/thresholds rather than "
            "proof that all observed traffic is benign."
        )

    return InvestigationNarrative(
        overview=overview,
        observed_facts=observed_facts,
        detection_conclusions=detection_conclusions,
        possible_interpretations=possible_interpretations,
        chronological_sequence=chronological_sequence,
        related_activities=related_activities,
        potential_stages=potential_stages,
        important_source_ips=important_src,
        important_destination_ips=important_dst,
        evidence_references=evidence_references,
        uncertainties_and_limitations=uncertainties,
        recommended_steps=recommended_steps,
    )
