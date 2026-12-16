"""Deterministic, evidence-grounded investigation narrative generator."""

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
            f"Capture '{pcap_summary.filename}' ({pcap_summary.file_size_bytes:,} bytes) "
            f"contains {summary.total_packets} packet(s) and {summary.total_bytes:,} total bytes "
            f"across {pcap_summary.flow_count} flow(s)."
        ),
        (
            f"Observed {summary.unique_src_ips} unique source IP(s) and "
            f"{summary.unique_dst_ips} unique destination IP(s); protocol counts: {protocols}."
        ),
    ]
    if timeline:
        observed_facts.append(
            f"Recorded timestamps span from {timeline[0].timestamp} to {timeline[-1].timestamp}."
        )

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
        "Network packet captures cannot verify endpoint execution, credential validity, or successful compromise without host/EDR logs.",
        "A port scan followed by suspicious HTTP requests or authentication attempts does not prove Initial Access or compromise succeeded.",
        "Private-to-private network communication alone does not establish Lateral Movement.",
        "C2 beaconing indicators do not prove malware execution, and large outbound transfers are not confirmed data theft.",
        "Encrypted traffic (TLS/HTTPS, SSH, RDP, DoH) is opaque to payload inspection.",
    ]
    for stage in stages:
        if stage.limitations not in uncertainties:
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
            "No immediate remediation triggered; retain PCAP metadata if part of a broader host investigation."
        )

    if findings:
        overview = (
            f"Analyzed {summary.total_packets} packets in '{pcap_summary.filename}'. "
            f"Detected {len(findings)} finding(s), {len(correlations)} correlation(s), "
            f"and {len(stages)} classified investigation stage(s)."
        )
    else:
        overview = (
            f"Analyzed {summary.total_packets} packets in '{pcap_summary.filename}'. "
            f"No suspicious detections or attack sequences were identified from the available evidence."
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
