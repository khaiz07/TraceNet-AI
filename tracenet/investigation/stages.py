"""Cautious attack-stage classification from network detection evidence."""

from hashlib import sha256

from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import is_external_ip
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationStage,
    StageClassificationStatus,
)


def _stage_id(analysis_id: str, stage_name: str) -> str:
    digest = sha256(f"{analysis_id}:stage:{stage_name}".encode("utf-8")).hexdigest()
    return f"stg_{digest[:16]}"


def _is_internal_ip(ip_text: str | None) -> bool:
    return bool(ip_text) and not is_external_ip(ip_text)


def _has_verified_internal_pivot(
    candidate: DetectionFinding,
    all_findings: list[DetectionFinding],
    correlations: list[AttackCorrelation],
) -> bool:
    """Return True only if an internal source shows prior external compromise indicators."""
    if not (_is_internal_ip(candidate.src_ip) and _is_internal_ip(candidate.dst_ip)):
        return False
    if candidate.src_ip == candidate.dst_ip:
        return False

    correlated_pairs = {
        tuple(sorted(c.finding_ids)) for c in correlations
    }
    for other in all_findings:
        if other.finding_id == candidate.finding_id:
            continue
        pair_key = tuple(sorted([candidate.finding_id, other.finding_id]))
        if pair_key not in correlated_pairs:
            continue
        # Prior external attack targeting candidate.src_ip, or C2 beaconing from candidate.src_ip
        external_inbound_to_src = (
            is_external_ip(other.src_ip)
            and other.dst_ip == candidate.src_ip
            and other.first_observed <= candidate.first_observed
            and other.category in {"suspicious_http", "brute_force"}
        )
        c2_from_src = (
            other.src_ip == candidate.src_ip
            and is_external_ip(other.dst_ip)
            and other.category == "c2_beaconing"
        )
        if external_inbound_to_src or c2_from_src:
            return True
    return False


def classify_attack_stages(
    *,
    analysis_id: str,
    findings: list[DetectionFinding],
    correlations: list[AttackCorrelation],
) -> list[InvestigationStage]:
    """Map supported detection findings into cautious, non-overclaiming stages."""
    if not findings:
        return [
            InvestigationStage(
                stage_id=_stage_id(analysis_id, "Insufficient Evidence"),
                analysis_id=analysis_id,
                stage_name="Insufficient Evidence",
                classification_status="Insufficient Evidence",
                supporting_finding_ids=[],
                supporting_evidence="No threat detection findings were triggered from the capture.",
                confidence=0.0,
                explanation=(
                    "Available packet and flow telemetry did not meet any detection thresholds "
                    "for attack-stage attribution."
                ),
                limitations=(
                    "A single PCAP without alerts cannot confirm benign status across unmonitored "
                    "hosts, encrypted channels, or timeframes outside the capture."
                ),
            )
        ]

    stages: list[InvestigationStage] = []

    def _add_stage(
        stage_name: str,
        classification_status: StageClassificationStatus,
        matched: list[DetectionFinding],
        explanation: str,
        limitations: str,
        confidence_cap: float = 0.85,
    ) -> None:
        if not matched:
            return
        avg_conf = sum(f.confidence_score for f in matched) / len(matched)
        evidence_lines = "; ".join(
            f"{f.detection_name} ({f.src_ip or '-'} -> {f.dst_ip or '-'})"
            for f in matched[:5]
        )
        stages.append(
            InvestigationStage(
                stage_id=_stage_id(analysis_id, stage_name),
                analysis_id=analysis_id,
                stage_name=stage_name,
                classification_status=classification_status,
                supporting_finding_ids=[f.finding_id for f in matched],
                supporting_evidence=evidence_lines,
                confidence=round(min(avg_conf, confidence_cap), 2),
                explanation=explanation,
                limitations=limitations,
            )
        )

    recon_findings = [
        f
        for f in findings
        if f.category == "port_scan" or f.detection_name == "ICMP Host Sweep"
    ]
    _add_stage(
        "Reconnaissance",
        "Potential Attack Stage",
        recon_findings,
        (
            "Observed port scanning or ICMP host enumeration suggesting service discovery; "
            "this alone does not indicate a successful compromise."
        ),
        "Authorized vulnerability scanners or network monitoring tools can generate identical patterns.",
        confidence_cap=0.85,
    )

    initial_access_attempt_findings = [
        f
        for f in findings
        if f.category == "brute_force"
        or (
            f.category == "suspicious_http"
            and f.detection_name != "HTTP Command Injection Indicator"
        )
    ]
    _add_stage(
        "Attempted Initial Access",
        "Observed Activity",
        initial_access_attempt_findings,
        (
            "Observed suspicious HTTP exploit probes (e.g., SQL injection or path traversal) or "
            "repeated authentication attempts. These are unconfirmed attempts and do not establish "
            "successful Initial Access or compromise."
        ),
        (
            "Passive PCAP metadata shows outbound requests or 401/403 rejections only; server and "
            "application logs are required to determine whether any request succeeded."
        ),
        confidence_cap=0.65,
    )

    execution_attempt_findings = [
        f
        for f in findings
        if f.detection_name == "HTTP Command Injection Indicator"
    ]
    _add_stage(
        "Attempted Execution",
        "Observed Activity",
        execution_attempt_findings,
        (
            "Observed unencrypted HTTP request payloads containing command-execution syntax. "
            "Payload transmission does not confirm that command execution occurred."
        ),
        "Network captures cannot verify whether the receiving application parsed or executed the payload.",
        confidence_cap=0.60,
    )

    c2_findings = [
        f
        for f in findings
        if f.category == "c2_beaconing"
        or f.detection_name == "Potential DNS Tunneling Indicators"
    ]
    _add_stage(
        "Potential Command and Control",
        "Potential Attack Stage",
        c2_findings,
        (
            "Observed periodic external connections or DNS tunneling indicators consistent with "
            "potential C2 signaling. Beaconing telemetry alone does not prove malware execution."
        ),
        (
            "Fixed-interval polling agents, NTP/monitoring tools, or CDN telemetry domains can "
            "resemble C2 patterns; endpoint process inspection is required."
        ),
        confidence_cap=0.80,
    )

    # Private-to-private communication alone never establishes Lateral Movement.
    # Require a correlated pivot from prior external targeting or C2 activity on the source host.
    lateral_findings = [
        f
        for f in findings
        if f.category in {"brute_force", "suspicious_http", "port_scan"}
        and _has_verified_internal_pivot(f, findings, correlations)
    ]
    _add_stage(
        "Potential Lateral Movement",
        "Potential Attack Stage",
        lateral_findings,
        (
            "Observed internal-to-internal suspicious probing or access attempts originating from "
            "an internal host that also exhibited correlated external attack or C2 indicators."
        ),
        (
            "Private-to-private traffic without endpoint logon/process telemetry cannot confirm "
            "lateral compromise or credential reuse."
        ),
        confidence_cap=0.70,
    )

    exfil_findings = [
        f
        for f in findings
        if f.category == "data_exfiltration"
        or f.detection_name == "Potential DNS Tunneling Indicators"
    ]
    _add_stage(
        "Potential Exfiltration",
        "Potential Attack Stage",
        exfil_findings,
        (
            "Observed unusually large external outbound transfers or covert DNS encoding indicators. "
            "These represent suspicious transfer volume, not confirmed data theft."
        ),
        (
            "High outbound volume may reflect authorized backups, media uploads, or cloud "
            "synchronization rather than unauthorized data theft."
        ),
        confidence_cap=0.75,
    )

    if not stages:
        return [
            InvestigationStage(
                stage_id=_stage_id(analysis_id, "Insufficient Evidence"),
                analysis_id=analysis_id,
                stage_name="Insufficient Evidence",
                classification_status="Insufficient Evidence",
                supporting_finding_ids=[f.finding_id for f in findings],
                supporting_evidence="; ".join(f.detection_name for f in findings[:5]),
                confidence=round(min(min(f.confidence_score for f in findings), 0.50), 2),
                explanation=(
                    "Detected anomalous volume or pattern(s), but network evidence is insufficient "
                    "to attribute a specific attack stage."
                ),
                limitations="Correlate with host logs and broader network telemetry before attributing an attack stage.",
            )
        ]

    return stages
