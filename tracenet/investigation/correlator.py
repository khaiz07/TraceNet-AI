"""Evidence-backed attack correlation engine for Phase 3 detection findings."""

from hashlib import sha256

from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, parse_iso_timestamp
from tracenet.investigation.config import CorrelationConfig
from tracenet.investigation.schemas import AttackCorrelation

_PROGRESSION_PAIRS: set[tuple[str, str]] = {
    ("icmp_anomaly", "port_scan"),
    ("port_scan", "brute_force"),
    ("port_scan", "suspicious_http"),
    ("port_scan", "c2_beaconing"),
    ("port_scan", "data_exfiltration"),
    ("brute_force", "suspicious_http"),
    ("brute_force", "c2_beaconing"),
    ("brute_force", "data_exfiltration"),
    ("suspicious_http", "c2_beaconing"),
    ("suspicious_http", "data_exfiltration"),
    ("c2_beaconing", "dns_anomaly"),
    ("c2_beaconing", "data_exfiltration"),
    ("dns_anomaly", "data_exfiltration"),
}


def _interval_gap_seconds(f1: DetectionFinding, f2: DetectionFinding) -> float | None:
    s1 = parse_iso_timestamp(f1.first_observed)
    e1 = parse_iso_timestamp(f1.last_observed)
    s2 = parse_iso_timestamp(f2.first_observed)
    e2 = parse_iso_timestamp(f2.last_observed)
    if None in (s1, e1, s2, e2):
        return None
    assert s1 is not None and e1 is not None and s2 is not None and e2 is not None
    if e1 < s2:
        return s2 - e1
    if e2 < s1:
        return s1 - e2
    return 0.0  # Overlapping intervals


def _total_duration_seconds(f1: DetectionFinding, f2: DetectionFinding) -> float:
    starts = [parse_iso_timestamp(f1.first_observed), parse_iso_timestamp(f2.first_observed)]
    ends = [parse_iso_timestamp(f1.last_observed), parse_iso_timestamp(f2.last_observed)]
    valid_starts = [t for t in starts if t is not None]
    valid_ends = [t for t in ends if t is not None]
    if not valid_starts or not valid_ends:
        return 0.0
    return round(max(0.0, max(valid_ends) - min(valid_starts)), 2)


def _evaluate_pair(
    analysis_id: str,
    f1: DetectionFinding,
    f2: DetectionFinding,
    config: CorrelationConfig,
) -> AttackCorrelation | None:
    """Determine if two chronologically ordered findings share meaningful linkage."""
    relationships: list[str] = []
    linking_ips: set[str] = set()
    score = 0.0

    if f1.src_ip and f1.src_ip == f2.src_ip:
        relationships.append("shared_source_ip")
        linking_ips.add(f1.src_ip)
        score += 0.35

    if f1.dst_ip and f1.dst_ip == f2.dst_ip:
        relationships.append("shared_destination_ip")
        linking_ips.add(f1.dst_ip)
        score += 0.25

    if f1.dst_ip and f2.src_ip and f1.dst_ip == f2.src_ip:
        relationships.append("pivot_host_relationship")
        linking_ips.add(f1.dst_ip)
        score += 0.40
    elif f1.src_ip and f2.dst_ip and f1.src_ip == f2.dst_ip:
        relationships.append("bidirectional_host_relationship")
        linking_ips.add(f1.src_ip)
        score += 0.30

    # Require explicit IP linkage so unrelated hosts are never correlated solely by time.
    if not linking_ips:
        return None

    gap = _interval_gap_seconds(f1, f2)
    is_proximate = gap is not None and gap <= config.temporal_proximity_seconds
    if is_proximate:
        relationships.append("temporal_proximity")
        score += 0.25

    same_actor_or_pivot = (
        "shared_source_ip" in relationships
        or "pivot_host_relationship" in relationships
    )
    intervals_overlap = gap == 0.0
    progression_match = (f1.category, f2.category) in _PROGRESSION_PAIRS or (
        intervals_overlap and (f2.category, f1.category) in _PROGRESSION_PAIRS
    )

    # Only treat category progression as meaningful when linked by same actor/pivot
    # or when targeting the same destination within the temporal proximity window.
    if progression_match and (same_actor_or_pivot or is_proximate):
        relationships.append("category_progression")
        score += 0.25
    elif f1.category == f2.category and f1.src_ip == f2.src_ip:
        relationships.append("repeated_host_activity")
        score += 0.15

    bounded_score = round(min(score, 0.99), 2)
    if bounded_score < config.min_correlation_score:
        return None

    sorted_ids = sorted([f1.finding_id, f2.finding_id])
    digest = sha256(f"{analysis_id}:{'|'.join(sorted_ids)}".encode("utf-8")).hexdigest()
    correlation_id = f"cor_{digest[:16]}"

    interval_start = min(f1.first_observed, f2.first_observed)
    interval_end = max(f1.last_observed, f2.last_observed)
    duration = _total_duration_seconds(f1, f2)
    ordered_ips = sorted(linking_ips)
    merged_refs = sorted(set(f1.packet_references) | set(f2.packet_references))[:MAX_PACKET_REFERENCES]

    gap_note = f"within {gap:.1f}s" if gap is not None else "in sequence"
    explanation = (
        f"'{f1.detection_name}' ({f1.finding_id}) and '{f2.detection_name}' ({f2.finding_id}) "
        f"share network indicators via {', '.join(ordered_ips)} "
        f"({', '.join(relationships)}, observed {gap_note}); this suggests possible related "
        f"activity but does not confirm a successful compromise."
    )
    supporting_evidence = (
        f"Finding 1 ({f1.category}): {f1.src_ip or '-'} -> {f1.dst_ip or '-'} "
        f"[{f1.first_observed}..{f1.last_observed}]; "
        f"Finding 2 ({f2.category}): {f2.src_ip or '-'} -> {f2.dst_ip or '-'} "
        f"[{f2.first_observed}..{f2.last_observed}]."
    )

    return AttackCorrelation(
        correlation_id=correlation_id,
        analysis_id=analysis_id,
        finding_ids=[f1.finding_id, f2.finding_id],
        relationship_types=relationships,
        linking_ips=ordered_ips,
        interval_start=interval_start,
        interval_end=interval_end,
        duration_seconds=duration,
        correlation_score=bounded_score,
        explanation=explanation,
        supporting_evidence=supporting_evidence,
        packet_references=merged_refs,
    )


def correlate_findings(
    *,
    analysis_id: str,
    findings: list[DetectionFinding],
    config: CorrelationConfig,
) -> list[AttackCorrelation]:
    """Identify meaningful, evidence-backed correlations among findings."""
    if len(findings) < 2:
        return []

    ordered = sorted(
        findings,
        key=lambda f: (f.first_observed, f.last_observed, f.finding_id),
    )

    correlations: list[AttackCorrelation] = []
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            corr = _evaluate_pair(analysis_id, ordered[i], ordered[j], config)
            if corr is not None:
                correlations.append(corr)

    correlations.sort(key=lambda c: (-c.correlation_score, c.interval_start, c.correlation_id))
    return correlations
