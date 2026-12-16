"""Transparent, rule-based severity scoring and detection risk aggregation."""

from hashlib import sha256
from typing import Iterable

from tracenet.detection.schemas import (
    DetectionFinding,
    DetectionSummaryResponse,
    SeverityLevel,
)

_SEVERITY_WEIGHTS: dict[SeverityLevel, int] = {
    "Critical": 40,
    "High": 25,
    "Medium": 12,
    "Low": 5,
}
_SEVERITY_RANK: dict[SeverityLevel, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}


def build_finding_key(
    category: str,
    detection_name: str,
    src_ip: str | None,
    dst_ip: str | None,
) -> str:
    """Build a deterministic deduplication key for a finding within an analysis."""
    return f"{category}|{detection_name}|{src_ip or '-'}|{dst_ip or '-'}"


def build_finding_id(analysis_id: str, finding_key: str) -> str:
    """Derive a stable unique finding ID from analysis_id and finding_key."""
    digest = sha256(f"{analysis_id}:{finding_key}".encode("utf-8")).hexdigest()
    return f"fnd_{digest[:16]}"


def score_to_severity(points: int) -> SeverityLevel:
    """Map deterministic rule points (0-100) to an explicit severity tier."""
    if points >= 80:
        return "Critical"
    if points >= 60:
        return "High"
    if points >= 35:
        return "Medium"
    return "Low"


def compute_confidence(
    *,
    matched_signals: int,
    total_signals: int,
    volume_ratio: float = 1.0,
) -> float:
    """Compute a bounded, explainable confidence score in [0.15, 0.99]."""
    signal_ratio = min(max(matched_signals / max(total_signals, 1), 0.0), 1.0)
    capped_volume = min(max(volume_ratio, 0.0), 2.0) / 2.0
    raw = 0.25 + (0.55 * signal_ratio) + (0.19 * capped_volume)
    return round(min(max(raw, 0.15), 0.99), 2)


def summarize_findings(
    analysis_id: str,
    findings: Iterable[DetectionFinding],
) -> DetectionSummaryResponse:
    """Aggregate severity counts, category counts, and explainable risk score."""
    finding_list = list(findings)
    severity_counts: dict[SeverityLevel, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }
    category_counts: dict[str, int] = {}
    src_ips: set[str] = set()
    dst_ips: set[str] = set()

    highest: SeverityLevel | None = None
    raw_risk = 0

    for item in finding_list:
        severity_counts[item.severity] += 1
        category_counts[item.category] = category_counts.get(item.category, 0) + 1
        if item.src_ip:
            src_ips.add(item.src_ip)
        if item.dst_ip:
            dst_ips.add(item.dst_ip)
        raw_risk += _SEVERITY_WEIGHTS[item.severity]
        if highest is None or _SEVERITY_RANK[item.severity] > _SEVERITY_RANK[highest]:
            highest = item.severity

    return DetectionSummaryResponse(
        analysis_id=analysis_id,
        total_findings=len(finding_list),
        highest_severity=highest or "None",
        overall_risk_score=min(raw_risk, 100),
        severity_counts=severity_counts,
        category_counts=category_counts,
        affected_source_ips=sorted(src_ips),
        affected_destination_ips=sorted(dst_ips),
    )
