"""Shared lightweight utilities for detection rules."""

from collections import Counter
from datetime import datetime
import ipaddress
import math

from tracenet.detection.risk import build_finding_id, build_finding_key
from tracenet.detection.schemas import DetectionFinding, SeverityLevel

MAX_PACKET_REFERENCES = 100


def is_external_ip(ip_text: str | None) -> bool:
    """Return True if ip_text is a valid globally routable (non-private) IP."""
    if not ip_text:
        return False
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def parse_iso_timestamp(ts_text: str) -> float | None:
    """Parse an ISO-8601 timestamp string into epoch seconds."""
    try:
        return datetime.fromisoformat(ts_text).timestamp()
    except ValueError:
        return None


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def make_finding(
    *,
    analysis_id: str,
    category: str,
    detection_name: str,
    severity: SeverityLevel,
    src_ip: str | None,
    dst_ip: str | None,
    first_observed: str,
    last_observed: str,
    evidence_summary: str,
    packet_references: list[int],
    confidence_score: float,
    recommended_steps: list[str],
) -> DetectionFinding:
    """Construct a DetectionFinding with deterministic deduplication ID."""
    finding_key = build_finding_key(category, detection_name, src_ip, dst_ip)
    finding_id = build_finding_id(analysis_id, finding_key)
    deduped_refs = sorted(set(packet_references))[:MAX_PACKET_REFERENCES]
    return DetectionFinding(
        finding_id=finding_id,
        analysis_id=analysis_id,
        category=category,
        detection_name=detection_name,
        severity=severity,
        src_ip=src_ip,
        dst_ip=dst_ip,
        first_observed=first_observed,
        last_observed=last_observed,
        evidence_summary=evidence_summary,
        packet_references=deduped_refs,
        confidence_score=confidence_score,
        recommended_steps=recommended_steps,
    )
