"""Suspicious unencrypted HTTP request metadata detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field
import re
from urllib.parse import unquote_plus

from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding, SeverityLevel
from tracenet.detection.utils import MAX_PACKET_REFERENCES, make_finding
from tracenet.pcap.schemas import FlowRecord, PacketRecord

_HTTP_PATTERNS: list[tuple[str, str, int, re.Pattern[str]]] = [
    (
        "HTTP Directory Traversal Attempt",
        "directory traversal",
        65,
        re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)", re.IGNORECASE),
    ),
    (
        "HTTP SQL Injection Indicator",
        "SQL injection",
        70,
        re.compile(
            r"(union\s+select|'\s*or\s*'1'\s*=\s*'1|\bor\s+1\s*=\s*1\b|information_schema|"
            r"\bsleep\s*\(|\bbenchmark\s*\(|;\s*drop\s+table)",
            re.IGNORECASE,
        ),
    ),
    (
        "HTTP Command Injection Indicator",
        "command injection",
        75,
        re.compile(
            r"(;\s*(cat|id|whoami|ls|uname)\b|\|\s*(whoami|id|sh|bash)\b|"
            r"\$\([^)]+\)|/bin/(sh|bash)|cmd\.exe|powershell)",
            re.IGNORECASE,
        ),
    ),
    (
        "HTTP Sensitive Endpoint Probe",
        "sensitive path probing",
        40,
        re.compile(r"(^/(\.env|\.git|phpmyadmin|wp-login\.php|cgi-bin/|shell|webshell))", re.IGNORECASE),
    ),
]


@dataclass
class _HttpMatchState:
    label: str
    points: int
    match_count: int = 0
    sample_paths: list[str] = field(default_factory=list)
    packet_refs: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None


class SuspiciousHttpDetector:
    """Detects suspicious paths and injection payloads in unencrypted HTTP metadata.

    HTTPS/TLS-encrypted payloads are not decrypted and therefore are not inspected.
    """

    def __init__(self) -> None:
        self._matches: dict[tuple[str, str, str], _HttpMatchState] = {}

    def process_packet(self, pkt: PacketRecord) -> None:
        """Evaluate extracted HTTP request metadata against attack patterns."""
        if not (pkt.src_ip and pkt.dst_ip and pkt.http_metadata is not None):
            return
        meta = pkt.http_metadata
        if meta.message_type != "request" or not meta.path:
            return

        decoded_path = unquote_plus(meta.path)
        for detection_name, label, base_points, pattern in _HTTP_PATTERNS:
            if not (pattern.search(meta.path) or pattern.search(decoded_path)):
                continue

            key = (pkt.src_ip, pkt.dst_ip, detection_name)
            state = self._matches.get(key)
            if state is None:
                state = _HttpMatchState(label=label, points=base_points)
                self._matches[key] = state

            state.match_count += 1
            if len(state.sample_paths) < 5 and meta.path not in state.sample_paths:
                state.sample_paths.append(meta.path)
            if len(state.packet_refs) < MAX_PACKET_REFERENCES:
                state.packet_refs.append(pkt.packet_index)
            if state.first_seen is None or pkt.timestamp < state.first_seen:
                state.first_seen = pkt.timestamp
            if state.last_seen is None or pkt.timestamp > state.last_seen:
                state.last_seen = pkt.timestamp

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Emit findings for matched suspicious unencrypted HTTP requests."""
        del flows
        findings: list[DetectionFinding] = []

        for (src_ip, dst_ip, detection_name), state in self._matches.items():
            if state.first_seen is None or state.last_seen is None:
                continue

            points = min(95, state.points + min(15, (state.match_count - 1) * 5))
            severity: SeverityLevel = score_to_severity(points)
            samples_text = ", ".join(f"'{p}'" for p in state.sample_paths)

            findings.append(
                make_finding(
                    analysis_id=analysis_id,
                    category="suspicious_http",
                    detection_name=detection_name,
                    severity=severity,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    first_observed=state.first_seen,
                    last_observed=state.last_seen,
                    evidence_summary=(
                        f"{src_ip} sent {state.match_count} unencrypted HTTP request(s) to "
                        f"{dst_ip} matching {state.label} patterns: {samples_text}."
                    ),
                    packet_references=state.packet_refs,
                    confidence_score=compute_confidence(
                        matched_signals=2 if state.match_count >= 2 else 1,
                        total_signals=2,
                        volume_ratio=state.match_count / 2,
                    ),
                    recommended_steps=[
                        f"Inspect web application and WAF logs on {dst_ip} for requests from {src_ip}.",
                        "Verify HTTP response status codes to assess whether requests succeeded or were rejected.",
                        "Patch or sanitize vulnerable parameters and block offending source IPs if malicious.",
                    ],
                )
            )

        return findings
