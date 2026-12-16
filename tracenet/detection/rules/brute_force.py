"""Protocol-aware brute-force authentication detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, make_finding
from tracenet.pcap.schemas import FlowRecord, PacketRecord

_AUTH_PATH_TOKENS = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth",
    "/wp-login",
    "/admin/login",
    "/oauth/token",
    "/session",
)


@dataclass
class _AuthPairState:
    http_auth_posts: int = 0
    http_failures: int = 0
    auth_paths: set[str] = field(default_factory=set)
    failure_codes: set[int] = field(default_factory=set)
    packet_refs: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def touch(self, pkt: PacketRecord) -> None:
        if len(self.packet_refs) < MAX_PACKET_REFERENCES:
            self.packet_refs.append(pkt.packet_index)
        if self.first_seen is None or pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp
        if self.last_seen is None or pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp


class BruteForceDetector:
    """Detects repeated authentication attempts only where protocol telemetry exists.

    Generic TCP connections (e.g., to SSH or RDP) are intentionally not flagged
    because encrypted protocols do not expose authentication failure metadata
    in passive packet captures.
    """

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._pairs: dict[tuple[str, str], _AuthPairState] = defaultdict(_AuthPairState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Inspect extracted HTTP metadata for auth-endpoint bursts and 401/403 failures."""
        if not (pkt.src_ip and pkt.dst_ip and pkt.http_metadata is not None):
            return

        meta = pkt.http_metadata
        if meta.message_type == "request" and meta.path:
            lower_path = meta.path.lower()
            if (meta.method in {"POST", "PUT"}) and any(
                token in lower_path for token in _AUTH_PATH_TOKENS
            ):
                state = self._pairs[(pkt.src_ip, pkt.dst_ip)]
                state.http_auth_posts += 1
                state.auth_paths.add(meta.path)
                state.touch(pkt)
        elif meta.message_type == "response" and meta.status_code in {401, 403}:
            # Response flows from server (src_ip) to client (dst_ip); normalize to (client, server).
            state = self._pairs[(pkt.dst_ip, pkt.src_ip)]
            state.http_failures += 1
            state.failure_codes.add(meta.status_code)
            state.touch(pkt)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Emit findings when HTTP auth attempts or 401/403 failure thresholds are exceeded."""
        del flows
        findings: list[DetectionFinding] = []

        for (client_ip, server_ip), state in self._pairs.items():
            if state.first_seen is None or state.last_seen is None:
                continue

            triggered_failures = (
                state.http_failures >= self.thresholds.brute_force_min_http_failures
            )
            triggered_attempts = (
                state.http_auth_posts >= self.thresholds.brute_force_min_http_auth_attempts
            )
            if not (triggered_failures or triggered_attempts):
                continue

            matched_signals = int(triggered_failures) + int(triggered_attempts)
            points = 50 + (state.http_failures * 3) + (state.http_auth_posts * 2)
            paths_text = ", ".join(sorted(state.auth_paths)[:5]) or "HTTP auth endpoint"
            codes_text = ", ".join(str(c) for c in sorted(state.failure_codes)) or "none"

            findings.append(
                make_finding(
                    analysis_id=analysis_id,
                    category="brute_force",
                    detection_name="Repeated HTTP Authentication Attempts",
                    severity=score_to_severity(min(points, 95)),
                    src_ip=client_ip,
                    dst_ip=server_ip,
                    first_observed=state.first_seen,
                    last_observed=state.last_seen,
                    evidence_summary=(
                        f"{client_ip} generated {state.http_auth_posts} HTTP authentication "
                        f"POST/PUT requests to {server_ip} ({paths_text}) with "
                        f"{state.http_failures} HTTP 401/403 rejection responses (codes: {codes_text}). "
                        f"Limitation: encrypted protocols (HTTPS/SSH/RDP) without decryption are not covered."
                    ),
                    packet_references=state.packet_refs,
                    confidence_score=compute_confidence(
                        matched_signals=matched_signals,
                        total_signals=2,
                        volume_ratio=max(
                            state.http_failures / self.thresholds.brute_force_min_http_failures,
                            state.http_auth_posts / self.thresholds.brute_force_min_http_auth_attempts,
                        ),
                    ),
                    recommended_steps=[
                        f"Inspect web server authentication logs on {server_ip} for source {client_ip}.",
                        "Verify whether targeted accounts experienced successful logins after failures.",
                        "Enforce rate-limiting, account lockout, or MFA on exposed authentication routes.",
                    ],
                )
            )

        return findings
