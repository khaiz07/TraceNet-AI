"""ICMP volume, host-sweep, and oversized payload detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, make_finding
from tracenet.pcap.schemas import FlowRecord, PacketRecord


@dataclass
class _IcmpPairState:
    count: int = 0
    large_payload_count: int = 0
    max_size: int = 0
    packet_refs: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def add(self, pkt: PacketRecord, large_threshold: int) -> None:
        self.count += 1
        if pkt.packet_size > self.max_size:
            self.max_size = pkt.packet_size
        if pkt.packet_size >= large_threshold:
            self.large_payload_count += 1
        if len(self.packet_refs) < MAX_PACKET_REFERENCES:
            self.packet_refs.append(pkt.packet_index)
        if self.first_seen is None or pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp
        if self.last_seen is None or pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp


@dataclass
class _IcmpSweepState:
    targets: set[str] = field(default_factory=set)
    packet_refs: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def add(self, pkt: PacketRecord) -> None:
        if pkt.dst_ip:
            self.targets.add(pkt.dst_ip)
        if len(self.packet_refs) < MAX_PACKET_REFERENCES:
            self.packet_refs.append(pkt.packet_index)
        if self.first_seen is None or pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp
        if self.last_seen is None or pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp


class IcmpAnomalyDetector:
    """Detects high ICMP volume, ping sweeps, and oversized ICMP payloads."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._pairs: dict[tuple[str, str], _IcmpPairState] = defaultdict(_IcmpPairState)
        self._sweeps: dict[str, _IcmpSweepState] = defaultdict(_IcmpSweepState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Inspect ICMP/ICMPv6 packet sizes, counts, and destination spread."""
        if pkt.protocol not in {"ICMP", "ICMPv6"} or not (pkt.src_ip and pkt.dst_ip):
            return

        self._pairs[(pkt.src_ip, pkt.dst_ip)].add(
            pkt, large_threshold=self.thresholds.icmp_large_payload_bytes
        )
        self._sweeps[pkt.src_ip].add(pkt)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Emit findings for ICMP floods, ping sweeps, and oversized ICMP payloads."""
        del flows
        findings: list[DetectionFinding] = []

        for src_ip, sweep in self._sweeps.items():
            if sweep.first_seen is None or sweep.last_seen is None:
                continue
            if len(sweep.targets) >= self.thresholds.icmp_sweep_min_targets:
                points = 45 + min(25, (len(sweep.targets) - self.thresholds.icmp_sweep_min_targets) * 2)
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="icmp_anomaly",
                        detection_name="ICMP Host Sweep",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=None,
                        first_observed=sweep.first_seen,
                        last_observed=sweep.last_seen,
                        evidence_summary=(
                            f"Host {src_ip} sent ICMP packets to {len(sweep.targets)} unique "
                            f"destination hosts (threshold: {self.thresholds.icmp_sweep_min_targets})."
                        ),
                        packet_references=sweep.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=1,
                            total_signals=2,
                            volume_ratio=len(sweep.targets) / self.thresholds.icmp_sweep_min_targets,
                        ),
                        recommended_steps=[
                            f"Confirm whether {src_ip} is an authorized network monitoring or discovery host.",
                            "Correlate with subsequent TCP/UDP port scanning from the same source IP.",
                        ],
                    )
                )

        for (src_ip, dst_ip), pair in self._pairs.items():
            if pair.first_seen is None or pair.last_seen is None:
                continue

            if pair.count >= self.thresholds.icmp_high_volume_count:
                points = 40 + min(30, pair.count - self.thresholds.icmp_high_volume_count)
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="icmp_anomaly",
                        detection_name="High-Volume ICMP Traffic",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        first_observed=pair.first_seen,
                        last_observed=pair.last_seen,
                        evidence_summary=(
                            f"Observed {pair.count} ICMP packets from {src_ip} to {dst_ip} "
                            f"(threshold: {self.thresholds.icmp_high_volume_count})."
                        ),
                        packet_references=pair.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=1,
                            total_signals=2,
                            volume_ratio=pair.count / self.thresholds.icmp_high_volume_count,
                        ),
                        recommended_steps=[
                            f"Verify whether continuous diagnostic ping/reachability tests ran between {src_ip} and {dst_ip}.",
                            "Inspect ICMP types/codes and payload contents for flood or covert channel usage.",
                        ],
                    )
                )

            if pair.large_payload_count >= self.thresholds.icmp_large_payload_count:
                points = 50 + min(25, pair.large_payload_count * 3)
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="icmp_anomaly",
                        detection_name="Oversized ICMP Payload Pattern",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        first_observed=pair.first_seen,
                        last_observed=pair.last_seen,
                        evidence_summary=(
                            f"Observed {pair.large_payload_count} ICMP packets >= "
                            f"{self.thresholds.icmp_large_payload_bytes} bytes from {src_ip} to "
                            f"{dst_ip} (max packet size: {pair.max_size} bytes)."
                        ),
                        packet_references=pair.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=2,
                            total_signals=2,
                            volume_ratio=pair.large_payload_count / self.thresholds.icmp_large_payload_count,
                        ),
                        recommended_steps=[
                            f"Inspect ICMP payloads between {src_ip} and {dst_ip} for potential ICMP tunneling.",
                            "Confirm whether large-MTU path diagnostic tests (`ping -s` / `ping -l`) were executed.",
                        ],
                    )
                )

        return findings
