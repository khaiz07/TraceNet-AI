"""Port scan and TCP SYN scan detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, make_finding
from tracenet.pcap.schemas import FlowRecord, PacketRecord

_UDP_SERVER_REPLY_PORTS = {53, 67, 68, 123, 5353}


@dataclass
class _ScanPairState:
    syn_ports: set[int] = field(default_factory=set)
    probe_ports: set[int] = field(default_factory=set)
    syn_count: int = 0
    ack_count: int = 0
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


class PortScanDetector:
    """Detects vertical TCP SYN scans and multi-port probing activity."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._pairs: dict[tuple[str, str], _ScanPairState] = defaultdict(_ScanPairState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Inspect one TCP/UDP packet for port-probing indicators."""
        if not (pkt.src_ip and pkt.dst_ip and pkt.dst_port is not None):
            return
        if pkt.protocol not in {"TCP", "UDP"}:
            return

        state = self._pairs[(pkt.src_ip, pkt.dst_ip)]
        if pkt.protocol == "TCP":
            flags = pkt.tcp_flags or ""
            has_syn = "S" in flags
            has_ack = "A" in flags

            if has_syn and not has_ack:
                state.syn_count += 1
                state.syn_ports.add(pkt.dst_port)
                state.probe_ports.add(pkt.dst_port)
                state.touch(pkt)
            elif has_ack:
                state.ack_count += 1
            elif flags:
                # Non-ACK TCP probes (FIN, NULL, XMAS, etc.)
                state.probe_ports.add(pkt.dst_port)
                state.touch(pkt)
        else:
            # Exclude replies originating from well-known UDP service ports.
            if pkt.src_port not in _UDP_SERVER_REPLY_PORTS:
                state.probe_ports.add(pkt.dst_port)
                state.touch(pkt)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Emit findings for pairs exceeding SYN scan or port scan thresholds."""
        del flows
        findings: list[DetectionFinding] = []

        for (src_ip, dst_ip), state in self._pairs.items():
            if state.first_seen is None or state.last_seen is None:
                continue

            syn_ports = len(state.syn_ports)
            probe_ports = len(state.probe_ports)
            ack_ratio = state.ack_count / max(state.syn_count, 1)

            if (
                syn_ports >= self.thresholds.syn_scan_min_unique_ports
                and ack_ratio <= self.thresholds.syn_scan_max_ack_ratio
            ):
                points = 55 + min(35, (syn_ports - self.thresholds.syn_scan_min_unique_ports) * 2)
                sample_ports = ", ".join(str(p) for p in sorted(state.syn_ports)[:10])
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="port_scan",
                        detection_name="TCP SYN Port Scan",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        first_observed=state.first_seen,
                        last_observed=state.last_seen,
                        evidence_summary=(
                            f"{src_ip} sent TCP SYN probes to {syn_ports} unique destination "
                            f"ports on {dst_ip} with low ACK completion ratio ({ack_ratio:.2f}). "
                            f"Sample ports: {sample_ports}."
                        ),
                        packet_references=state.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=2,
                            total_signals=2,
                            volume_ratio=syn_ports / self.thresholds.syn_scan_min_unique_ports,
                        ),
                        recommended_steps=[
                            f"Verify whether {src_ip} is an authorized vulnerability scanner.",
                            f"Review firewall and host logs on {dst_ip} for probed services ({sample_ports}).",
                            "Block or rate-limit unauthorized scanning sources at the perimeter.",
                        ],
                    )
                )
            elif probe_ports >= self.thresholds.port_scan_min_unique_ports:
                points = 45 + min(35, (probe_ports - self.thresholds.port_scan_min_unique_ports) * 2)
                sample_ports = ", ".join(str(p) for p in sorted(state.probe_ports)[:10])
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="port_scan",
                        detection_name="Multi-Port Scan Activity",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        first_observed=state.first_seen,
                        last_observed=state.last_seen,
                        evidence_summary=(
                            f"{src_ip} probed {probe_ports} unique destination ports on {dst_ip} "
                            f"(threshold: {self.thresholds.port_scan_min_unique_ports}). "
                            f"Sample ports: {sample_ports}."
                        ),
                        packet_references=state.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=1,
                            total_signals=2,
                            volume_ratio=probe_ports / self.thresholds.port_scan_min_unique_ports,
                        ),
                        recommended_steps=[
                            f"Confirm whether {src_ip} is performing authorized discovery.",
                            f"Audit exposed TCP/UDP services on {dst_ip}.",
                        ],
                    )
                )

        return findings
