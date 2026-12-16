"""Suspicious large outbound data transfer (exfiltration indicator) rule."""

from collections import defaultdict
from dataclasses import dataclass, field

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, is_external_ip, make_finding
from tracenet.pcap.schemas import FlowRecord, PacketRecord


@dataclass
class _TransferRefState:
    packet_refs: list[int] = field(default_factory=list)


class DataExfiltrationDetector:
    """Identifies unusually large outbound transfers to external destinations."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._refs: dict[tuple[str, str], _TransferRefState] = defaultdict(_TransferRefState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Collect bounded packet references for external outbound flows."""
        if not (pkt.src_ip and pkt.dst_ip and is_external_ip(pkt.dst_ip)):
            return
        state = self._refs[(pkt.src_ip, pkt.dst_ip)]
        if len(state.packet_refs) < MAX_PACKET_REFERENCES:
            state.packet_refs.append(pkt.packet_index)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Evaluate aggregated flow volumes for suspicious outbound transfers."""
        outbound_bytes: dict[tuple[str, str], int] = defaultdict(int)
        outbound_packets: dict[tuple[str, str], int] = defaultdict(int)
        inbound_bytes: dict[tuple[str, str], int] = defaultdict(int)
        first_seen: dict[tuple[str, str], str] = {}
        last_seen: dict[tuple[str, str], str] = {}
        dst_ports: dict[tuple[str, str], set[int]] = defaultdict(set)

        for flow in flows:
            if not (flow.src_ip and flow.dst_ip):
                continue

            if is_external_ip(flow.dst_ip):
                pair = (flow.src_ip, flow.dst_ip)
                outbound_bytes[pair] += flow.total_bytes
                outbound_packets[pair] += flow.packet_count
                if flow.dst_port is not None:
                    dst_ports[pair].add(flow.dst_port)
                if pair not in first_seen or flow.first_seen < first_seen[pair]:
                    first_seen[pair] = flow.first_seen
                if pair not in last_seen or flow.last_seen > last_seen[pair]:
                    last_seen[pair] = flow.last_seen

            if is_external_ip(flow.src_ip):
                # Map reverse traffic to the (internal_or_sender, external_peer) pair
                rev_pair = (flow.dst_ip, flow.src_ip)
                inbound_bytes[rev_pair] += flow.total_bytes

        findings: list[DetectionFinding] = []
        for pair, out_bytes in outbound_bytes.items():
            if out_bytes < self.thresholds.exfil_min_outbound_bytes:
                continue

            src_ip, dst_ip = pair
            in_bytes = inbound_bytes.get(pair, 0)
            asymmetry = out_bytes / max(in_bytes, 1)
            high_asymmetry = asymmetry >= self.thresholds.exfil_min_asymmetry_ratio

            points = 45 + (15 if high_asymmetry else 0)
            if out_bytes >= self.thresholds.exfil_min_outbound_bytes * 5:
                points += 15

            ports_text = ", ".join(str(p) for p in sorted(dst_ports[pair])[:5]) or "n/a"
            findings.append(
                make_finding(
                    analysis_id=analysis_id,
                    category="data_exfiltration",
                    detection_name="Suspicious Large Outbound Transfer",
                    severity=score_to_severity(min(points, 90)),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    first_observed=first_seen[pair],
                    last_observed=last_seen[pair],
                    evidence_summary=(
                        f"Host {src_ip} transferred {out_bytes:,} outbound bytes across "
                        f"{outbound_packets[pair]} packets to external IP {dst_ip} "
                        f"(dst ports: {ports_text}; inbound reply bytes: {in_bytes:,}; "
                        f"outbound/inbound ratio: {asymmetry:.2f}x). "
                        f"This indicates a high-volume outbound transfer, not confirmed data theft."
                    ),
                    packet_references=self._refs[pair].packet_refs,
                    confidence_score=compute_confidence(
                        matched_signals=1 + int(high_asymmetry),
                        total_signals=2,
                        volume_ratio=out_bytes / self.thresholds.exfil_min_outbound_bytes,
                    ),
                    recommended_steps=[
                        f"Verify whether {src_ip} was performing an authorized backup, software push, or cloud upload to {dst_ip}.",
                        "Correlate transfer timing with endpoint file access and user session logs.",
                        "Inspect destination domain/ASN ownership to distinguish business services from unauthorized endpoints.",
                    ],
                )
            )

        return findings
