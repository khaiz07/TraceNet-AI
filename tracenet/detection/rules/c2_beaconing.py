"""C2 periodic communication and beaconing detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field
import math

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import (
    MAX_PACKET_REFERENCES,
    is_external_ip,
    make_finding,
    parse_iso_timestamp,
)
from tracenet.pcap.schemas import FlowRecord, PacketRecord

BeaconKey = tuple[str, str, int | None, str]


@dataclass
class _BeaconState:
    syn_times: list[float] = field(default_factory=list)
    syn_refs: list[int] = field(default_factory=list)
    all_times: list[float] = field(default_factory=list)
    all_refs: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def add(self, pkt: PacketRecord, epoch: float, is_syn: bool) -> None:
        if self.first_seen is None or pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp
        if self.last_seen is None or pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp

        if is_syn:
            self.syn_times.append(epoch)
            if len(self.syn_refs) < MAX_PACKET_REFERENCES:
                self.syn_refs.append(pkt.packet_index)

        # Debounce closely spaced packets (<0.5s) from the same burst/message
        if not self.all_times or (epoch - self.all_times[-1]) >= 0.5:
            self.all_times.append(epoch)
            if len(self.all_refs) < MAX_PACKET_REFERENCES:
                self.all_refs.append(pkt.packet_index)


class C2BeaconingDetector:
    """Detects periodic outbound connections to external destinations."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._channels: dict[BeaconKey, _BeaconState] = defaultdict(_BeaconState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Track outbound connection timestamps toward external destinations."""
        if not (pkt.src_ip and pkt.dst_ip and is_external_ip(pkt.dst_ip)):
            return
        if pkt.protocol not in {"TCP", "UDP"}:
            return

        epoch = parse_iso_timestamp(pkt.timestamp)
        if epoch is None:
            return

        flags = pkt.tcp_flags or ""
        is_syn = pkt.protocol == "TCP" and ("S" in flags) and ("A" not in flags)
        key: BeaconKey = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.protocol)
        self._channels[key].add(pkt, epoch, is_syn=is_syn)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Evaluate inter-arrival interval regularity for repeated external channels."""
        del flows
        findings: list[DetectionFinding] = []

        for (src_ip, dst_ip, dst_port, protocol), state in self._channels.items():
            if state.first_seen is None or state.last_seen is None:
                continue

            if len(state.syn_times) >= self.thresholds.c2_min_connections:
                timestamps = sorted(state.syn_times)
                refs = state.syn_refs
            elif len(state.all_times) >= self.thresholds.c2_min_connections:
                timestamps = sorted(state.all_times)
                refs = state.all_refs
            else:
                continue

            deltas = [
                timestamps[i + 1] - timestamps[i]
                for i in range(len(timestamps) - 1)
                if timestamps[i + 1] >= timestamps[i]
            ]
            if len(deltas) < (self.thresholds.c2_min_connections - 1):
                continue

            mean_interval = sum(deltas) / len(deltas)
            if mean_interval < self.thresholds.c2_min_mean_interval_sec:
                continue

            variance = sum((d - mean_interval) ** 2 for d in deltas) / len(deltas)
            stdev = math.sqrt(variance)
            cv = stdev / mean_interval
            if cv > self.thresholds.c2_max_cv:
                continue

            points = 55 + int((1.0 - min(cv / max(self.thresholds.c2_max_cv, 0.01), 1.0)) * 20)
            if len(timestamps) >= self.thresholds.c2_min_connections * 2:
                points += 10

            port_label = f":{dst_port}" if dst_port is not None else ""
            findings.append(
                make_finding(
                    analysis_id=analysis_id,
                    category="c2_beaconing",
                    detection_name="Potential C2 Beaconing Behavior",
                    severity=score_to_severity(min(points, 95)),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    first_observed=state.first_seen,
                    last_observed=state.last_seen,
                    evidence_summary=(
                        f"{src_ip} made {len(timestamps)} repeated outbound {protocol} connections "
                        f"to external destination {dst_ip}{port_label} at regular intervals "
                        f"(mean={mean_interval:.2f}s, CV={cv:.3f}, max CV threshold="
                        f"{self.thresholds.c2_max_cv:.2f})."
                    ),
                    packet_references=refs,
                    confidence_score=compute_confidence(
                        matched_signals=2,
                        total_signals=2,
                        volume_ratio=len(timestamps) / self.thresholds.c2_min_connections,
                    ),
                    recommended_steps=[
                        f"Inspect endpoint process and scheduled tasks on {src_ip} communicating with {dst_ip}{port_label}.",
                        f"Check threat-intelligence reputation and ASN ownership for {dst_ip}.",
                        "Rule out legitimate heartbeat/NTP/monitoring agents polling on fixed timers.",
                    ],
                )
            )

        return findings
