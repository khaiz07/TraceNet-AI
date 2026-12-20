"""Chronological investigation timeline builder backed by SQLite evidence."""

from collections import defaultdict
from hashlib import sha256
from typing import TYPE_CHECKING, Generic, TypeVar

from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.config import CorrelationConfig
from tracenet.investigation.schemas import EvidenceSource, TimelineEvent
from tracenet.pcap.schemas import FlowRecord, PacketRecord

if TYPE_CHECKING:
    from tracenet.storage.database import InvestigationStore

_T = TypeVar("_T")

_SOURCE_ORDER: dict[EvidenceSource, int] = {
    "packet": 0,
    "flow": 1,
    "detection_finding": 2,
}
_MAX_FLOW_PACKET_REFS = 15


class _StrideSampler(Generic[_T]):
    """Bounded-memory uniform stride sampler across a stream of unknown length."""

    def __init__(self, target_size: int) -> None:
        self.target_size = max(1, target_size)
        self._buffer_limit = self.target_size * 2
        self._stride = 1
        self._seen = 0
        self.items: list[_T] = []

    def add(self, item: _T) -> None:
        """Accept item at current stride, thinning buffer to stay O(target_size)."""
        self._seen += 1
        if self._seen % self._stride != 0:
            return
        self.items.append(item)
        if len(self.items) >= self._buffer_limit:
            self.items = self.items[::2]
            self._stride *= 2


def _evenly_sample(items: list[_T], count: int) -> list[_T]:
    """Select up to `count` evenly distributed items preserving order."""
    if count <= 0 or not items:
        return []
    if len(items) <= count:
        return list(items)
    if count == 1:
        return [items[0]]
    step = (len(items) - 1) / (count - 1)
    indices = [round(i * step) for i in range(count)]
    # Deduplicate indices while preserving ascending order
    seen_idx: set[int] = set()
    result: list[_T] = []
    for idx in indices:
        if idx not in seen_idx:
            seen_idx.add(idx)
            result.append(items[idx])
    return result


def _make_event_id(analysis_id: str, source: EvidenceSource, unique_key: str) -> str:
    digest = sha256(f"{analysis_id}:{source}:{unique_key}".encode("utf-8")).hexdigest()
    return f"evt_{digest[:16]}"


def _describe_notable_packet(pkt: PacketRecord) -> tuple[str, str] | None:
    """Return (event_category, description) if packet carries notable event metadata."""
    if pkt.http_metadata is not None:
        meta = pkt.http_metadata
        if meta.message_type == "request":
            host = f" (Host: {meta.host})" if meta.host else ""
            return (
                "http_activity",
                f"HTTP {meta.method or 'REQUEST'} {meta.path or '/'}{host}",
            )
        return (
            "http_activity",
            f"HTTP {meta.status_code or ''} {meta.reason or 'response'}".strip(),
        )

    if pkt.dns_query:
        qtype = f" ({pkt.dns_qtype})" if pkt.dns_qtype else ""
        if pkt.dns_qr == 1:
            return "dns_response", f"DNS response for {pkt.dns_query}{qtype}"
        return "dns_query", f"DNS query for {pkt.dns_query}{qtype}"

    if (
        pkt.protocol == "TCP"
        and pkt.tcp_flags
        and "S" in pkt.tcp_flags
        and "A" not in pkt.tcp_flags
    ):
        return (
            "connection_init",
            f"TCP SYN connection attempt to port {pkt.dst_port}",
        )

    return None


def _packet_to_event(
    analysis_id: str,
    pkt: PacketRecord,
    category: str,
    description: str,
    related_ids: list[str],
) -> TimelineEvent:
    return TimelineEvent(
        event_id=_make_event_id(analysis_id, "packet", f"pkt:{pkt.packet_index}"),
        analysis_id=analysis_id,
        timestamp=pkt.timestamp,
        event_category=category,
        src_ip=pkt.src_ip,
        dst_ip=pkt.dst_ip,
        protocol=pkt.protocol,
        severity=None,
        description=description,
        related_finding_ids=related_ids,
        packet_references=[pkt.packet_index],
        evidence_source="packet",
    )


def _select_packet_events(
    *,
    store: "InvestigationStore",
    analysis_id: str,
    findings: list[DetectionFinding],
    max_events: int,
) -> tuple[list[TimelineEvent], dict[tuple[str | None, str | None, int | None, int | None, str], list[int]]]:
    """Stream packets in batches and select <= max_events chronologically distributed."""
    packet_to_findings: dict[int, list[str]] = defaultdict(list)
    finding_boundary_indices: set[int] = set()
    for finding in findings:
        if finding.packet_references:
            finding_boundary_indices.add(finding.packet_references[0])
            finding_boundary_indices.add(finding.packet_references[-1])
        for pkt_idx in finding.packet_references:
            packet_to_findings[pkt_idx].append(finding.finding_id)

    flow_packet_refs: dict[
        tuple[str | None, str | None, int | None, int | None, str], list[int]
    ] = defaultdict(list)

    first_relevant: tuple[int, TimelineEvent] | None = None
    last_relevant: tuple[int, TimelineEvent] | None = None
    pinned_boundaries: dict[int, TimelineEvent] = {}

    detection_sampler: _StrideSampler[tuple[int, TimelineEvent]] = _StrideSampler(max_events)
    notable_sampler: _StrideSampler[tuple[int, TimelineEvent]] = _StrideSampler(max_events)

    for pkt in store.iter_packets(analysis_id, batch_size=500):
        flow_key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)
        if len(flow_packet_refs[flow_key]) < _MAX_FLOW_PACKET_REFS:
            flow_packet_refs[flow_key].append(pkt.packet_index)

        notable = _describe_notable_packet(pkt)
        related_ids = sorted(set(packet_to_findings.get(pkt.packet_index, [])))
        if notable is None and not related_ids:
            continue

        if notable is not None:
            category, desc = notable
        else:
            category = "flagged_packet"
            desc = f"Observed {pkt.protocol} packet ({pkt.packet_size} bytes) linked to detection"

        event = _packet_to_event(analysis_id, pkt, category, desc, related_ids)

        if first_relevant is None:
            first_relevant = (pkt.packet_index, event)
        last_relevant = (pkt.packet_index, event)

        if pkt.packet_index in finding_boundary_indices and len(pinned_boundaries) < max_events:
            pinned_boundaries[pkt.packet_index] = event

        if related_ids:
            detection_sampler.add((pkt.packet_index, event))
        else:
            notable_sampler.add((pkt.packet_index, event))

    selected: dict[int, TimelineEvent] = {}
    if first_relevant is not None and len(selected) < max_events:
        selected[first_relevant[0]] = first_relevant[1]
    if last_relevant is not None and len(selected) < max_events:
        selected[last_relevant[0]] = last_relevant[1]

    for pkt_idx, ev in pinned_boundaries.items():
        if len(selected) >= max_events:
            break
        selected.setdefault(pkt_idx, ev)

    remaining_det_slots = max(0, max_events - len(selected))
    det_candidates = [
        item for item in detection_sampler.items if item[0] not in selected
    ]
    for pkt_idx, ev in _evenly_sample(det_candidates, remaining_det_slots):
        selected[pkt_idx] = ev

    remaining_other_slots = max(0, max_events - len(selected))
    other_candidates = [
        item for item in notable_sampler.items if item[0] not in selected
    ]
    for pkt_idx, ev in _evenly_sample(other_candidates, remaining_other_slots):
        selected[pkt_idx] = ev

    return list(selected.values()), flow_packet_refs


def _select_flow_events(
    *,
    analysis_id: str,
    flows: list[FlowRecord],
    findings: list[DetectionFinding],
    flow_packet_refs: dict[
        tuple[str | None, str | None, int | None, int | None, str], list[int]
    ],
    max_events: int,
) -> list[TimelineEvent]:
    """Select <= max_events flows prioritizing detection matches and time coverage."""
    if not flows or max_events <= 0:
        return []

    ordered_flows = sorted(flows, key=lambda f: (f.first_seen, f.last_seen))
    flow_entries: list[tuple[int, FlowRecord, list[str]]] = []
    for idx, flow in enumerate(ordered_flows):
        matching_findings = sorted(
            {
                f.finding_id
                for f in findings
                if (f.src_ip == flow.src_ip and (f.dst_ip is None or f.dst_ip == flow.dst_ip))
                and not (flow.last_seen < f.first_observed or flow.first_seen > f.last_observed)
            }
        )
        flow_entries.append((idx, flow, matching_findings))

    chosen_indices: dict[int, tuple[FlowRecord, list[str]]] = {}
    # Pin earliest and latest flows
    first_idx, first_flow, first_matches = flow_entries[0]
    chosen_indices[first_idx] = (first_flow, first_matches)
    if len(chosen_indices) < max_events:
        last_idx, last_flow, last_matches = flow_entries[-1]
        chosen_indices.setdefault(last_idx, (last_flow, last_matches))

    # Retain detection-linked flows evenly up to remaining capacity
    det_flows = [
        entry for entry in flow_entries if entry[2] and entry[0] not in chosen_indices
    ]
    for idx, flow, matches in _evenly_sample(det_flows, max(0, max_events - len(chosen_indices))):
        chosen_indices[idx] = (flow, matches)

    # Distribute remaining budget chronologically across other flows
    other_flows = [entry for entry in flow_entries if entry[0] not in chosen_indices]
    for idx, flow, matches in _evenly_sample(other_flows, max(0, max_events - len(chosen_indices))):
        chosen_indices[idx] = (flow, matches)

    flow_events: list[TimelineEvent] = []
    for idx in sorted(chosen_indices):
        flow, matching_findings = chosen_indices[idx]
        flow_key = (flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.protocol)
        refs = flow_packet_refs.get(flow_key, [])
        src_label = (
            f"{flow.src_ip or '-'}:{flow.src_port}"
            if flow.src_port is not None
            else (flow.src_ip or "-")
        )
        dst_label = (
            f"{flow.dst_ip or '-'}:{flow.dst_port}"
            if flow.dst_port is not None
            else (flow.dst_ip or "-")
        )
        flow_events.append(
            TimelineEvent(
                event_id=_make_event_id(
                    analysis_id,
                    "flow",
                    f"{idx}:{src_label}->{dst_label}:{flow.protocol}:{flow.first_seen}",
                ),
                analysis_id=analysis_id,
                timestamp=flow.first_seen,
                event_category="flow",
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                protocol=flow.protocol,
                severity=None,
                description=(
                    f"Flow {src_label} -> {dst_label} ({flow.protocol}): "
                    f"{flow.packet_count} packet(s), {flow.total_bytes:,} bytes"
                ),
                related_finding_ids=matching_findings,
                packet_references=refs,
                evidence_source="flow",
            )
        )
    return flow_events


def build_timeline(
    *,
    store: "InvestigationStore",
    analysis_id: str,
    findings: list[DetectionFinding],
    flows: list[FlowRecord],
    config: CorrelationConfig,
) -> list[TimelineEvent]:
    """Construct a memory-bounded chronological timeline from stored evidence."""
    packet_events, flow_packet_refs = _select_packet_events(
        store=store,
        analysis_id=analysis_id,
        findings=findings,
        max_events=config.max_packet_timeline_events,
    )

    flow_events = _select_flow_events(
        analysis_id=analysis_id,
        flows=flows,
        findings=findings,
        flow_packet_refs=flow_packet_refs,
        max_events=config.max_flow_timeline_events,
    )

    finding_events = [
        TimelineEvent(
            event_id=_make_event_id(analysis_id, "detection_finding", finding.finding_id),
            analysis_id=analysis_id,
            timestamp=finding.first_observed,
            event_category=f"detection:{finding.category}",
            src_ip=finding.src_ip,
            dst_ip=finding.dst_ip,
            protocol=None,
            severity=finding.severity,
            description=f"{finding.detection_name}: {finding.evidence_summary}",
            related_finding_ids=[finding.finding_id],
            packet_references=list(finding.packet_references),
            evidence_source="detection_finding",
        )
        for finding in findings
    ]

    events = packet_events + flow_events + finding_events
    events.sort(
        key=lambda ev: (
            ev.timestamp,
            _SOURCE_ORDER[ev.evidence_source],
            ev.event_id,
        )
    )
    return events
