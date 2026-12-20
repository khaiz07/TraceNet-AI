"""Memory-conscious builder assembling bounded EvidenceBundle contexts from SQLite."""

from tracenet.ai.config import AIConfig
from tracenet.ai.grounding import (
    _collect_known_ips,
    fit_evidence_bundle_to_budget,
    sanitize_evidence_bundle,
)
from tracenet.ai.schemas import EvidenceBundle
from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.schemas import TimelineEvent
from tracenet.storage.database import InvestigationStore

_MAX_FLOWS_IN_CONTEXT = 20
_MAX_TIMELINE_HIGHLIGHTS = 30


class AnalysisNotFoundError(LookupError):
    """Raised when the requested analysis_id does not exist in SQLite."""


class FindingNotFoundError(LookupError):
    """Raised when a requested finding_id does not belong to the analysis."""


def _select_targeted_indices(
    findings: list[DetectionFinding],
    timeline: list[TimelineEvent],
    *,
    target_finding: DetectionFinding | None,
    max_packets: int,
) -> list[int]:
    """Select <= max_packets unique packet indices prioritizing finding evidence."""
    if max_packets <= 0:
        return []

    ordered_candidates: list[int] = []
    seen: set[int] = set()

    def _add_evenly(refs: list[int], budget: int) -> None:
        if not refs or budget <= 0:
            return
        unique_refs = sorted(
            {
                idx
                for idx in refs
                if isinstance(idx, int) and not isinstance(idx, bool) and idx >= 1
            }
        )
        if len(unique_refs) <= budget:
            chosen = unique_refs
        elif budget == 1:
            chosen = [unique_refs[0]]
        else:
            step = (len(unique_refs) - 1) / (budget - 1)
            chosen = [unique_refs[round(i * step)] for i in range(budget)]
        for idx in chosen:
            if idx not in seen and len(ordered_candidates) < max_packets:
                seen.add(idx)
                ordered_candidates.append(idx)

    if target_finding is not None:
        _add_evenly(target_finding.packet_references, max_packets)
    else:
        if findings:
            per_finding_budget = max(2, max_packets // len(findings))
            for finding in findings:
                if len(ordered_candidates) >= max_packets:
                    break
                _add_evenly(
                    finding.packet_references,
                    min(per_finding_budget, max_packets - len(ordered_candidates)),
                )
            # Fill remaining slots if any finding had fewer than per_finding_budget
            if len(ordered_candidates) < max_packets:
                all_finding_refs = [
                    ref for f in findings for ref in f.packet_references
                ]
                _add_evenly(all_finding_refs, max_packets - len(ordered_candidates))

    if len(ordered_candidates) < max_packets:
        timeline_refs = [
            ref
            for ev in timeline
            if ev.evidence_source == "packet"
            for ref in ev.packet_references
        ]
        _add_evenly(timeline_refs, max_packets - len(ordered_candidates))

    if len(ordered_candidates) < max_packets:
        flow_events = [
            ev
            for ev in timeline
            if ev.evidence_source == "flow" and ev.packet_references
        ]
        # First include the first referenced packet from each flow highlight
        for ev in flow_events:
            if len(ordered_candidates) >= max_packets:
                break
            first_ref = ev.packet_references[0]
            if first_ref not in seen:
                seen.add(first_ref)
                ordered_candidates.append(first_ref)

        # Use any remaining capacity for additional flow packet references
        if len(ordered_candidates) < max_packets:
            remaining_flow_refs = [
                ref
                for ev in flow_events
                for ref in ev.packet_references[1:]
            ]
            _add_evenly(remaining_flow_refs, max_packets - len(ordered_candidates))

    return sorted(ordered_candidates)


class EvidenceContextBuilder:
    """Assembles bounded, sanitized investigation context without full-table packet scans."""

    def __init__(self, store: InvestigationStore, config: AIConfig) -> None:
        self.store = store
        self.config = config

    def build(
        self,
        analysis_id: str,
        *,
        target_finding_id: str | None = None,
        include_packets: bool = True,
    ) -> EvidenceBundle:
        """Load stored metadata, targeted packets, and sanitize untrusted fields."""
        pcap_summary = self.store.get_summary(analysis_id)
        if pcap_summary is None:
            raise AnalysisNotFoundError(f"Analysis '{analysis_id}' was not found.")

        findings = self.store.get_findings(analysis_id)
        target_finding: DetectionFinding | None = None
        if target_finding_id is not None:
            target_finding = next(
                (f for f in findings if f.finding_id == target_finding_id),
                None,
            )
            if target_finding is None:
                raise FindingNotFoundError(
                    f"Finding '{target_finding_id}' was not found for analysis '{analysis_id}'."
                )

        correlations = self.store.get_correlations(analysis_id)
        stages = self.store.get_stages(analysis_id)
        timeline = self.store.get_timeline(analysis_id)

        highlights = [
            ev
            for ev in timeline
            if ev.evidence_source == "detection_finding" or ev.related_finding_ids
        ][:_MAX_TIMELINE_HIGHLIGHTS]
        if not highlights:
            highlights = timeline[:_MAX_TIMELINE_HIGHLIGHTS]

        targeted_packets = []
        if include_packets:
            indices = _select_targeted_indices(
                findings,
                highlights,
                target_finding=target_finding,
                max_packets=self.config.max_evidence_packets,
            )
            if indices:
                targeted_packets = self.store.get_packets_by_indices(
                    analysis_id, indices
                )

        bundle = EvidenceBundle(
            analysis_id=analysis_id,
            filename=pcap_summary.filename,
            file_size_bytes=pcap_summary.file_size_bytes,
            capture_start=pcap_summary.capture_start,
            capture_end=pcap_summary.capture_end,
            summary=pcap_summary.summary,
            top_flows=pcap_summary.flows[:_MAX_FLOWS_IN_CONTEXT],
            findings=findings,
            correlations=correlations,
            stages=stages,
            timeline_highlights=highlights,
            targeted_packets=targeted_packets,
            retrieved_packet_indices=sorted(p.packet_index for p in targeted_packets),
        )
        sanitized = sanitize_evidence_bundle(bundle)
        return sanitized.model_copy(
            update={"known_ips": sorted(_collect_known_ips(sanitized))}
        )

    def build_prompt_context(
        self,
        analysis_id: str,
        *,
        target_finding_id: str | None = None,
        include_packets: bool = True,
    ) -> tuple[EvidenceBundle, str]:
        """Build a sanitized EvidenceBundle and its budget-enforced prompt string."""
        bundle = self.build(
            analysis_id,
            target_finding_id=target_finding_id,
            include_packets=include_packets,
        )
        fitted_bundle, rendered = fit_evidence_bundle_to_budget(
            bundle,
            max_tokens_budget=self.config.max_context_tokens_budget,
        )
        return fitted_bundle, rendered
