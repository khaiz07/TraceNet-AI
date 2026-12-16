"""Orchestrator for building timelines, correlations, stages, and narratives."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.config import CorrelationConfig
from tracenet.investigation.correlator import correlate_findings
from tracenet.investigation.narrative import build_narrative
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationNarrative,
    InvestigationStage,
    TimelineEvent,
)
from tracenet.investigation.stages import classify_attack_stages
from tracenet.investigation.timeline import build_timeline
from tracenet.pcap.schemas import PcapSummaryResponse

if TYPE_CHECKING:
    from tracenet.storage.database import InvestigationStore


@dataclass
class InvestigationResult:
    """Complete Phase 4 reconstruction output for an analysis_id."""

    timeline: list[TimelineEvent]
    correlations: list[AttackCorrelation]
    stages: list[InvestigationStage]
    narrative: InvestigationNarrative


class InvestigationEngine:
    """Reconstructs chronological investigation context from SQLite evidence."""

    def __init__(self, config: CorrelationConfig | None = None) -> None:
        self.config = config or CorrelationConfig()

    def reconstruct(
        self,
        *,
        store: "InvestigationStore",
        analysis_id: str,
        pcap_summary: PcapSummaryResponse,
        findings: list[DetectionFinding],
    ) -> InvestigationResult:
        """Build timeline, correlations, cautious stages, and narrative."""
        timeline = build_timeline(
            store=store,
            analysis_id=analysis_id,
            findings=findings,
            flows=pcap_summary.flows,
            config=self.config,
        )
        correlations = correlate_findings(
            analysis_id=analysis_id,
            findings=findings,
            config=self.config,
        )
        stages = classify_attack_stages(
            analysis_id=analysis_id,
            findings=findings,
            correlations=correlations,
        )
        narrative = build_narrative(
            pcap_summary=pcap_summary,
            findings=findings,
            timeline=timeline,
            correlations=correlations,
            stages=stages,
        )
        return InvestigationResult(
            timeline=timeline,
            correlations=correlations,
            stages=stages,
            narrative=narrative,
        )
