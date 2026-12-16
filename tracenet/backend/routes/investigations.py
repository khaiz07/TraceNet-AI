"""FastAPI endpoints for investigation timelines, correlations, and reconstructions."""

from fastapi import APIRouter, Depends, HTTPException, status

from tracenet.config import Settings, get_settings
from tracenet.detection.engine import DetectionEngine
from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.engine import InvestigationEngine
from tracenet.investigation.narrative import build_narrative
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationCorrelationsResponse,
    InvestigationNarrative,
    InvestigationReconstructionResponse,
    InvestigationStage,
    InvestigationSummaryResponse,
    InvestigationTimelineResponse,
    TimelineEvent,
)
from tracenet.pcap.schemas import PcapSummaryResponse
from tracenet.storage.database import InvestigationStore

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _ensure_investigation_computed(
    analysis_id: str,
    settings: Settings,
) -> tuple[
    PcapSummaryResponse,
    list[DetectionFinding],
    list[TimelineEvent],
    list[AttackCorrelation],
    list[InvestigationStage],
    InvestigationNarrative,
]:
    """Verify analysis exists, compute detections/reconstruction if needed, and load state."""
    store = InvestigationStore(settings.database_path)
    pcap_summary = store.get_summary(analysis_id)
    if pcap_summary is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis '{analysis_id}' was not found.",
        )

    if not store.has_detection_run(analysis_id):
        computed_findings = DetectionEngine(settings.detection_thresholds).analyze(
            store, analysis_id
        )
        store.save_findings(analysis_id, computed_findings)

    findings = store.get_findings(analysis_id)

    if not store.has_investigation_run(analysis_id):
        result = InvestigationEngine(settings.correlation_config).reconstruct(
            store=store,
            analysis_id=analysis_id,
            pcap_summary=pcap_summary,
            findings=findings,
        )
        store.save_investigation(
            analysis_id=analysis_id,
            events=result.timeline,
            correlations=result.correlations,
            stages=result.stages,
        )

    timeline = store.get_timeline(analysis_id)
    correlations = store.get_correlations(analysis_id)
    stages = store.get_stages(analysis_id)
    narrative = build_narrative(
        pcap_summary=pcap_summary,
        findings=findings,
        timeline=timeline,
        correlations=correlations,
        stages=stages,
    )
    return pcap_summary, findings, timeline, correlations, stages, narrative


@router.get(
    "/{analysis_id}/timeline",
    response_model=InvestigationTimelineResponse,
    summary="Retrieve chronological investigation timeline",
)
def get_investigation_timeline(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> InvestigationTimelineResponse:
    """Return chronological timeline events for an analyzed PCAP."""
    _, _, timeline, _, _, _ = _ensure_investigation_computed(analysis_id, settings)
    return InvestigationTimelineResponse(
        analysis_id=analysis_id,
        total_events=len(timeline),
        events=timeline,
    )


@router.get(
    "/{analysis_id}/correlations",
    response_model=InvestigationCorrelationsResponse,
    summary="Retrieve correlated attack finding sequences",
)
def get_investigation_correlations(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> InvestigationCorrelationsResponse:
    """Return evidence-backed relationships connecting suspicious findings."""
    _, _, _, correlations, _, _ = _ensure_investigation_computed(analysis_id, settings)
    return InvestigationCorrelationsResponse(
        analysis_id=analysis_id,
        total_correlations=len(correlations),
        correlations=correlations,
    )


@router.get(
    "/{analysis_id}/reconstruction",
    response_model=InvestigationReconstructionResponse,
    summary="Retrieve full attack reconstruction (stages, correlations, highlights, narrative)",
)
def get_investigation_reconstruction(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> InvestigationReconstructionResponse:
    """Return reconstructed stages, correlations, timeline highlights, and narrative."""
    _, _, timeline, correlations, stages, narrative = _ensure_investigation_computed(
        analysis_id, settings
    )
    highlights = [
        ev
        for ev in timeline
        if ev.evidence_source == "detection_finding" or ev.related_finding_ids
    ][:30]
    return InvestigationReconstructionResponse(
        analysis_id=analysis_id,
        timeline_event_count=len(timeline),
        correlation_count=len(correlations),
        stage_count=len(stages),
        stages=stages,
        correlations=correlations,
        timeline_highlights=highlights,
        narrative=narrative,
    )


@router.get(
    "/{analysis_id}/summary",
    response_model=InvestigationSummaryResponse,
    summary="Retrieve deterministic investigation summary and analyst guidance",
)
def get_investigation_summary(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> InvestigationSummaryResponse:
    """Return structured narrative distinguishing facts, detections, and interpretations."""
    _, _, _, _, stages, narrative = _ensure_investigation_computed(
        analysis_id, settings
    )
    return InvestigationSummaryResponse(
        analysis_id=analysis_id,
        overview=narrative.overview,
        observed_facts=narrative.observed_facts,
        detection_conclusions=narrative.detection_conclusions,
        possible_interpretations=narrative.possible_interpretations,
        potential_stages=stages,
        important_source_ips=narrative.important_source_ips,
        important_destination_ips=narrative.important_destination_ips,
        evidence_references=narrative.evidence_references,
        uncertainties_and_limitations=narrative.uncertainties_and_limitations,
        recommended_steps=narrative.recommended_steps,
    )
