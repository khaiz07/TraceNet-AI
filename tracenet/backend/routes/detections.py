"""FastAPI endpoints for querying threat detection findings and risk summaries."""

from fastapi import APIRouter, Depends, HTTPException, status

from tracenet.config import Settings, get_settings
from tracenet.detection.engine import DetectionEngine
from tracenet.detection.risk import summarize_findings
from tracenet.detection.schemas import (
    DetectionFinding,
    DetectionSummaryResponse,
    DetectionsResponse,
)
from tracenet.storage.database import InvestigationStore

router = APIRouter(prefix="/api/detections", tags=["detections"])


def _ensure_detections_computed(
    analysis_id: str,
    settings: Settings,
) -> list[DetectionFinding]:
    """Verify analysis exists, run detection engine once if needed, and return findings."""
    store = InvestigationStore(settings.database_path)
    if not store.analysis_exists(analysis_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis '{analysis_id}' was not found.",
        )

    if not store.has_detection_run(analysis_id):
        engine = DetectionEngine(thresholds=settings.detection_thresholds)
        computed = engine.analyze(store, analysis_id)
        store.save_findings(analysis_id, computed)

    return store.get_findings(analysis_id)


@router.get(
    "/{analysis_id}",
    response_model=DetectionsResponse,
    summary="Retrieve threat detection findings for an analyzed PCAP",
)
def get_detections(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> DetectionsResponse:
    """Return all traceable threat findings for the given analysis_id."""
    findings = _ensure_detections_computed(analysis_id, settings)
    return DetectionsResponse(
        analysis_id=analysis_id,
        total_findings=len(findings),
        findings=findings,
    )


@router.get(
    "/{analysis_id}/summary",
    response_model=DetectionSummaryResponse,
    summary="Retrieve risk assessment summary for an analyzed PCAP",
)
def get_detections_summary(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> DetectionSummaryResponse:
    """Return severity breakdown, category counts, and explainable risk score."""
    findings = _ensure_detections_computed(analysis_id, settings)
    return summarize_findings(analysis_id, findings)
