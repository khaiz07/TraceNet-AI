"""FastAPI endpoints for AI-assisted network traffic investigation."""

from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
import httpx

from tracenet.ai.assistant import AIInvestigationService
from tracenet.ai.context import AnalysisNotFoundError, FindingNotFoundError
from tracenet.ai.providers import AIConfigurationError, ExternalProviderBlockedError
from tracenet.ai.schemas import (
    AttackProgressionResponse,
    FindingExplanationRequest,
    FindingExplanationResponse,
    InvestigationQuestionRequest,
    InvestigationQuestionResponse,
    InvestigationReportResponse,
)
from tracenet.backend.routes.investigations import _ensure_investigation_computed
from tracenet.config import Settings, get_settings
from tracenet.storage.database import InvestigationStore

router = APIRouter(prefix="/api/ai", tags=["ai"])


def get_ai_transport() -> httpx.BaseTransport | None:
    """Dependency hook allowing tests to inject an httpx.MockTransport."""
    return None


def _build_ai_service(
    analysis_id: str,
    settings: Settings,
    transport: httpx.BaseTransport | None,
) -> tuple[InvestigationStore, AIInvestigationService]:
    """Ensure investigation state exists and initialize AIInvestigationService safely."""
    _ensure_investigation_computed(analysis_id, settings)
    store = InvestigationStore(settings.database_path)
    try:
        service = AIInvestigationService(
            store,
            settings.ai_config,
            transport=transport,
        )
    except ExternalProviderBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except AIConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return store, service


@router.post(
    "/{analysis_id}/explain",
    response_model=FindingExplanationResponse,
    summary="Generate an evidence-grounded explanation of detected threats",
)
def explain_ai_findings(
    analysis_id: str,
    request: FindingExplanationRequest = Body(default_factory=FindingExplanationRequest),
    settings: Settings = Depends(get_settings),
    transport: httpx.BaseTransport | None = Depends(get_ai_transport),
) -> FindingExplanationResponse:
    """Explain all findings or a specific finding_id and persist the interaction."""
    store, service = _build_ai_service(analysis_id, settings, transport)
    try:
        response = service.explain_findings(
            analysis_id,
            finding_id=request.finding_id,
            include_packet_context=request.include_packet_context,
        )
    except (AnalysisNotFoundError, FindingNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    store.save_ai_interaction(
        interaction_id=f"int_{uuid4().hex[:16]}",
        analysis_id=analysis_id,
        interaction_type="explain",
        prompt_input=request.finding_id or "all_findings",
        response_text=response.explanation,
        cited_finding_ids=response.cited_finding_ids,
        packet_references=response.packet_references,
        grounding_warnings=response.grounding_warnings,
        provider_used=response.provider_used,
        model_used=response.model_used,
        is_fallback=response.is_fallback,
    )
    return response


@router.post(
    "/{analysis_id}/ask",
    response_model=InvestigationQuestionResponse,
    summary="Ask a natural-language question about a PCAP investigation",
)
def ask_ai_question(
    analysis_id: str,
    request: InvestigationQuestionRequest,
    settings: Settings = Depends(get_settings),
    transport: httpx.BaseTransport | None = Depends(get_ai_transport),
) -> InvestigationQuestionResponse:
    """Answer an analyst question using stored evidence and persist the interaction."""
    store, service = _build_ai_service(analysis_id, settings, transport)
    try:
        response = service.answer_question(analysis_id, question=request.question)
    except AnalysisNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    store.save_ai_interaction(
        interaction_id=f"int_{uuid4().hex[:16]}",
        analysis_id=analysis_id,
        interaction_type="ask",
        prompt_input=request.question,
        response_text=response.answer,
        cited_finding_ids=response.cited_finding_ids,
        packet_references=response.packet_references,
        grounding_warnings=response.grounding_warnings,
        provider_used=response.provider_used,
        model_used=response.model_used,
        is_fallback=response.is_fallback,
    )
    return response


@router.get(
    "/{analysis_id}/progression",
    response_model=AttackProgressionResponse,
    summary="Analyze cautious attack progression with explicit uncertainty",
)
def get_ai_progression(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
    transport: httpx.BaseTransport | None = Depends(get_ai_transport),
) -> AttackProgressionResponse:
    """Return AI-assisted attack progression analysis grounded in Phase 4 reconstruction."""
    _, service = _build_ai_service(analysis_id, settings, transport)
    try:
        return service.analyze_progression(analysis_id)
    except AnalysisNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.get(
    "/{analysis_id}/report",
    response_model=InvestigationReportResponse,
    responses={200: {"content": {"text/markdown": {}, "application/json": {}}}},
    summary="Generate or retrieve cached investigation report (JSON or Markdown)",
)
def get_ai_report(
    analysis_id: str,
    format: Literal["json", "markdown"] = Query(default="json"),
    settings: Settings = Depends(get_settings),
    transport: httpx.BaseTransport | None = Depends(get_ai_transport),
) -> InvestigationReportResponse | Response:
    """Return a structured JSON or Markdown investigation report, caching idempotently."""
    store, service = _build_ai_service(analysis_id, settings, transport)

    expected_provider = (
        "deterministic_fallback"
        if settings.ai_config.provider == "none"
        else settings.ai_config.provider
    )
    expected_model = (
        "deterministic"
        if settings.ai_config.provider == "none"
        else settings.ai_config.model
    )

    cached = store.get_ai_report(analysis_id, format)
    sibling_format: Literal["json", "markdown"] = "markdown" if format == "json" else "json"
    if (
        cached is not None
        and cached.provider_used == expected_provider
        and cached.model_used == expected_model
    ):
        report = cached
    else:
        sibling = store.get_ai_report(analysis_id, sibling_format)
        if (
            sibling is not None
            and sibling.provider_used == expected_provider
            and sibling.model_used == expected_model
        ):
            report = sibling.model_copy(update={"report_format": format})
            store.save_ai_report(report_id=f"rpt_{uuid4().hex[:16]}", report=report)
        else:
            try:
                report = service.generate_report(analysis_id, report_format=format)
            except AnalysisNotFoundError as exc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=str(exc),
                ) from exc
            store.save_ai_report(report_id=f"rpt_{uuid4().hex[:16]}", report=report)

    if format == "markdown":
        return Response(
            content=report.markdown_content,
            media_type="text/markdown; charset=utf-8",
        )
    return report
