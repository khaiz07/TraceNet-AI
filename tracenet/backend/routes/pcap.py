"""FastAPI endpoints for uploading PCAP/PCAPNG captures and reading results."""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status

from tracenet.config import Settings, get_settings
from tracenet.detection.engine import DetectionEngine
from tracenet.pcap.processor import (
    CaptureTooLargeError,
    InvalidCaptureError,
    analyze_capture_file,
    save_stream_to_upload_dir,
)
from tracenet.pcap.schemas import (
    PcapPacketsResponse,
    PcapSummaryResponse,
    PcapUploadResponse,
)
from tracenet.storage.database import InvestigationStore

router = APIRouter(prefix="/api/pcap", tags=["pcap"])


def _get_store(settings: Settings) -> InvestigationStore:
    return InvestigationStore(settings.database_path)


@router.post(
    "/upload",
    response_model=PcapUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and analyze a PCAP or PCAPNG file",
)
def upload_pcap(
    file: UploadFile = File(...),
    settings: Settings = Depends(get_settings),
) -> PcapUploadResponse:
    """Validate, store inside project data dir, parse, and persist a capture file."""
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A capture filename must be provided.",
        )

    safe_original_name = Path(file.filename).name
    analysis_id = uuid4().hex

    try:
        saved_path, file_size = save_stream_to_upload_dir(
            stream=file.file,
            filename=safe_original_name,
            analysis_id=analysis_id,
            upload_dir=settings.upload_dir,
            max_size_bytes=settings.max_upload_size_bytes,
        )
    except CaptureTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except InvalidCaptureError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    finally:
        file.file.close()

    try:
        packets, summary, flows = analyze_capture_file(saved_path)
    except InvalidCaptureError as exc:
        saved_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    created_at = datetime.now(timezone.utc).isoformat()
    try:
        store = _get_store(settings)
        store.save_analysis(
            analysis_id=analysis_id,
            filename=safe_original_name,
            stored_path=saved_path,
            file_size_bytes=file_size,
            created_at=created_at,
            packets=packets,
            summary=summary,
            flows=flows,
        )
        findings = DetectionEngine(thresholds=settings.detection_thresholds).analyze(
            store, analysis_id
        )
        store.save_findings(analysis_id, findings)
    except Exception:
        saved_path.unlink(missing_ok=True)
        raise

    return PcapUploadResponse(
        analysis_id=analysis_id,
        filename=safe_original_name,
        file_size_bytes=file_size,
        created_at=created_at,
        summary=summary,
        flow_count=len(flows),
    )


@router.get(
    "/{analysis_id}/summary",
    response_model=PcapSummaryResponse,
    summary="Retrieve traffic summary and flows for an analyzed capture",
)
def get_pcap_summary(
    analysis_id: str,
    settings: Settings = Depends(get_settings),
) -> PcapSummaryResponse:
    """Return traffic summary and communication flows for the given analysis_id."""
    store = _get_store(settings)
    summary_response = store.get_summary(analysis_id)
    if summary_response is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis '{analysis_id}' was not found.",
        )
    return summary_response


@router.get(
    "/{analysis_id}/packets",
    response_model=PcapPacketsResponse,
    summary="Retrieve extracted packet records for an analyzed capture",
)
def get_pcap_packets(
    analysis_id: str,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
) -> PcapPacketsResponse:
    """Return paginated extracted packet records for the given analysis_id."""
    store = _get_store(settings)
    packets_response = store.get_packets(analysis_id, limit=limit, offset=offset)
    if packets_response is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis '{analysis_id}' was not found.",
        )
    return packets_response
