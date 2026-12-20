"""Lightweight HTTPX client helpers connecting the Streamlit UI to FastAPI."""

from typing import Any, Literal

import httpx


def _format_http_error(response: httpx.Response, prefix: str) -> str:
    """Extract safe JSON error detail without raising on non-JSON responses."""
    try:
        payload = response.json()
        detail = payload.get("detail", response.text) if isinstance(payload, dict) else response.text
    except ValueError:
        detail = response.text
    return f"{prefix} ({response.status_code}): {detail}"


def _request_json(
    method: str,
    api_base_url: str,
    path: str,
    *,
    error_prefix: str,
    timeout: float = 15.0,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    files: dict[str, Any] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Execute a backend JSON request and return (ok, payload_or_error)."""
    url = f"{api_base_url.rstrip('/')}{path}"
    try:
        with httpx.Client(timeout=timeout, transport=transport) as client:
            response = client.request(
                method,
                url,
                params=params,
                json=json_body,
                files=files,
            )
        if response.is_success:
            return True, response.json()
        return False, _format_http_error(response, error_prefix)
    except (httpx.HTTPError, ValueError) as exc:
        return False, f"Request failed ({url}): {exc}"


def fetch_backend_health(
    api_base_url: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Query GET /health."""
    return _request_json(
        "GET",
        api_base_url,
        "/health",
        error_prefix="Health check failed",
        timeout=3.0,
        transport=transport,
    )


def upload_pcap_file(
    api_base_url: str,
    filename: str,
    content: bytes,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Upload a PCAP/PCAPNG file to POST /api/pcap/upload."""
    return _request_json(
        "POST",
        api_base_url,
        "/api/pcap/upload",
        error_prefix="Upload failed",
        timeout=60.0,
        files={"file": (filename, content, "application/octet-stream")},
        transport=transport,
    )


def fetch_pcap_summary(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/pcap/{analysis_id}/summary."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/pcap/{analysis_id}/summary",
        error_prefix="Failed to load summary",
        transport=transport,
    )


def fetch_pcap_packets(
    api_base_url: str,
    analysis_id: str,
    limit: int = 100,
    offset: int = 0,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch paginated GET /api/pcap/{analysis_id}/packets."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/pcap/{analysis_id}/packets",
        error_prefix="Failed to load packets",
        params={"limit": limit, "offset": offset},
        transport=transport,
    )


def fetch_detections(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/detections/{analysis_id}."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/detections/{analysis_id}",
        error_prefix="Failed to load detections",
        transport=transport,
    )


def fetch_detection_summary(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/detections/{analysis_id}/summary."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/detections/{analysis_id}/summary",
        error_prefix="Failed to load detection summary",
        transport=transport,
    )


def fetch_investigation_timeline(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/investigations/{analysis_id}/timeline."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/investigations/{analysis_id}/timeline",
        error_prefix="Failed to load investigation timeline",
        transport=transport,
    )


def fetch_investigation_reconstruction(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/investigations/{analysis_id}/reconstruction."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/investigations/{analysis_id}/reconstruction",
        error_prefix="Failed to load attack reconstruction",
        transport=transport,
    )


def explain_finding(
    api_base_url: str,
    analysis_id: str,
    finding_id: str | None = None,
    *,
    include_packet_context: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Invoke POST /api/ai/{analysis_id}/explain."""
    return _request_json(
        "POST",
        api_base_url,
        f"/api/ai/{analysis_id}/explain",
        error_prefix="Failed to explain finding",
        timeout=90.0,
        json_body={
            "finding_id": finding_id,
            "include_packet_context": include_packet_context,
        },
        transport=transport,
    )


def ask_investigation_question(
    api_base_url: str,
    analysis_id: str,
    question: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Invoke POST /api/ai/{analysis_id}/ask."""
    return _request_json(
        "POST",
        api_base_url,
        f"/api/ai/{analysis_id}/ask",
        error_prefix="AI question failed",
        timeout=45.0,
        json_body={"question": question},
        transport=transport,
    )


def fetch_ai_progression(
    api_base_url: str,
    analysis_id: str,
    *,
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/ai/{analysis_id}/progression."""
    return _request_json(
        "GET",
        api_base_url,
        f"/api/ai/{analysis_id}/progression",
        error_prefix="Failed to load AI progression analysis",
        timeout=45.0,
        transport=transport,
    )


def fetch_ai_report(
    api_base_url: str,
    analysis_id: str,
    *,
    report_format: Literal["json", "markdown"] = "json",
    transport: httpx.BaseTransport | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Fetch GET /api/ai/{analysis_id}/report in JSON or Markdown format."""
    if report_format == "json":
        return _request_json(
            "GET",
            api_base_url,
            f"/api/ai/{analysis_id}/report",
            error_prefix="Failed to generate report",
            timeout=45.0,
            params={"format": "json"},
            transport=transport,
        )

    url = f"{api_base_url.rstrip('/')}/api/ai/{analysis_id}/report"
    try:
        with httpx.Client(timeout=45.0, transport=transport) as client:
            response = client.get(url, params={"format": "markdown"})
        if response.is_success:
            return True, response.text
        return False, _format_http_error(response, "Failed to generate Markdown report")
    except httpx.HTTPError as exc:
        return False, f"Request failed ({url}): {exc}"
