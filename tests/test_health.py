"""Tests for the FastAPI health-check endpoint."""

from datetime import datetime

from fastapi.testclient import TestClient

from tracenet import APP_NAME, __version__
from tracenet.backend.main import create_app


def test_health_check_returns_ok_status() -> None:
    """GET /health returns HTTP 200 with expected service metadata."""
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == APP_NAME
    assert payload["version"] == __version__
    assert isinstance(payload["environment"], str) and payload["environment"]
    parsed_timestamp = datetime.fromisoformat(payload["timestamp"])
    assert parsed_timestamp.tzinfo is not None


def test_health_route_registered_on_app() -> None:
    """The application registers the /health GET route."""
    app = create_app()
    assert app.url_path_for("health_check") == "/health"
    assert "get" in app.openapi()["paths"]["/health"]
