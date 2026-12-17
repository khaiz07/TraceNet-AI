"""API integration tests for Phase 5 Stage 5.4 (/api/ai/* endpoints & SQLite)."""

from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr
import pytest
from scapy.all import Ether, IP, Raw, TCP, wrpcap  # type: ignore[import-untyped]

from tracenet.ai.config import AIConfig
from tracenet.backend.main import create_app
from tracenet.backend.routes.ai import get_ai_transport
from tracenet.config import Settings, get_settings
from tracenet.storage.database import InvestigationStore


def _ip_pkt(src: str, dst: str):
    return Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(src=src, dst=dst)


def _upload_sample_attack(client: TestClient, tmp_path: Path, name: str = "api_attack.pcap") -> str:
    packets = []
    for i, port in enumerate(range(20, 32)):
        syn = _ip_pkt("10.0.0.50", "10.0.0.10") / TCP(sport=40000 + i, dport=port, flags="S")
        syn.time = 1700060000.0 + i * 0.2
        packets.append(syn)
    sqli = (
        _ip_pkt("10.0.0.50", "10.0.0.10")
        / TCP(sport=41000, dport=80, flags="PA")
        / Raw(b"GET /items?id=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: app.local\r\n\r\n")
    )
    sqli.time = 1700060010.0
    packets.append(sqli)

    pcap_path = tmp_path / name
    wrpcap(str(pcap_path), packets)
    resp = client.post(
        "/api/pcap/upload",
        files={"file": (name, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert resp.status_code == 201
    return resp.json()["analysis_id"]


@pytest.fixture()
def ai_api_client(tmp_path: Path) -> tuple[TestClient, Settings]:
    """Provide an isolated FastAPI TestClient using default offline AI config."""
    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "test_ai_api.db",
        upload_dir=tmp_path / "data" / "uploads",
        max_upload_size_bytes=5 * 1024 * 1024,
        ai_config=AIConfig(provider="none", allow_external_llm=False),
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app), test_settings


def test_ai_endpoints_explain_ask_progression_and_reports(
    ai_api_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Verify all four /api/ai/* endpoints, persistence, formats, and Phase 1-4 compat."""
    client, settings = ai_api_client
    analysis_id = _upload_sample_attack(client, tmp_path)

    # Confirm existing Phase 1-4 routes still work
    assert client.get("/health").status_code == 200
    assert client.get(f"/api/pcap/{analysis_id}/summary").status_code == 200
    det_resp = client.get(f"/api/detections/{analysis_id}")
    assert det_resp.status_code == 200
    finding_id = det_resp.json()["findings"][0]["finding_id"]
    assert client.get(f"/api/investigations/{analysis_id}/reconstruction").status_code == 200

    # 1. Explain all findings and specific finding_id
    explain_all = client.post(f"/api/ai/{analysis_id}/explain", json={})
    assert explain_all.status_code == 200
    assert explain_all.json()["is_fallback"] is True
    assert len(explain_all.json()["cited_finding_ids"]) >= 2

    explain_one = client.post(
        f"/api/ai/{analysis_id}/explain",
        json={"finding_id": finding_id, "include_packet_context": True},
    )
    assert explain_one.status_code == 200
    assert explain_one.json()["finding_id"] == finding_id
    assert explain_one.json()["cited_finding_ids"] == [finding_id]

    # 2. Natural-language Q&A
    ask_resp = client.post(
        f"/api/ai/{analysis_id}/ask",
        json={"question": "Why was 10.0.0.50 flagged?"},
    )
    assert ask_resp.status_code == 200
    ask_data = ask_resp.json()
    assert "10.0.0.50" in ask_data["answer"]
    assert len(ask_data["cited_finding_ids"]) >= 1
    assert len(ask_data["uncertainties"]) >= 2

    # 3. Progression endpoint
    prog_resp = client.get(f"/api/ai/{analysis_id}/progression")
    assert prog_resp.status_code == 200
    prog_data = prog_resp.json()
    assert prog_data["correlations_count"] >= 1
    assert all(s["classification_status"] != "Confirmed" for s in prog_data["observed_stages"])

    # 4. Report endpoints (JSON and Markdown)
    rep_json = client.get(f"/api/ai/{analysis_id}/report?format=json")
    assert rep_json.status_code == 200
    assert rep_json.headers["content-type"].startswith("application/json")
    rep_payload = rep_json.json()
    assert rep_payload["report_format"] == "json"
    assert len(rep_payload["evidence_references"]) >= 2

    rep_md = client.get(f"/api/ai/{analysis_id}/report?format=markdown")
    assert rep_md.status_code == 200
    assert "text/markdown" in rep_md.headers["content-type"]
    assert "# TraceNet AI Investigation Report" in rep_md.text
    assert "## Executive Overview" in rep_md.text
    assert "## Uncertainties and Limitations" in rep_md.text

    # 5. Verify SQLite interaction persistence
    store = InvestigationStore(settings.database_path)
    interactions = store.get_ai_interactions(analysis_id)
    assert len(interactions) == 3  # 2 explain + 1 ask
    assert [row["interaction_type"] for row in interactions] == ["explain", "explain", "ask"]


def test_ai_endpoints_404_and_422_validation(
    ai_api_client: tuple[TestClient, Settings],
    tmp_path: Path,
) -> None:
    """Unknown IDs return 404; empty, whitespace, and oversized questions return 422."""
    client, _ = ai_api_client

    # Unknown analysis_id -> 404 on all 4 endpoints
    assert client.post("/api/ai/missing_analysis/explain", json={}).status_code == 404
    assert client.post("/api/ai/missing_analysis/ask", json={"question": "Any threats?"}).status_code == 404
    assert client.get("/api/ai/missing_analysis/progression").status_code == 404
    assert client.get("/api/ai/missing_analysis/report").status_code == 404

    analysis_id = _upload_sample_attack(client, tmp_path, "val_test.pcap")

    # Unknown finding_id -> 404
    bad_finding = client.post(
        f"/api/ai/{analysis_id}/explain",
        json={"finding_id": "fnd_nonexistent0000"},
    )
    assert bad_finding.status_code == 404

    # Empty, whitespace-only, short, and oversized questions -> 422
    for invalid_q in ("", "   ", "hi", "x" * 1001):
        bad_ask = client.post(
            f"/api/ai/{analysis_id}/ask",
            json={"question": invalid_q},
        )
        assert bad_ask.status_code == 422


def test_report_caching_deduplication_and_no_secret_leakage(tmp_path: Path) -> None:
    """Verify report caching calls LLM once, avoids SQLite duplicates, and never leaks secrets."""
    secret_key = "sk-stage54-super-secret-api-key"
    llm_calls = 0

    def mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        del request
        llm_calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Grounded report summary referencing 10.0.0.50 -> 10.0.0.10.",
                        }
                    }
                ]
            },
        )

    app = create_app()
    test_settings = Settings(
        database_path=tmp_path / "data" / "cache_test.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(
            provider="openai_compatible",
            model="gpt-4o-mini",
            api_key=SecretStr(secret_key),
            allow_external_llm=True,
        ),
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(mock_handler)
    client = TestClient(app)

    analysis_id = _upload_sample_attack(client, tmp_path, "cached_rep.pcap")

    # First JSON report invokes mocked LLM once and caches it
    r1 = client.get(f"/api/ai/{analysis_id}/report?format=json")
    assert r1.status_code == 200
    assert r1.json()["is_fallback"] is False
    assert r1.json()["provider_used"] == "openai_compatible"
    assert llm_calls == 1

    # Second JSON report hits SQLite cache without calling LLM again
    r2 = client.get(f"/api/ai/{analysis_id}/report?format=json")
    assert r2.status_code == 200
    assert r2.json() == r1.json()
    assert llm_calls == 1

    # Also invoke ask endpoint to populate ai_interactions
    ask_resp = client.post(
        f"/api/ai/{analysis_id}/ask",
        json={"question": "Summarize 10.0.0.50 activity"},
    )
    assert ask_resp.status_code == 200
    assert secret_key not in ask_resp.text
    assert secret_key not in r1.text

    # Inspect raw SQLite DB directly: 1 cached JSON report row & zero secret keys anywhere
    with sqlite3.connect(test_settings.database_path) as conn:
        report_count = conn.execute(
            "SELECT COUNT(*) FROM ai_reports WHERE analysis_id = ? AND report_format = 'json'",
            (analysis_id,),
        ).fetchone()[0]
        assert report_count == 1

        all_ai_rows = conn.execute(
            "SELECT response_text, prompt_input, provider_used FROM ai_interactions"
        ).fetchall() + conn.execute(
            "SELECT report_json, markdown_content FROM ai_reports"
        ).fetchall()
        serialized_dump = repr(all_ai_rows)
        assert secret_key not in serialized_dump


def test_external_provider_blocked_and_provider_error_fallback(tmp_path: Path) -> None:
    """Verify allow_external_llm=False returns 403 and local provider failure falls back safely."""
    app = create_app()
    blocked_settings = Settings(
        database_path=tmp_path / "data" / "blocked.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(
            provider="openai_compatible",
            model="gpt-4o-mini",
            api_key=SecretStr("sk-blocked-key"),
            allow_external_llm=False,
        ),
    )
    app.dependency_overrides[get_settings] = lambda: blocked_settings
    client = TestClient(app)

    analysis_id = _upload_sample_attack(client, tmp_path, "policy.pcap")

    blocked_resp = client.post(f"/api/ai/{analysis_id}/explain", json={})
    assert blocked_resp.status_code == 403
    assert "sk-blocked-key" not in blocked_resp.text

    # Switch to allowed local Ollama that returns 503 -> graceful fallback 200
    ollama_settings = Settings(
        database_path=tmp_path / "data" / "blocked.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(
            provider="ollama",
            model="llama3.2",
            allow_external_llm=False,
        ),
    )
    app.dependency_overrides[get_settings] = lambda: ollama_settings
    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(
        lambda req: httpx.Response(503, text="Ollama unavailable")
    )

    fallback_resp = client.post(
        f"/api/ai/{analysis_id}/ask",
        json={"question": "What happened on 10.0.0.10?"},
    )
    assert fallback_resp.status_code == 200
    data = fallback_resp.json()
    assert data["is_fallback"] is True
    assert data["provider_used"] == "deterministic_fallback"
    assert len(data["grounding_warnings"]) == 1
