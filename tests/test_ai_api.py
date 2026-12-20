"""API integration tests for Phase 5 Stage 5.4 (/api/ai/* endpoints & SQLite)."""

import json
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


def test_gemini_env_config_and_sanitized_api_error_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify nested env vars load Gemini and API errors surface sanitized in grounding_warnings."""
    secret_key = "AIza-api-regression-secret"
    monkeypatch.setenv("TRACENET_AI_CONFIG__PROVIDER", "gemini")
    monkeypatch.setenv("TRACENET_AI_CONFIG__MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setenv("TRACENET_AI_CONFIG__ALLOW_EXTERNAL_LLM", "true")
    monkeypatch.setenv("TRACENET_AI_CONFIG__API_KEY", secret_key)

    loaded_settings = Settings(
        database_path=tmp_path / "data" / "gemini_env.db",
        upload_dir=tmp_path / "data" / "uploads",
    )
    assert loaded_settings.ai_config.provider == "gemini"
    assert loaded_settings.ai_config.model == "gemini-3.5-flash-lite"

    app = create_app()
    app.dependency_overrides[get_settings] = lambda: loaded_settings
    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(
        lambda req: httpx.Response(
            404,
            text=f"Model not found for key {secret_key}",
        )
    )
    client = TestClient(app)
    analysis_id = _upload_sample_attack(client, tmp_path, "gemini_err.pcap")

    resp = client.post(
        f"/api/ai/{analysis_id}/ask",
        json={"question": "What suspicious activity occurred?"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_fallback"] is True
    assert body["provider_used"] == "deterministic_fallback"
    assert len(body["grounding_warnings"]) == 1
    assert "HTTP 404" in body["grounding_warnings"][0]
    assert secret_key not in resp.text
    assert "[REDACTED]" in body["grounding_warnings"][0]


def test_explain_all_findings_uses_gemini_with_transient_recovery_and_fallback_notice(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Explain All Findings uses Gemini (no unnecessary fallback) and surfaces persistent errors."""
    from tracenet.ai import providers as providers_mod

    monkeypatch.setattr(providers_mod, "_retry_sleep", lambda _s: None)

    secret_key = "AIza-explain-all-secret"
    app = create_app()
    gemini_settings = Settings(
        database_path=tmp_path / "data" / "explain_all_gemini.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(
            provider="gemini",
            model="gemini-3.5-flash-lite",
            api_key=SecretStr(secret_key),
            allow_external_llm=True,
        ),
    )
    app.dependency_overrides[get_settings] = lambda: gemini_settings

    # First upload PCAP with >= 2 findings
    temp_client = TestClient(app)
    analysis_id = _upload_sample_attack(temp_client, tmp_path, "explain_all.pcap")
    findings = temp_client.get(f"/api/detections/{analysis_id}").json()["findings"]
    assert len(findings) >= 2
    fid_0 = findings[0]["finding_id"]
    fid_1 = findings[1]["finding_id"]

    # Retrieve actual retrieved packets for grounding-valid response
    from tracenet.ai.context import EvidenceContextBuilder
    from tracenet.storage.database import InvestigationStore

    bundle = EvidenceContextBuilder(
        InvestigationStore(gemini_settings.database_path),
        gemini_settings.ai_config,
    ).build(analysis_id, target_finding_id=None)
    p0 = bundle.retrieved_packet_indices[0]

    call_prompts: list[str] = []
    attempt_counter = 0

    def explain_all_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempt_counter
        attempt_counter += 1
        payload = json.loads(request.content.decode("utf-8"))
        user_text = payload["contents"][0]["parts"][0]["text"]
        call_prompts.append(user_text)
        # Simulate transient 429 on first Explain All call, then 200 OK
        if attempt_counter == 1:
            return httpx.Response(429, text="Resource exhausted")
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        f"Observed Facts: Findings {fid_0} and {fid_1} show activity "
                                        f"between 10.0.0.50 and 10.0.0.10 at packet #{p0}. "
                                        "Interpretation: Host compromise cannot be confirmed without host/EDR logs."
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(explain_all_handler)
    client = TestClient(app)

    # 1. Explain All Findings (finding_id=None) recovers from transient 429 -> uses Gemini cleanly
    resp_all = client.post(f"/api/ai/{analysis_id}/explain", json={})
    assert resp_all.status_code == 200
    data_all = resp_all.json()
    assert attempt_counter == 2
    assert data_all["provider_used"] == "gemini"
    assert data_all["model_used"] == "gemini-3.5-flash-lite"
    assert data_all["is_fallback"] is False
    assert data_all["grounding_warnings"] == []
    assert fid_0 in data_all["cited_finding_ids"]
    assert fid_1 in data_all["cited_finding_ids"]
    assert p0 in data_all["packet_references"]
    assert "capture-wide explanation covering ALL detected findings" in call_prompts[0]

    # 2. Individual finding explanation still uses Gemini and single-finding prompt
    resp_one = client.post(f"/api/ai/{analysis_id}/explain", json={"finding_id": fid_0})
    assert resp_one.status_code == 200
    data_one = resp_one.json()
    assert data_one["provider_used"] == "gemini"
    assert data_one["is_fallback"] is False
    assert f"Explain ONLY finding '{fid_0}'" in call_prompts[-1]

    # 3. Persistent 503 across retries falls back deterministically AND exposes clear warning
    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(
        lambda req: httpx.Response(503, text=f"Service unavailable for key {secret_key}")
    )
    resp_fail = client.post(f"/api/ai/{analysis_id}/explain", json={})
    assert resp_fail.status_code == 200
    data_fail = resp_fail.json()
    assert data_fail["is_fallback"] is True
    assert data_fail["provider_used"] == "deterministic_fallback"
    assert len(data_fail["grounding_warnings"]) == 1
    assert "HTTP 503" in data_fail["grounding_warnings"][0]
    assert "deterministic fallback was used" in data_fail["grounding_warnings"][0].lower()
    assert secret_key not in resp_fail.text
    assert "[REDACTED]" in data_fail["grounding_warnings"][0]


def test_report_json_and_markdown_reuse_single_llm_generation(tmp_path: Path) -> None:
    """Verify requesting JSON then Markdown reports calls the LLM once and returns identical content."""
    llm_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        llm_calls += 1
        body = json.loads(request.content.decode("utf-8"))
        user_msg = body["contents"][0]["parts"][0]["text"]
        assert '"known_ips":[' in user_msg
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        "Observed traffic involved 10.0.0.50 communicating with 10.0.0.10. "
                                        "Host 10.42.20.22 was also mentioned without evidence."
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    app = create_app()
    gemini_settings = Settings(
        database_path=tmp_path / "data" / "single_gen_report.db",
        upload_dir=tmp_path / "data" / "uploads",
        ai_config=AIConfig(
            provider="gemini",
            model="gemini-3.5-flash-lite",
            api_key=SecretStr("AIza-single-gen-secret"),
            allow_external_llm=True,
        ),
    )
    app.dependency_overrides[get_settings] = lambda: gemini_settings
    app.dependency_overrides[get_ai_transport] = lambda: httpx.MockTransport(handler)
    client = TestClient(app)

    analysis_id = _upload_sample_attack(client, tmp_path, "single_gen.pcap")

    r_json = client.get(f"/api/ai/{analysis_id}/report?format=json")
    assert r_json.status_code == 200
    assert llm_calls == 1
    json_body = r_json.json()
    assert "10.42.20.22" not in json_body["executive_overview"]
    assert "10.42.20.22" not in json_body["markdown_content"]
    assert any("10.42.20.22" in w for w in json_body["grounding_warnings"])

    r_md = client.get(f"/api/ai/{analysis_id}/report?format=markdown")
    assert r_md.status_code == 200
    # Must reuse the cached JSON report instead of issuing a second LLM call
    assert llm_calls == 1
    assert r_md.text == json_body["markdown_content"]
    assert "10.42.20.22" not in r_md.text
