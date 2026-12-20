# TraceNet AI

**AI-Powered Network Traffic Investigation & Attack Reconstruction Platform**

---

## Project Overview

TraceNet AI is a defensive cybersecurity application that analyzes passive `.pcap` and `.pcapng` captures, detects suspicious network patterns using rule-based checks, reconstructs chronological timelines and related activity sequences, and provides optional evidence-grounded AI assistance.

It helps **beginners** understand alerts through plain-English summaries, a five-part finding guide, and a built-in glossary, while preserving full **SOC-level technical evidence**—finding and correlation IDs, IPs, timestamps, ports, protocols, packet sizes, DNS queries, thresholds, confidence scores, and copyable packet references. Designed for 8 GB RAM systems using SQLite and targeted packet queries rather than loading entire captures into memory.

---

## Screenshots

### 1. Overview & Traffic Dashboard
![TraceNet AI Overview and Traffic Dashboard](docs/screenshots/1.png)

### 2. Threat Detections & Risk Summary
![TraceNet AI Threat Detections and Risk Summary](docs/screenshots/2.png)

### 3. Chronological Investigation Timeline
![TraceNet AI Chronological Investigation Timeline](docs/screenshots/3.png)

### 4. Attack Reconstruction & Stage Assessment
![TraceNet AI Attack Reconstruction and Stage Assessment](docs/screenshots/4.png)

### 5. AI Investigation Assistant
![TraceNet AI Investigation Assistant](docs/screenshots/5.png)

### 6. Investigation Report Export
![TraceNet AI Investigation Report Export](docs/screenshots/6.png)

---

## Key Features

- **PCAP/PCAPNG Analysis:** Extension, size (25 MB default), magic-byte, and framing validation; extracts packet metadata (including DNS `qr`/query info and passive HTTP/1.x headers) and 5-tuple flows.
- **Rule-Based Threat Detection:** Seven modular detectors with configurable thresholds, explainable severities (`Low`–`Critical`), confidence scores (`0.00–1.00`), and capture risk scores (`0–100`).
- **Timeline & Attack Reconstruction:** Chronological timeline across packets, flows, and alerts; selective pairwise finding correlation; cautious stage labels (`Insufficient Evidence`, `Observed Activity`, `Potential Attack Stage`, `Confirmed`).
- **Evidence-Grounded AI Workflows:** Optional finding explanations (individual and capture-wide), natural-language Q&A, attack progression analysis, and consistent JSON/Markdown investigation report exports.
- **Beginner-Friendly UI:** Plain-English summaries and five-part finding guides paired with collapsible technical evidence and grounding warnings.

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Language** | Python (`>=3.11`) |
| **Backend API** | FastAPI, Uvicorn |
| **Frontend UI** | Streamlit |
| **Packet Analysis** | Scapy |
| **Storage** | SQLite (`data/tracenet.db`) |
| **Validation & Config** | Pydantic, `pydantic-settings` |
| **HTTP Client** | HTTPX |
| **AI (Optional)** | Google Gemini REST API (plus OpenAI-compatible, Ollama, and Anthropic adapters) |
| **Testing** | `pytest` |

---

## System Architecture

```text
PCAP / PCAPNG Upload (Streamlit / FastAPI)
        │
        ▼
Scapy Packet Analysis & 5-Tuple Flow Aggregation
        │
        ▼
SQLite Storage (packets, flows, findings, timeline, correlations, stages)
        │
        ▼
Rule-Based Threat Detection & Risk Scoring
        │
        ▼
Correlation, Timeline & Attack Reconstruction
        │
        ▼
Optional AI Layer (targeted context + grounding checks or deterministic fallback)
        │
        ▼
Streamlit Dashboard & JSON / Markdown Report Export
```

---

## Detection Capabilities

All detections are rule-based, configurable (`tracenet/detection/config.py`), and traceable to stored packet indices:

- **Port Scanning** — excessive destination port probes, including TCP SYN scan patterns.
- **Brute-Force Indicators** — repeated failed auth attempts in unencrypted metadata (e.g., HTTP 401/403); does not infer brute force from generic encrypted TCP connections.
- **DNS Anomalies** — high-frequency client queries (`qr = 0`, excluding resolver responses), long query names, and heuristic tunneling indicators.
- **C2 Beaconing Indicators** — repeated outbound connections to external IPs at unusually regular intervals.
- **Suspicious Large Outbound Transfers** — high-volume, asymmetric outbound transfers to external IPs (flagged as suspicious indicators, not confirmed theft).
- **Suspicious HTTP Activity** — passive HTTP/1.x request patterns such as path traversal, SQL injection syntax, and suspicious command strings.
- **ICMP Anomalies** — unusually high ICMP packet volumes or oversized ICMP packets.

These rules cover only the seven categories above and do not detect every type of attack.

---

## AI Investigation

- **Provider-independent & offline-safe:** Supports Gemini, OpenAI-compatible, local Ollama, and Anthropic REST APIs via `httpx`. Runs offline by default (`provider="none"`, `allow_external_llm=False`) using `DeterministicFallbackProvider`.
- **Key & prompt security:** API keys use Pydantic `SecretStr` and are excluded from logs, responses, and SQLite. Untrusted PCAP fields are sanitized before prompting.
- **Evidence grounding:** Retrieves only targeted packet records from SQLite within a token budget. `GroundingValidator` checks finding IDs, correlation IDs, packet references, and IPs, while post-generation checks replace contradictory packet metadata (e.g., mismatched `packet_size`), strip empty placeholders, soften overly conclusive benign claims, and keep unverified-reference warnings visible.
- **Reliable fallback:** Timeouts, rate limits, missing keys, or invalid responses fall back to `DeterministicFallbackProvider` with a visible notice.

---

## Installation and Setup

Instructions for **Windows PowerShell**:

### 1. Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> If PowerShell blocks activation, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` or invoke `.\.venv\Scripts\python.exe` directly.

### 2. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure an optional AI provider

Skip this step to run offline with the deterministic fallback. Never commit `.env` or real API keys.

```powershell
# Example: Google Gemini
$env:TRACENET_AI_CONFIG__PROVIDER = "gemini"
$env:TRACENET_AI_CONFIG__MODEL = "gemini-3.5-flash-lite"
$env:TRACENET_AI_CONFIG__ALLOW_EXTERNAL_LLM = "true"
$env:TRACENET_AI_CONFIG__API_KEY = "<YOUR_GEMINI_API_KEY>"

# Example: local Ollama
# $env:TRACENET_AI_CONFIG__PROVIDER = "ollama"
# $env:TRACENET_AI_CONFIG__MODEL = "llama3.2"
```

### 4. Start the backend

```powershell
uvicorn tracenet.backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify health:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

### 5. Start the frontend (second PowerShell terminal)

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run tracenet/frontend/app.py
```

---

## Usage Instructions

Upload a `.pcap` or `.pcapng` file in the **Capture & Analysis** sidebar and click **Analyze Capture** (or load an existing `analysis_id`). Then review the five dashboard tabs:

1. **Overview & Traffic:** Quick plain-English summary, glossary, packet vs. file size metrics, protocol/port/IP breakdowns, flows, and paginated packet records.
2. **Threat Detections:** Risk score, severity/category counts, five-part finding guides, expandable copyable packet references and analyst actions, plus **Explain All** and per-finding AI explanations.
3. **Investigation Timeline:** Chronological packet, flow, and detection events with source and severity filters.
4. **Attack Reconstruction:** Cautious stage classifications, plain-English correlation summaries, four-part investigation narrative, optional AI progression analysis, and collapsible technical evidence.
5. **AI Assistant & Report:** Natural-language Q&A (concise summary first, full evidence in an expander, visible grounding warnings) and Markdown/JSON report exports.

---

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Latest verified result: **`76 passed, 0 failed, 1 warning`** (`21.93s`; `StarletteDeprecationWarning` from `fastapi/testclient.py` regarding `httpx` vs `httpx2`). Tests use synthetic PCAPs and mocked HTTP transports (`httpx.MockTransport`) rather than live external LLM calls.

---

## Limitations

- **Encrypted traffic:** TLS/HTTPS, SSH, RDP, and DoH payloads cannot be inspected without decryption; passive HTTP analysis covers unencrypted HTTP/1.x packets (up to 4 KB per packet, no TCP stream reassembly).
- **No endpoint visibility:** Passive PCAPs cannot reveal process IDs, user context, command execution, or confirm host compromise without host/EDR logs.
- **Incomplete DNS response codes:** Query names, types, and QR flags are extracted, but DNS `RCODE`/`NXDOMAIN` values are not stored in SQLite.
- **Indicators, not proof:** Rule-based alerts can be triggered by legitimate software, updates, monitoring pollers, or backups and always require context.
- **AI verification scope:** Grounding validates cited IDs, IPs, packet numbers, and explicit packet metadata—not every semantic nuance in prose.
- **Runtime constraints:** Default 25 MB upload cap, bounded timeline event limits (`60` packet / `50` flow highlights), and ~15–20s initial Scapy import on Windows.

---

## Disclaimer

TraceNet AI is an educational and defensive network traffic investigation project. Analyze only packet captures you own or are authorized to inspect. Detections and AI explanations are investigative aids only and should be verified against packet evidence, host logs, and organizational context before taking action.
