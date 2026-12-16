# TraceNet AI

**AI-Powered Network Traffic Investigation & Attack Reconstruction Platform**

TraceNet AI is a modular cybersecurity platform designed to analyze PCAP network capture files, detect suspicious network activities, reconstruct potential attack sequences, and assist analysts with structured security investigations.

---

## Current Status: Phase 4 — Attack Reconstruction & Investigation Timeline

Phase 1 (Core Foundation), Phase 2 (PCAP Analysis Engine), Phase 3 (Network Threat Detection Engine), and Phase 4 (Attack Reconstruction & Investigation Timeline) are implemented:

- **Phase 1 (Core Foundation):** Modular package layout, FastAPI `/health` endpoint, Streamlit connectivity check, `pydantic-settings` configuration, and `pytest` health tests.
- **Phase 2 (PCAP Analysis Engine):**
  - Safe `.pcap` and `.pcapng` ingestion (`tracenet/pcap/processor.py`) with extension, upload size (25 MB default), magic-byte, and packet/block framing validation. Uploaded files are stored strictly inside `data/uploads/`.
  - Packet extraction (`tracenet/pcap/analyzer.py`) using Scapy for timestamp, source/destination IPs, ports, protocol, packet size, TCP flags, DNS queries, and passive HTTP/1.x metadata.
  - Streaming traffic summary and 5-tuple flow aggregation (`tracenet/pcap/summary.py`).
  - SQLite persistence (`tracenet/storage/database.py` at `data/tracenet.db`) for analyses, packets, and flows.
  - FastAPI endpoints: `POST /api/pcap/upload`, `GET /api/pcap/{analysis_id}/summary`, and `GET /api/pcap/{analysis_id}/packets`.
  - Streamlit PCAP upload and traffic inspection UI (`tracenet/frontend/app.py`).
- **Phase 3 (Network Threat Detection Engine):**
  - Evidence-based modular detectors (`tracenet/detection/rules/`) reading SQLite packets in memory-safe batches (`iter_packets`) and flows (`get_flows`): Port Scan / TCP SYN Scan, HTTP Brute-Force, DNS Anomaly & Tunneling heuristics, C2 Beaconing, Suspicious Large Outbound Transfer (Data Exfiltration indicator), Suspicious HTTP payloads, and ICMP Anomalies.
  - Explainable, deterministic severity & risk scoring (`tracenet/detection/risk.py`) with configurable `DetectionThresholds` (`tracenet/detection/config.py`).
  - Deduplicated SQLite persistence (`findings` and `detection_runs` tables).
  - FastAPI endpoints: `GET /api/detections/{analysis_id}` and `GET /api/detections/{analysis_id}/summary`.
- **Phase 4 (Attack Reconstruction & Investigation Timeline):**
  - Chronological timeline builder (`tracenet/investigation/timeline.py`) combining bounded packet highlights, flows, and detection findings.
  - Selective attack correlation engine (`tracenet/investigation/correlator.py`) linking findings by shared source/destination/pivot IPs, temporal proximity, and valid category progressions with configurable `CorrelationConfig`.
  - Cautious attack-stage classifier (`tracenet/investigation/stages.py`) and deterministic narrative generator (`tracenet/investigation/narrative.py`) distinguishing observed facts, detection conclusions, and possible interpretations without AI/LLM fabrication.
  - Deduplicated SQLite tables (`investigation_events`, `attack_correlations`, `investigation_stages`, `investigation_runs`).
  - FastAPI endpoints: `GET /api/investigations/{analysis_id}/timeline`, `GET /api/investigations/{analysis_id}/correlations`, `GET /api/investigations/{analysis_id}/reconstruction`, and `GET /api/investigations/{analysis_id}/summary`.

> **Note:** ML anomaly detection (Scikit-learn), Plotly visualizations, and AI/LLM investigation assistance are intentionally excluded in Phase 4 and deferred to later phases.

---

## Planned Technology Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Language** | Python | Core implementation language |
| **Backend API** | FastAPI + Uvicorn | Lightweight REST API and investigation orchestration |
| **Frontend UI** | Streamlit | Interactive analyst interface |
| **Packet Analysis** | Scapy | PCAP/PCAPNG parsing and packet/flow extraction |
| **Storage** | SQLite | Zero-server local persistence for analyses, packets, and flows |
| **Anomaly Detection** | Scikit-learn *(later phase)* | Lightweight statistical/ML anomaly detection |
| **Visualization** | Plotly *(later phase)* | Interactive traffic and attack-timeline charts |

---

## Planned Architecture

```
+-------------------------------------------------------------------+
|                     Streamlit Frontend (UI)                       |
|                  tracenet/frontend/app.py                         |
+---------------------------------+---------------------------------+
                                  | HTTP / JSON
                                  v
+-------------------------------------------------------------------+
|                     FastAPI Backend (API)                         |
|                  tracenet/backend/main.py                         |
+--------+-------------------+-------------------+------------------+
         |                   |                   |
         v                   v                   v
+----------------+  +-----------------+  +--------------------------+
| PCAP Ingestion |  | Detection & ML  |  | Attack Reconstruction &  |
|   (Scapy)      |  | (Scikit-learn)  |  | AI Investigation Engine  |
| [Later Phase]  |  | [Later Phase]   |  | [Later Phase]            |
+--------+-------+  +--------+--------+  +------------+-------------+
         |                   |                        |
         +-------------------+------------------------+
                             |
                             v
+-------------------------------------------------------------------+
|                   SQLite Investigation Store                      |
|                    data/tracenet.db [Later Phase]                 |
+-------------------------------------------------------------------+
```

---

## Important Implementation Decisions

1. **Decoupled Backend and Frontend (FastAPI + Streamlit):**
   Keeping FastAPI separate from Streamlit isolates heavy packet processing and future ML workloads in the backend service, while keeping the Streamlit UI responsive and easy to test or replace.
2. **8 GB RAM Lightweight Footprint:**
   - Phase 1 installs only core runtime and test dependencies (`fastapi`, `uvicorn`, `streamlit`, `httpx`, `pydantic-settings`, `pytest`). Heavier libraries (`scapy`, `scikit-learn`, `plotly`) are deferred until their respective phases.
   - SQLite is chosen over external database servers (e.g., PostgreSQL) to avoid background memory overhead on an 8 GB RAM machine.
   - Future PCAP ingestion will stream/chunk packets rather than loading entire large captures into memory at once.
3. **Top-Level Package Layout (`tracenet/`):**
   Placing `tracenet/` at the project root ensures `uvicorn tracenet.backend.main:app` and `pytest` resolve imports directly from the repository root without requiring editable installs or custom `PYTHONPATH` wrappers.
4. **No Fake Data or Placeholder Metrics:**
   Every component reports only real runtime state. In Phase 1, the Streamlit UI displays only live `/health` status from the FastAPI server.
5. **Typed Configuration (`pydantic-settings`):**
   Centralizing settings in `tracenet/config.py` allows overriding host, port, environment, and future database paths via environment variables (`TRACENET_*`) or a local `.env` file without modifying source code.

---

## Project Structure

```text
TraceNet-AI/
├── .venv/                         # Local Python virtual environment (gitignored)
├── .gitignore                     # Ignores venv, caches, SQLite DBs, and PCAP files
├── pyproject.toml                 # Project metadata and pytest configuration
├── requirements.txt               # Phase 1 Python dependencies
├── README.md                      # Project documentation and architecture
├── data/                          # Local runtime directory for future DB/PCAP files
│   └── .gitkeep
├── tracenet/                      # Main application package
│   ├── __init__.py                # Package version and metadata
│   ├── config.py                  # Application settings (pydantic-settings)
│   ├── backend/                   # FastAPI backend package
│   │   ├── __init__.py
│   │   ├── main.py                # FastAPI app factory & entry point
│   │   └── routes/
│   │       ├── __init__.py
│   │       ├── detections.py      # /api/detections/* endpoints
│   │       ├── health.py          # GET /health endpoint
│   │       ├── investigations.py  # /api/investigations/* endpoints
│   │       └── pcap.py            # /api/pcap/* endpoints
│   ├── detection/                 # Threat detection engine & rules
│   │   ├── __init__.py
│   │   ├── config.py              # Configurable DetectionThresholds
│   │   ├── engine.py              # DetectionEngine orchestrator
│   │   ├── risk.py                # Explainable severity & risk scoring
│   │   ├── schemas.py             # DetectionFinding & summary schemas
│   │   ├── utils.py               # Shared IP, entropy, and finding helpers
│   │   └── rules/
│   │       ├── __init__.py
│   │       ├── brute_force.py
│   │       ├── c2_beaconing.py
│   │       ├── data_exfiltration.py
│   │       ├── dns_anomaly.py
│   │       ├── icmp_anomaly.py
│   │       ├── port_scan.py
│   │       └── suspicious_http.py
│   ├── investigation/             # Phase 4 timeline, correlation, stages, narrative
│   │   ├── __init__.py
│   │   ├── config.py              # Configurable CorrelationConfig
│   │   ├── correlator.py          # Selective finding correlation engine
│   │   ├── engine.py              # InvestigationEngine orchestrator
│   │   ├── narrative.py           # Deterministic investigation narrative generator
│   │   ├── schemas.py             # Timeline, Correlation, Stage & Summary schemas
│   │   ├── stages.py              # Cautious attack-stage classifier
│   │   └── timeline.py            # Chronological timeline builder
│   ├── pcap/                      # PCAP processing, analysis, and flows
│   │   ├── __init__.py
│   │   ├── analyzer.py            # Packet, DNS, and passive HTTP extraction
│   │   ├── processor.py           # Validation, safe upload storage, Scapy reader
│   │   ├── schemas.py             # Pydantic response & domain models
│   │   └── summary.py             # Traffic summary and 5-tuple flow accumulator
│   ├── storage/                   # SQLite persistence layer
│   │   ├── __init__.py
│   │   └── database.py            # InvestigationStore (analyses, packets, flows)
│   └── frontend/                  # Streamlit frontend package
│       ├── __init__.py
│       └── app.py                 # Streamlit entry point & PCAP UI
└── tests/                         # Automated test suite
    ├── __init__.py
    ├── test_detections.py         # Synthetic PCAP threat detection tests
    ├── test_health.py             # Health-check endpoint tests
    ├── test_investigations.py     # Timeline, correlation, and reconstruction tests
    └── test_pcap.py               # Synthetic PCAP, flow, and API tests
```

### Phase 2, Phase 3 & Phase 4 Known Limitations

- **Upload Size Cap:** Uploads are capped at 25 MB by default (`TRACENET_MAX_UPLOAD_SIZE_BYTES`) to protect 8 GB RAM development machines.
- **Unencrypted HTTP/1.x Only:** Passive HTTP metadata extraction and `SuspiciousHttpDetector` / `BruteForceDetector` inspect unencrypted HTTP/1.x requests/responses within single TCP payloads (up to 4 KB); TLS-encrypted HTTPS traffic, HTTP/2+, and multi-segment reassembled payloads are not decrypted or reassembled.
- **Encrypted Authentication Protocols Unsupported:** Brute-force detection intentionally avoids flagging generic TCP connections (e.g., SSH port 22, RDP port 3389, or HTTPS port 443) because authentication success/failure telemetry is encrypted and unavailable without decryption or host logs.
- **Suspicious Transfers vs. Confirmed Data Theft:** `DataExfiltrationDetector` flags high-volume external outbound transfers based on configurable byte and asymmetry thresholds; legitimate backups, software pushes, or cloud uploads can trigger alerts.
- **External IP Scope:** C2 beaconing and exfiltration detectors check globally routable destination IPs (`is_external_ip`); purely internal lateral movement or RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are treated as non-external.
- **Scapy First-Import Latency on Windows:** Importing Scapy for the first time in a process on Windows takes ~15–20 seconds while network route/interface tables initialize.
- **Timeline Cap for Lightweight Memory Footprint:** `build_timeline` caps packet-level events (`max_packet_timeline_events=60`) and flow events (`max_flow_timeline_events=50`) by default so large captures stay lightweight on 8 GB RAM systems.
- **Pairwise Correlation & Cautious Stage Attribution:** Correlations evaluate pairwise IP/temporal/category relationships and cannot confirm causal compromise or `Collection` / `Execution` outcomes without host/EDR logs.

---

## Setup & Execution (Windows PowerShell)

### 1. Create and Activate the Virtual Environment

If `.venv` does not exist yet:

```powershell
python -m venv .venv
```

Activate it in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

> **Note:** If PowerShell blocks script activation, run:
> `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`
> Alternatively, invoke the virtual environment Python directly via `.\.venv\Scripts\python.exe`.

### 2. Install Dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Run the FastAPI Backend

```powershell
uvicorn tracenet.backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify the health-check endpoint in a browser or PowerShell:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
```

### 4. Run the Streamlit Frontend (in a second PowerShell terminal)

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run tracenet/frontend/app.py
```

### 5. Run Tests

```powershell
pytest
```
