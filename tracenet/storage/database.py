"""SQLite persistence for PCAP analyses, extracted packets, and network flows."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Iterable, Iterator

from tracenet.detection.risk import build_finding_key
from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationStage,
    TimelineEvent,
)
from tracenet.pcap.schemas import (
    FlowRecord,
    HttpMetadata,
    PacketRecord,
    PcapPacketsResponse,
    PcapSummaryResponse,
    TrafficSummary,
)

if TYPE_CHECKING:
    from tracenet.ai.schemas import InvestigationReportResponse


class InvestigationStore:
    """Lightweight SQLite store for PCAP analysis metadata, packets, and flows."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    analysis_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    stored_path TEXT NOT NULL,
                    file_size_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    total_packets INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    summary_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT NOT NULL,
                    packet_index INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    packet_size INTEGER NOT NULL,
                    tcp_flags TEXT,
                    dns_query TEXT,
                    dns_qtype TEXT,
                    dns_qr INTEGER,
                    http_metadata_json TEXT,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_packets_analysis_idx
                    ON packets (analysis_id, packet_index);

                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    packet_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_flows_analysis
                    ON flows (analysis_id, packet_count DESC);

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    finding_key TEXT NOT NULL,
                    category TEXT NOT NULL,
                    detection_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    first_observed TEXT NOT NULL,
                    last_observed TEXT NOT NULL,
                    evidence_summary TEXT NOT NULL,
                    packet_references_json TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    recommended_steps_json TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                    UNIQUE (analysis_id, finding_key)
                );

                CREATE INDEX IF NOT EXISTS idx_findings_analysis
                    ON findings (analysis_id);

                CREATE TABLE IF NOT EXISTS detection_runs (
                    analysis_id TEXT PRIMARY KEY,
                    completed_at TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS investigation_events (
                    event_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_category TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT,
                    severity TEXT,
                    description TEXT NOT NULL,
                    related_finding_ids_json TEXT NOT NULL,
                    packet_references_json TEXT NOT NULL,
                    evidence_source TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                    UNIQUE (analysis_id, event_id)
                );

                CREATE INDEX IF NOT EXISTS idx_investigation_events_time
                    ON investigation_events (analysis_id, timestamp ASC);

                CREATE TABLE IF NOT EXISTS attack_correlations (
                    correlation_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    finding_ids_json TEXT NOT NULL,
                    relationship_types_json TEXT NOT NULL,
                    linking_ips_json TEXT NOT NULL,
                    interval_start TEXT NOT NULL,
                    interval_end TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    correlation_score REAL NOT NULL,
                    explanation TEXT NOT NULL,
                    supporting_evidence TEXT NOT NULL,
                    packet_references_json TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                    UNIQUE (analysis_id, correlation_id)
                );

                CREATE INDEX IF NOT EXISTS idx_attack_correlations_analysis
                    ON attack_correlations (analysis_id);

                CREATE TABLE IF NOT EXISTS investigation_stages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stage_id TEXT NOT NULL,
                    analysis_id TEXT NOT NULL,
                    stage_name TEXT NOT NULL,
                    classification_status TEXT NOT NULL DEFAULT 'Observed Activity',
                    supporting_finding_ids_json TEXT NOT NULL,
                    supporting_evidence TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    explanation TEXT NOT NULL,
                    limitations TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                    UNIQUE (analysis_id, stage_id)
                );

                CREATE TABLE IF NOT EXISTS investigation_runs (
                    analysis_id TEXT PRIMARY KEY,
                    completed_at TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS ai_interactions (
                    interaction_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    interaction_type TEXT NOT NULL,
                    prompt_input TEXT NOT NULL,
                    response_text TEXT NOT NULL,
                    cited_finding_ids_json TEXT NOT NULL,
                    packet_references_json TEXT NOT NULL,
                    grounding_warnings_json TEXT NOT NULL,
                    provider_used TEXT NOT NULL,
                    model_used TEXT NOT NULL,
                    is_fallback INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_ai_interactions_analysis
                    ON ai_interactions (analysis_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS ai_reports (
                    report_id TEXT PRIMARY KEY,
                    analysis_id TEXT NOT NULL,
                    report_format TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    markdown_content TEXT NOT NULL,
                    provider_used TEXT NOT NULL,
                    model_used TEXT NOT NULL,
                    is_fallback INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (analysis_id) REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                    UNIQUE (analysis_id, report_format)
                );

                CREATE INDEX IF NOT EXISTS idx_ai_reports_analysis
                    ON ai_reports (analysis_id);
                """
            )
            stage_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(investigation_stages)").fetchall()
            }
            if "classification_status" not in stage_cols:
                conn.execute(
                    "ALTER TABLE investigation_stages "
                    "ADD COLUMN classification_status TEXT NOT NULL DEFAULT 'Observed Activity'"
                )

            packet_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(packets)").fetchall()
            }
            if "dns_qr" not in packet_cols:
                conn.execute("ALTER TABLE packets ADD COLUMN dns_qr INTEGER")

    def save_analysis(
        self,
        *,
        analysis_id: str,
        filename: str,
        stored_path: Path,
        file_size_bytes: int,
        created_at: str,
        packets: list[PacketRecord],
        summary: TrafficSummary,
        flows: list[FlowRecord],
    ) -> None:
        """Persist an analysis, its extracted packets, and aggregated flows."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO analyses (
                    analysis_id, filename, stored_path, file_size_bytes,
                    created_at, total_packets, total_bytes, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    analysis_id,
                    filename,
                    str(stored_path),
                    file_size_bytes,
                    created_at,
                    summary.total_packets,
                    summary.total_bytes,
                    summary.model_dump_json(),
                ),
            )

            if packets:
                conn.executemany(
                    """
                    INSERT INTO packets (
                        analysis_id, packet_index, timestamp, src_ip, dst_ip,
                        src_port, dst_port, protocol, packet_size, tcp_flags,
                        dns_query, dns_qtype, dns_qr, http_metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            analysis_id,
                            pkt.packet_index,
                            pkt.timestamp,
                            pkt.src_ip,
                            pkt.dst_ip,
                            pkt.src_port,
                            pkt.dst_port,
                            pkt.protocol,
                            pkt.packet_size,
                            pkt.tcp_flags,
                            pkt.dns_query,
                            pkt.dns_qtype,
                            pkt.dns_qr,
                            pkt.http_metadata.model_dump_json()
                            if pkt.http_metadata is not None
                            else None,
                        )
                        for pkt in packets
                    ],
                )

            if flows:
                conn.executemany(
                    """
                    INSERT INTO flows (
                        analysis_id, src_ip, dst_ip, src_port, dst_port,
                        protocol, packet_count, total_bytes, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            analysis_id,
                            flow.src_ip,
                            flow.dst_ip,
                            flow.src_port,
                            flow.dst_port,
                            flow.protocol,
                            flow.packet_count,
                            flow.total_bytes,
                            flow.first_seen,
                            flow.last_seen,
                        )
                        for flow in flows
                    ],
                )

    def get_summary(self, analysis_id: str) -> PcapSummaryResponse | None:
        """Fetch summary metadata and communication flows for an analysis_id."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT analysis_id, filename, file_size_bytes, created_at, summary_json
                FROM analyses
                WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()
            if row is None:
                return None

            flow_rows = conn.execute(
                """
                SELECT src_ip, dst_ip, src_port, dst_port, protocol,
                       packet_count, total_bytes, first_seen, last_seen
                FROM flows
                WHERE analysis_id = ?
                ORDER BY packet_count DESC, total_bytes DESC
                """,
                (analysis_id,),
            ).fetchall()

            ts_row = conn.execute(
                """
                SELECT MIN(timestamp) AS min_ts, MAX(timestamp) AS max_ts
                FROM packets
                WHERE analysis_id = ?
                """,
                (analysis_id,),
            ).fetchone()

        summary = TrafficSummary.model_validate_json(row["summary_json"])
        flows = [
            FlowRecord(
                src_ip=f["src_ip"],
                dst_ip=f["dst_ip"],
                src_port=f["src_port"],
                dst_port=f["dst_port"],
                protocol=f["protocol"],
                packet_count=f["packet_count"],
                total_bytes=f["total_bytes"],
                first_seen=f["first_seen"],
                last_seen=f["last_seen"],
            )
            for f in flow_rows
        ]
        capture_start = ts_row["min_ts"] if ts_row is not None else None
        capture_end = ts_row["max_ts"] if ts_row is not None else None
        if capture_start is None and flows:
            capture_start = min(f.first_seen for f in flows)
        if capture_end is None and flows:
            capture_end = max(f.last_seen for f in flows)
        return PcapSummaryResponse(
            analysis_id=row["analysis_id"],
            filename=row["filename"],
            file_size_bytes=row["file_size_bytes"],
            created_at=row["created_at"],
            capture_start=capture_start,
            capture_end=capture_end,
            summary=summary,
            flow_count=len(flows),
            flows=flows,
        )

    @staticmethod
    def _row_to_packet_record(row: sqlite3.Row) -> PacketRecord:
        """Map a SQLite packets row to a PacketRecord model."""
        return PacketRecord(
            packet_index=row["packet_index"],
            timestamp=row["timestamp"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row["src_port"],
            dst_port=row["dst_port"],
            protocol=row["protocol"],
            packet_size=row["packet_size"],
            tcp_flags=row["tcp_flags"],
            dns_query=row["dns_query"],
            dns_qtype=row["dns_qtype"],
            dns_qr=row["dns_qr"] if "dns_qr" in row.keys() else None,
            http_metadata=(
                HttpMetadata.model_validate(json.loads(row["http_metadata_json"]))
                if row["http_metadata_json"]
                else None
            ),
        )

    def get_packets(
        self,
        analysis_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> PcapPacketsResponse | None:
        """Fetch paginated packet records for an analysis_id."""
        with self._connect() as conn:
            analysis_row = conn.execute(
                "SELECT total_packets FROM analyses WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
            if analysis_row is None:
                return None

            packet_rows = conn.execute(
                """
                SELECT packet_index, timestamp, src_ip, dst_ip, src_port, dst_port,
                       protocol, packet_size, tcp_flags, dns_query, dns_qtype,
                       dns_qr, http_metadata_json
                FROM packets
                WHERE analysis_id = ?
                ORDER BY packet_index ASC
                LIMIT ? OFFSET ?
                """,
                (analysis_id, limit, offset),
            ).fetchall()

        packets = [self._row_to_packet_record(row) for row in packet_rows]

        return PcapPacketsResponse(
            analysis_id=analysis_id,
            total_packets=int(analysis_row["total_packets"]),
            limit=limit,
            offset=offset,
            packets=packets,
        )

    def get_packets_by_indices(
        self,
        analysis_id: str,
        indices: Iterable[int],
    ) -> list[PacketRecord]:
        """Fetch specific packet records by 1-based packet_index using parameterized batches."""
        valid_indices = sorted(
            {
                idx
                for idx in indices
                if isinstance(idx, int) and not isinstance(idx, bool) and idx >= 1
            }
        )
        if not valid_indices:
            return []

        batch_size = 500
        collected: list[PacketRecord] = []
        with self._connect() as conn:
            for start in range(0, len(valid_indices), batch_size):
                batch = valid_indices[start : start + batch_size]
                placeholders = ", ".join("?" for _ in batch)
                rows = conn.execute(
                    f"""
                    SELECT packet_index, timestamp, src_ip, dst_ip, src_port, dst_port,
                           protocol, packet_size, tcp_flags, dns_query, dns_qtype,
                           dns_qr, http_metadata_json
                    FROM packets
                    WHERE analysis_id = ? AND packet_index IN ({placeholders})
                    ORDER BY packet_index ASC
                    """,
                    [analysis_id, *batch],
                ).fetchall()
                collected.extend(self._row_to_packet_record(row) for row in rows)

        return collected

    def analysis_exists(self, analysis_id: str) -> bool:
        """Return True if an analysis record exists in SQLite."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM analyses WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        return row is not None

    def iter_packets(
        self,
        analysis_id: str,
        *,
        batch_size: int = 500,
    ) -> Iterator[PacketRecord]:
        """Yield PacketRecord objects in batches to keep memory usage low."""
        offset = 0
        while True:
            page = self.get_packets(analysis_id, limit=batch_size, offset=offset)
            if page is None or not page.packets:
                return
            yield from page.packets
            if len(page.packets) < batch_size:
                return
            offset += batch_size

    def get_flows(self, analysis_id: str) -> list[FlowRecord]:
        """Return all stored FlowRecord items for an analysis_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT src_ip, dst_ip, src_port, dst_port, protocol,
                       packet_count, total_bytes, first_seen, last_seen
                FROM flows
                WHERE analysis_id = ?
                ORDER BY packet_count DESC, total_bytes DESC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            FlowRecord(
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                src_port=row["src_port"],
                dst_port=row["dst_port"],
                protocol=row["protocol"],
                packet_count=row["packet_count"],
                total_bytes=row["total_bytes"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
            )
            for row in rows
        ]

    def has_detection_run(self, analysis_id: str) -> bool:
        """Return True if detection has already been completed for analysis_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM detection_runs WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        return row is not None

    def save_findings(
        self,
        analysis_id: str,
        findings: list[DetectionFinding],
    ) -> None:
        """Persist findings idempotently, preventing duplicates per analysis_id."""
        completed_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            if findings:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO findings (
                        finding_id, analysis_id, finding_key, category,
                        detection_name, severity, src_ip, dst_ip,
                        first_observed, last_observed, evidence_summary,
                        packet_references_json, confidence_score, recommended_steps_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            item.finding_id,
                            item.analysis_id,
                            build_finding_key(
                                item.category,
                                item.detection_name,
                                item.src_ip,
                                item.dst_ip,
                            ),
                            item.category,
                            item.detection_name,
                            item.severity,
                            item.src_ip,
                            item.dst_ip,
                            item.first_observed,
                            item.last_observed,
                            item.evidence_summary,
                            json.dumps(item.packet_references),
                            item.confidence_score,
                            json.dumps(item.recommended_steps),
                        )
                        for item in findings
                    ],
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO detection_runs (analysis_id, completed_at)
                VALUES (?, ?)
                """,
                (analysis_id, completed_at),
            )

    def get_findings(self, analysis_id: str) -> list[DetectionFinding]:
        """Retrieve all stored DetectionFinding records for an analysis_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT finding_id, analysis_id, category, detection_name, severity,
                       src_ip, dst_ip, first_observed, last_observed,
                       evidence_summary, packet_references_json, confidence_score,
                       recommended_steps_json
                FROM findings
                WHERE analysis_id = ?
                ORDER BY
                    CASE severity
                        WHEN 'Critical' THEN 0
                        WHEN 'High' THEN 1
                        WHEN 'Medium' THEN 2
                        ELSE 3
                    END ASC,
                    confidence_score DESC,
                    category ASC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            DetectionFinding(
                finding_id=row["finding_id"],
                analysis_id=row["analysis_id"],
                category=row["category"],
                detection_name=row["detection_name"],
                severity=row["severity"],
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                first_observed=row["first_observed"],
                last_observed=row["last_observed"],
                evidence_summary=row["evidence_summary"],
                packet_references=json.loads(row["packet_references_json"]),
                confidence_score=float(row["confidence_score"]),
                recommended_steps=json.loads(row["recommended_steps_json"]),
            )
            for row in rows
        ]

    def has_investigation_run(self, analysis_id: str) -> bool:
        """Return True if investigation reconstruction has completed for analysis_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM investigation_runs WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        return row is not None

    def save_investigation(
        self,
        *,
        analysis_id: str,
        events: list[TimelineEvent],
        correlations: list[AttackCorrelation],
        stages: list[InvestigationStage],
    ) -> None:
        """Persist timeline events, correlations, and stages without duplicates."""
        completed_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            if events:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO investigation_events (
                        event_id, analysis_id, timestamp, event_category,
                        src_ip, dst_ip, protocol, severity, description,
                        related_finding_ids_json, packet_references_json, evidence_source
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            ev.event_id,
                            ev.analysis_id,
                            ev.timestamp,
                            ev.event_category,
                            ev.src_ip,
                            ev.dst_ip,
                            ev.protocol,
                            ev.severity,
                            ev.description,
                            json.dumps(ev.related_finding_ids),
                            json.dumps(ev.packet_references),
                            ev.evidence_source,
                        )
                        for ev in events
                    ],
                )

            if correlations:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO attack_correlations (
                        correlation_id, analysis_id, finding_ids_json,
                        relationship_types_json, linking_ips_json,
                        interval_start, interval_end, duration_seconds,
                        correlation_score, explanation, supporting_evidence,
                        packet_references_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            c.correlation_id,
                            c.analysis_id,
                            json.dumps(c.finding_ids),
                            json.dumps(c.relationship_types),
                            json.dumps(c.linking_ips),
                            c.interval_start,
                            c.interval_end,
                            c.duration_seconds,
                            c.correlation_score,
                            c.explanation,
                            c.supporting_evidence,
                            json.dumps(c.packet_references),
                        )
                        for c in correlations
                    ],
                )

            if stages:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO investigation_stages (
                        stage_id, analysis_id, stage_name, classification_status,
                        supporting_finding_ids_json, supporting_evidence,
                        confidence, explanation, limitations
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            s.stage_id,
                            s.analysis_id,
                            s.stage_name,
                            s.classification_status,
                            json.dumps(s.supporting_finding_ids),
                            s.supporting_evidence,
                            s.confidence,
                            s.explanation,
                            s.limitations,
                        )
                        for s in stages
                    ],
                )

            conn.execute(
                """
                INSERT OR REPLACE INTO investigation_runs (analysis_id, completed_at)
                VALUES (?, ?)
                """,
                (analysis_id, completed_at),
            )

    def get_timeline(self, analysis_id: str) -> list[TimelineEvent]:
        """Fetch stored TimelineEvent rows sorted chronologically."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT event_id, analysis_id, timestamp, event_category,
                       src_ip, dst_ip, protocol, severity, description,
                       related_finding_ids_json, packet_references_json, evidence_source
                FROM investigation_events
                WHERE analysis_id = ?
                ORDER BY
                    timestamp ASC,
                    CASE evidence_source
                        WHEN 'packet' THEN 0
                        WHEN 'flow' THEN 1
                        ELSE 2
                    END ASC,
                    event_id ASC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            TimelineEvent(
                event_id=row["event_id"],
                analysis_id=row["analysis_id"],
                timestamp=row["timestamp"],
                event_category=row["event_category"],
                src_ip=row["src_ip"],
                dst_ip=row["dst_ip"],
                protocol=row["protocol"],
                severity=row["severity"],
                description=row["description"],
                related_finding_ids=json.loads(row["related_finding_ids_json"]),
                packet_references=json.loads(row["packet_references_json"]),
                evidence_source=row["evidence_source"],
            )
            for row in rows
        ]

    def get_correlations(self, analysis_id: str) -> list[AttackCorrelation]:
        """Fetch stored AttackCorrelation records for an analysis_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT correlation_id, analysis_id, finding_ids_json,
                       relationship_types_json, linking_ips_json,
                       interval_start, interval_end, duration_seconds,
                       correlation_score, explanation, supporting_evidence,
                       packet_references_json
                FROM attack_correlations
                WHERE analysis_id = ?
                ORDER BY correlation_score DESC, interval_start ASC, correlation_id ASC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            AttackCorrelation(
                correlation_id=row["correlation_id"],
                analysis_id=row["analysis_id"],
                finding_ids=json.loads(row["finding_ids_json"]),
                relationship_types=json.loads(row["relationship_types_json"]),
                linking_ips=json.loads(row["linking_ips_json"]),
                interval_start=row["interval_start"],
                interval_end=row["interval_end"],
                duration_seconds=float(row["duration_seconds"]),
                correlation_score=float(row["correlation_score"]),
                explanation=row["explanation"],
                supporting_evidence=row["supporting_evidence"],
                packet_references=json.loads(row["packet_references_json"]),
            )
            for row in rows
        ]

    def get_stages(self, analysis_id: str) -> list[InvestigationStage]:
        """Fetch stored InvestigationStage classifications for an analysis_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT stage_id, analysis_id, stage_name, classification_status,
                       supporting_finding_ids_json, supporting_evidence,
                       confidence, explanation, limitations
                FROM investigation_stages
                WHERE analysis_id = ?
                ORDER BY id ASC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            InvestigationStage(
                stage_id=row["stage_id"],
                analysis_id=row["analysis_id"],
                stage_name=row["stage_name"],
                classification_status=row["classification_status"],
                supporting_finding_ids=json.loads(row["supporting_finding_ids_json"]),
                supporting_evidence=row["supporting_evidence"],
                confidence=float(row["confidence"]),
                explanation=row["explanation"],
                limitations=row["limitations"],
            )
            for row in rows
        ]

    def save_ai_interaction(
        self,
        *,
        interaction_id: str,
        analysis_id: str,
        interaction_type: str,
        prompt_input: str,
        response_text: str,
        cited_finding_ids: list[str],
        packet_references: list[int],
        grounding_warnings: list[str],
        provider_used: str,
        model_used: str,
        is_fallback: bool,
    ) -> None:
        """Persist a non-secret AI Q&A or explanation interaction."""
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ai_interactions (
                    interaction_id, analysis_id, interaction_type, prompt_input,
                    response_text, cited_finding_ids_json, packet_references_json,
                    grounding_warnings_json, provider_used, model_used,
                    is_fallback, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    interaction_id,
                    analysis_id,
                    interaction_type,
                    prompt_input,
                    response_text,
                    json.dumps(cited_finding_ids),
                    json.dumps(packet_references),
                    json.dumps(grounding_warnings),
                    provider_used,
                    model_used,
                    int(is_fallback),
                    created_at,
                ),
            )

    def get_ai_interactions(self, analysis_id: str) -> list[dict]:
        """Return stored non-secret AI interaction history for an analysis_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT interaction_id, analysis_id, interaction_type, prompt_input,
                       response_text, cited_finding_ids_json, packet_references_json,
                       grounding_warnings_json, provider_used, model_used,
                       is_fallback, created_at
                FROM ai_interactions
                WHERE analysis_id = ?
                ORDER BY created_at ASC
                """,
                (analysis_id,),
            ).fetchall()

        return [
            {
                "interaction_id": row["interaction_id"],
                "analysis_id": row["analysis_id"],
                "interaction_type": row["interaction_type"],
                "prompt_input": row["prompt_input"],
                "response_text": row["response_text"],
                "cited_finding_ids": json.loads(row["cited_finding_ids_json"]),
                "packet_references": json.loads(row["packet_references_json"]),
                "grounding_warnings": json.loads(row["grounding_warnings_json"]),
                "provider_used": row["provider_used"],
                "model_used": row["model_used"],
                "is_fallback": bool(row["is_fallback"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def get_ai_report(
        self,
        analysis_id: str,
        report_format: str,
    ) -> "InvestigationReportResponse | None":
        """Fetch a cached AI investigation report if present."""
        from tracenet.ai.schemas import InvestigationReportResponse

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT report_json
                FROM ai_reports
                WHERE analysis_id = ? AND report_format = ?
                """,
                (analysis_id, report_format),
            ).fetchone()
        if row is None:
            return None
        return InvestigationReportResponse.model_validate_json(row["report_json"])

    def save_ai_report(
        self,
        *,
        report_id: str,
        report: "InvestigationReportResponse",
    ) -> None:
        """Idempotently cache an investigation report per (analysis_id, report_format)."""
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ai_reports (
                    report_id, analysis_id, report_format, report_json,
                    markdown_content, provider_used, model_used,
                    is_fallback, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(analysis_id, report_format) DO UPDATE SET
                    report_id = excluded.report_id,
                    report_json = excluded.report_json,
                    markdown_content = excluded.markdown_content,
                    provider_used = excluded.provider_used,
                    model_used = excluded.model_used,
                    is_fallback = excluded.is_fallback,
                    created_at = excluded.created_at
                """,
                (
                    report_id,
                    report.analysis_id,
                    report.report_format,
                    report.model_dump_json(),
                    report.markdown_content,
                    report.provider_used,
                    report.model_used,
                    int(report.is_fallback),
                    created_at,
                ),
            )
