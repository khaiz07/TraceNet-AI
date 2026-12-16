"""Pydantic schemas for network threat detection findings and risk summaries."""

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low"]


class DetectionFinding(BaseModel):
    """Single traceable threat detection finding derived from stored PCAP evidence."""

    finding_id: str
    analysis_id: str
    category: str
    detection_name: str
    severity: SeverityLevel
    src_ip: str | None = None
    dst_ip: str | None = None
    first_observed: str
    last_observed: str
    evidence_summary: str
    packet_references: list[int] = Field(default_factory=list)
    confidence_score: float = Field(ge=0.0, le=1.0)
    recommended_steps: list[str] = Field(default_factory=list)


class DetectionsResponse(BaseModel):
    """Response returned by GET /api/detections/{analysis_id}."""

    analysis_id: str
    total_findings: int
    findings: list[DetectionFinding] = Field(default_factory=list)


class DetectionSummaryResponse(BaseModel):
    """Response returned by GET /api/detections/{analysis_id}/summary."""

    analysis_id: str
    total_findings: int
    highest_severity: Literal["Critical", "High", "Medium", "Low", "None"]
    overall_risk_score: int = Field(ge=0, le=100)
    severity_counts: dict[SeverityLevel, int]
    category_counts: dict[str, int] = Field(default_factory=dict)
    affected_source_ips: list[str] = Field(default_factory=list)
    affected_destination_ips: list[str] = Field(default_factory=list)
