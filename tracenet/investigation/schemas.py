"""Pydantic schemas for timelines, correlations, attack stages, and narratives."""

from typing import Literal

from pydantic import BaseModel, Field

from tracenet.detection.schemas import SeverityLevel

EvidenceSource = Literal["packet", "flow", "detection_finding"]
StageClassificationStatus = Literal[
    "Observed Activity",
    "Potential Attack Stage",
    "Insufficient Evidence",
    "Confirmed",
]


class TimelineEvent(BaseModel):
    """Chronological event reconstructed from packet, flow, or detection evidence."""

    event_id: str
    analysis_id: str
    timestamp: str
    event_category: str
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    severity: SeverityLevel | None = None
    description: str
    related_finding_ids: list[str] = Field(default_factory=list)
    packet_references: list[int] = Field(default_factory=list)
    evidence_source: EvidenceSource


class AttackCorrelation(BaseModel):
    """Evidence-backed relationship connecting two suspicious detection findings."""

    correlation_id: str
    analysis_id: str
    finding_ids: list[str]
    relationship_types: list[str]
    linking_ips: list[str]
    interval_start: str
    interval_end: str
    duration_seconds: float = Field(ge=0.0)
    correlation_score: float = Field(ge=0.0, le=1.0)
    explanation: str
    supporting_evidence: str
    packet_references: list[int] = Field(default_factory=list)


class InvestigationStage(BaseModel):
    """Cautious classification of observed activity into a potential attack stage."""

    stage_id: str
    analysis_id: str
    stage_name: str
    classification_status: StageClassificationStatus = "Observed Activity"
    supporting_finding_ids: list[str] = Field(default_factory=list)
    supporting_evidence: str
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str
    limitations: str


class InvestigationNarrative(BaseModel):
    """Deterministic investigation narrative separating facts, detections, and hypotheses."""

    overview: str
    observed_facts: list[str] = Field(default_factory=list)
    detection_conclusions: list[str] = Field(default_factory=list)
    possible_interpretations: list[str] = Field(default_factory=list)
    chronological_sequence: list[str] = Field(default_factory=list)
    related_activities: list[str] = Field(default_factory=list)
    potential_stages: list[str] = Field(default_factory=list)
    important_source_ips: list[str] = Field(default_factory=list)
    important_destination_ips: list[str] = Field(default_factory=list)
    evidence_references: dict[str, list[int]] = Field(default_factory=dict)
    uncertainties_and_limitations: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)


class InvestigationTimelineResponse(BaseModel):
    """Response returned by GET /api/investigations/{analysis_id}/timeline."""

    analysis_id: str
    total_events: int
    events: list[TimelineEvent] = Field(default_factory=list)


class InvestigationCorrelationsResponse(BaseModel):
    """Response returned by GET /api/investigations/{analysis_id}/correlations."""

    analysis_id: str
    total_correlations: int
    correlations: list[AttackCorrelation] = Field(default_factory=list)


class InvestigationReconstructionResponse(BaseModel):
    """Response returned by GET /api/investigations/{analysis_id}/reconstruction."""

    analysis_id: str
    timeline_event_count: int
    correlation_count: int
    stage_count: int
    stages: list[InvestigationStage] = Field(default_factory=list)
    correlations: list[AttackCorrelation] = Field(default_factory=list)
    timeline_highlights: list[TimelineEvent] = Field(default_factory=list)
    narrative: InvestigationNarrative


class InvestigationSummaryResponse(BaseModel):
    """Response returned by GET /api/investigations/{analysis_id}/summary."""

    analysis_id: str
    overview: str
    observed_facts: list[str] = Field(default_factory=list)
    detection_conclusions: list[str] = Field(default_factory=list)
    possible_interpretations: list[str] = Field(default_factory=list)
    potential_stages: list[InvestigationStage] = Field(default_factory=list)
    important_source_ips: list[str] = Field(default_factory=list)
    important_destination_ips: list[str] = Field(default_factory=list)
    evidence_references: dict[str, list[int]] = Field(default_factory=dict)
    uncertainties_and_limitations: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
