"""Pydantic schemas for AI-assisted investigation requests, responses, and context."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.schemas import (
    AttackCorrelation,
    InvestigationStage,
    TimelineEvent,
)
from tracenet.pcap.schemas import FlowRecord, PacketRecord, TrafficSummary


class LLMMessage(BaseModel):
    """Single prompt message exchanged with an LLM provider."""

    role: Literal["system", "user", "assistant"]
    content: str


class LLMResponse(BaseModel):
    """Normalized completion payload returned by any LLMProvider."""

    content: str
    provider: str
    model: str
    is_fallback: bool = False
    usage: dict[str, int] = Field(default_factory=dict)


class EvidenceBundle(BaseModel):
    """Bounded, sanitized evidence context derived from SQLite records."""

    analysis_id: str
    filename: str
    file_size_bytes: int = 0
    capture_start: str | None = None
    capture_end: str | None = None
    summary: TrafficSummary
    top_flows: list[FlowRecord] = Field(default_factory=list)
    findings: list[DetectionFinding] = Field(default_factory=list)
    correlations: list[AttackCorrelation] = Field(default_factory=list)
    stages: list[InvestigationStage] = Field(default_factory=list)
    timeline_highlights: list[TimelineEvent] = Field(default_factory=list)
    targeted_packets: list[PacketRecord] = Field(default_factory=list)
    retrieved_packet_indices: list[int] = Field(default_factory=list)
    known_ips: list[str] = Field(default_factory=list)


class FindingExplanationRequest(BaseModel):
    """Request payload for explaining detected threats in a capture."""

    finding_id: str | None = None
    include_packet_context: bool = True


class FindingExplanationResponse(BaseModel):
    """Evidence-grounded explanation of one or all detection findings."""

    analysis_id: str
    finding_id: str | None = None
    explanation: str
    cited_finding_ids: list[str] = Field(default_factory=list)
    packet_references: list[int] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    grounding_warnings: list[str] = Field(default_factory=list)
    provider_used: str
    model_used: str
    is_fallback: bool = False


class InvestigationQuestionRequest(BaseModel):
    """Natural-language analyst question scoped to a stored PCAP analysis."""

    question: str = Field(..., min_length=3, max_length=1000)

    @field_validator("question")
    @classmethod
    def _validate_non_blank_question(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 3:
            raise ValueError("Question must contain at least 3 non-whitespace characters.")
        return stripped


class InvestigationQuestionResponse(BaseModel):
    """Grounded natural-language response to an analyst question."""

    analysis_id: str
    question: str
    answer: str
    cited_finding_ids: list[str] = Field(default_factory=list)
    packet_references: list[int] = Field(default_factory=list)
    confidence_note: str
    uncertainties: list[str] = Field(default_factory=list)
    grounding_warnings: list[str] = Field(default_factory=list)
    provider_used: str
    model_used: str
    is_fallback: bool = False


class AttackProgressionResponse(BaseModel):
    """AI-assisted progression assessment preserving cautious stage boundaries."""

    analysis_id: str
    progression_summary: str
    observed_stages: list[InvestigationStage] = Field(default_factory=list)
    correlations_count: int = 0
    uncertainties: list[str] = Field(default_factory=list)
    grounding_warnings: list[str] = Field(default_factory=list)
    provider_used: str
    model_used: str
    is_fallback: bool = False


class InvestigationReportResponse(BaseModel):
    """Structured investigation report available in JSON or Markdown."""

    analysis_id: str
    report_format: Literal["json", "markdown"] = "json"
    title: str
    executive_overview: str
    observed_facts: list[str] = Field(default_factory=list)
    findings_summary: list[str] = Field(default_factory=list)
    attack_progression: list[str] = Field(default_factory=list)
    observed_packet_references: list[int] = Field(default_factory=list)
    evidence_references: dict[str, list[int]] = Field(default_factory=dict)
    uncertainties_and_limitations: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    markdown_content: str = ""
    grounding_warnings: list[str] = Field(default_factory=list)
    provider_used: str
    model_used: str
    is_fallback: bool = False


class GroundingValidationResult(BaseModel):
    """Result of checking AI output references against a retrieved EvidenceBundle.

    Note: Reference validation verifies only whether cited IDs, packet numbers,
    and IP addresses appear in the retrieved evidence bundle; it does not
    semantically verify causal reasoning or factual correctness.
    """

    is_valid: bool
    valid_finding_ids: list[str] = Field(default_factory=list)
    ungrounded_finding_ids: list[str] = Field(default_factory=list)
    valid_correlation_ids: list[str] = Field(default_factory=list)
    ungrounded_correlation_ids: list[str] = Field(default_factory=list)
    valid_packet_refs: list[int] = Field(default_factory=list)
    ungrounded_packet_refs: list[int] = Field(default_factory=list)
    valid_ips: list[str] = Field(default_factory=list)
    ungrounded_ips: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    preserved_uncertainties: list[str] = Field(default_factory=list)
    validation_scope_note: str = (
        "Reference validation checks only whether cited finding IDs, correlation IDs, "
        "packet indices, and IP addresses exist in the retrieved EvidenceBundle; "
        "it does not guarantee semantic or causal correctness."
    )
