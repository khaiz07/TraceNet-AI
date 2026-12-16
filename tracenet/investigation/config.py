"""Configurable thresholds for timeline construction and attack correlation."""

from pydantic import BaseModel, Field


class CorrelationConfig(BaseModel):
    """Thresholds controlling investigation timeline size and finding correlation."""

    temporal_proximity_seconds: float = Field(default=300.0, ge=1.0)
    min_correlation_score: float = Field(default=0.35, ge=0.0, le=1.0)
    max_flow_timeline_events: int = Field(default=50, ge=1)
    max_packet_timeline_events: int = Field(default=60, ge=1)
