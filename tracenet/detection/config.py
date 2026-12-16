"""Configurable thresholds for the Phase 3 threat detection engine."""

from pydantic import BaseModel, Field


class DetectionThresholds(BaseModel):
    """Rule thresholds used for transparent, deterministic threat detection."""

    # Port scan detection
    port_scan_min_unique_ports: int = Field(default=15, ge=2)
    syn_scan_min_unique_ports: int = Field(default=10, ge=2)
    syn_scan_max_ack_ratio: float = Field(default=0.2, ge=0.0, le=1.0)

    # Brute-force detection (protocol-specific HTTP auth telemetry)
    brute_force_min_http_auth_attempts: int = Field(default=5, ge=2)
    brute_force_min_http_failures: int = Field(default=4, ge=2)

    # DNS anomaly detection
    dns_long_query_length: int = Field(default=50, ge=15)
    dns_long_label_length: int = Field(default=30, ge=10)
    dns_high_frequency_count: int = Field(default=20, ge=3)
    dns_tunnel_min_unique_subdomains: int = Field(default=8, ge=3)
    dns_tunnel_entropy_threshold: float = Field(default=3.4, ge=1.0, le=8.0)

    # C2 communication / beaconing detection
    c2_min_connections: int = Field(default=5, ge=3)
    c2_min_mean_interval_sec: float = Field(default=1.0, ge=0.1)
    c2_max_cv: float = Field(default=0.25, ge=0.0, le=1.0)

    # Data exfiltration detection
    exfil_min_outbound_bytes: int = Field(default=500_000, ge=1024)
    exfil_min_asymmetry_ratio: float = Field(default=3.0, ge=1.0)

    # ICMP anomaly detection
    icmp_high_volume_count: int = Field(default=30, ge=5)
    icmp_sweep_min_targets: int = Field(default=10, ge=3)
    icmp_large_payload_bytes: int = Field(default=200, ge=64)
    icmp_large_payload_count: int = Field(default=5, ge=2)
