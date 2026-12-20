"""DNS anomaly and tunneling indicator detection rule."""

from collections import defaultdict
from dataclasses import dataclass, field

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.risk import compute_confidence, score_to_severity
from tracenet.detection.schemas import DetectionFinding
from tracenet.detection.utils import MAX_PACKET_REFERENCES, make_finding, shannon_entropy
from tracenet.pcap.schemas import FlowRecord, PacketRecord


@dataclass
class _DnsSourceState:
    total_queries: int = 0
    dst_ips: set[str] = field(default_factory=set)
    long_queries: list[str] = field(default_factory=list)
    txt_queries: int = 0
    packet_refs: list[int] = field(default_factory=list)
    base_subdomains: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    base_entropies: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    base_refs: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    first_seen: str | None = None
    last_seen: str | None = None

    def touch(self, pkt: PacketRecord) -> None:
        if len(self.packet_refs) < MAX_PACKET_REFERENCES:
            self.packet_refs.append(pkt.packet_index)
        if self.first_seen is None or pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp
        if self.last_seen is None or pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp


def _is_dns_query_packet(pkt: PacketRecord) -> bool:
    """Return True only for DNS queries (QR=0), ignoring resolver responses (QR=1)."""
    if not (pkt.src_ip and pkt.dns_query):
        return False
    if pkt.dns_qr is not None:
        return pkt.dns_qr == 0
    # Fallback for legacy DB records persisted before dns_qr extraction:
    # traffic sent from DNS service port 53/5353 to a non-service port is a response.
    if pkt.src_port in (53, 5353) and pkt.dst_port not in (53, 5353):
        return False
    return True


class DnsAnomalyDetector:
    """Detects long DNS queries, high query frequency, and tunneling heuristics."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._sources: dict[str, _DnsSourceState] = defaultdict(_DnsSourceState)

    def process_packet(self, pkt: PacketRecord) -> None:
        """Inspect DNS query packets (QR=0) for length, entropy, and query-rate anomalies."""
        if not _is_dns_query_packet(pkt):
            return
        assert pkt.src_ip is not None and pkt.dns_query is not None

        query = pkt.dns_query.strip().lower()
        state = self._sources[pkt.src_ip]
        state.total_queries += 1
        if pkt.dst_ip:
            state.dst_ips.add(pkt.dst_ip)
        state.touch(pkt)

        if pkt.dns_qtype == "TXT":
            state.txt_queries += 1

        labels = [lbl for lbl in query.split(".") if lbl]
        max_label_len = max((len(lbl) for lbl in labels), default=0)
        if (
            len(query) >= self.thresholds.dns_long_query_length
            or max_label_len >= self.thresholds.dns_long_label_length
        ):
            if len(state.long_queries) < 10:
                state.long_queries.append(query)

        if len(labels) >= 3:
            base_domain = ".".join(labels[-2:])
            subdomain = ".".join(labels[:-2])
            state.base_subdomains[base_domain].add(subdomain)
            state.base_entropies[base_domain].append(shannon_entropy(subdomain))
            if len(state.base_refs[base_domain]) < MAX_PACKET_REFERENCES:
                state.base_refs[base_domain].append(pkt.packet_index)

    def finalize(
        self,
        analysis_id: str,
        flows: list[FlowRecord],
    ) -> list[DetectionFinding]:
        """Emit findings for DNS tunneling heuristics and high-frequency querying."""
        del flows
        findings: list[DetectionFinding] = []

        for src_ip, state in self._sources.items():
            if state.first_seen is None or state.last_seen is None:
                continue

            primary_dst = sorted(state.dst_ips)[0] if len(state.dst_ips) == 1 else None

            # Evaluate tunneling indicators: unusually long names or high-entropy unique subdomains
            tunnel_domain: str | None = None
            tunnel_sub_count = 0
            tunnel_avg_entropy = 0.0
            for base_domain, subs in state.base_subdomains.items():
                entropies = state.base_entropies[base_domain]
                avg_ent = sum(entropies) / max(len(entropies), 1)
                if (
                    len(subs) >= self.thresholds.dns_tunnel_min_unique_subdomains
                    and avg_ent >= self.thresholds.dns_tunnel_entropy_threshold
                ):
                    if len(subs) > tunnel_sub_count:
                        tunnel_domain = base_domain
                        tunnel_sub_count = len(subs)
                        tunnel_avg_entropy = avg_ent

            if state.long_queries or tunnel_domain is not None:
                signals = int(bool(state.long_queries)) + int(tunnel_domain is not None)
                points = 45 + (15 if state.long_queries else 0) + (20 if tunnel_domain else 0)
                if state.txt_queries >= 3:
                    points += 10
                evidence_parts: list[str] = []
                if state.long_queries:
                    evidence_parts.append(
                        f"{len(state.long_queries)} unusually long DNS query name(s) "
                        f"(sample: '{state.long_queries[0][:64]}')"
                    )
                if tunnel_domain is not None:
                    evidence_parts.append(
                        f"{tunnel_sub_count} unique subdomains under '{tunnel_domain}' "
                        f"with average Shannon entropy {tunnel_avg_entropy:.2f}"
                    )

                refs = (
                    state.base_refs[tunnel_domain]
                    if tunnel_domain is not None
                    else state.packet_refs
                )
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="dns_anomaly",
                        detection_name="Potential DNS Tunneling Indicators",
                        severity=score_to_severity(min(points, 95)),
                        src_ip=src_ip,
                        dst_ip=primary_dst,
                        first_observed=state.first_seen,
                        last_observed=state.last_seen,
                        evidence_summary=(
                            f"Host {src_ip} exhibited DNS tunneling indicators: "
                            + "; ".join(evidence_parts)
                            + ". Note: CDN/anti-spam/telemetry subdomains can also use long encoded labels."
                        ),
                        packet_references=refs,
                        confidence_score=compute_confidence(
                            matched_signals=signals,
                            total_signals=2,
                            volume_ratio=max(
                                len(state.long_queries) / 3,
                                tunnel_sub_count / self.thresholds.dns_tunnel_min_unique_subdomains,
                            ),
                        ),
                        recommended_steps=[
                            f"Inspect process and DNS client logs on {src_ip} for the queried domains.",
                            "Verify whether the base domain belongs to legitimate security/CDN telemetry.",
                            "Check DNS response TXT/CNAME sizes for bidirectional covert data transfer.",
                        ],
                    )
                )

            if state.total_queries >= self.thresholds.dns_high_frequency_count:
                points = 38 + min(30, state.total_queries - self.thresholds.dns_high_frequency_count)
                findings.append(
                    make_finding(
                        analysis_id=analysis_id,
                        category="dns_anomaly",
                        detection_name="High-Frequency DNS Query Activity",
                        severity=score_to_severity(points),
                        src_ip=src_ip,
                        dst_ip=primary_dst,
                        first_observed=state.first_seen,
                        last_observed=state.last_seen,
                        evidence_summary=(
                            f"Host {src_ip} issued {state.total_queries} DNS queries "
                            f"(threshold: {self.thresholds.dns_high_frequency_count})."
                        ),
                        packet_references=state.packet_refs,
                        confidence_score=compute_confidence(
                            matched_signals=1,
                            total_signals=2,
                            volume_ratio=state.total_queries / self.thresholds.dns_high_frequency_count,
                        ),
                        recommended_steps=[
                            f"Determine which application on {src_ip} generated the DNS burst.",
                            "Check for NXDOMAIN failures indicating DGA or misconfigured services.",
                        ],
                    )
                )

        return findings
