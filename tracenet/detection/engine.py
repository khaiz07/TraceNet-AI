"""Orchestrator running all modular detection rules against stored PCAP data."""

from tracenet.detection.config import DetectionThresholds
from tracenet.detection.rules.brute_force import BruteForceDetector
from tracenet.detection.rules.c2_beaconing import C2BeaconingDetector
from tracenet.detection.rules.data_exfiltration import DataExfiltrationDetector
from tracenet.detection.rules.dns_anomaly import DnsAnomalyDetector
from tracenet.detection.rules.icmp_anomaly import IcmpAnomalyDetector
from tracenet.detection.rules.port_scan import PortScanDetector
from tracenet.detection.rules.suspicious_http import SuspiciousHttpDetector
from tracenet.detection.schemas import DetectionFinding
from tracenet.storage.database import InvestigationStore

_SEVERITY_SORT_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


class DetectionEngine:
    """Runs all evidence-based threat detectors over SQLite-stored packets and flows."""

    def __init__(self, thresholds: DetectionThresholds | None = None) -> None:
        self.thresholds = thresholds or DetectionThresholds()

    def analyze(
        self,
        store: InvestigationStore,
        analysis_id: str,
    ) -> list[DetectionFinding]:
        """Stream packets and flows from SQLite, run all detectors, and return findings."""
        detectors = [
            PortScanDetector(self.thresholds),
            BruteForceDetector(self.thresholds),
            DnsAnomalyDetector(self.thresholds),
            C2BeaconingDetector(self.thresholds),
            DataExfiltrationDetector(self.thresholds),
            SuspiciousHttpDetector(),
            IcmpAnomalyDetector(self.thresholds),
        ]

        for pkt in store.iter_packets(analysis_id, batch_size=500):
            for detector in detectors:
                detector.process_packet(pkt)

        flows = store.get_flows(analysis_id)
        findings: list[DetectionFinding] = []
        for detector in detectors:
            findings.extend(detector.finalize(analysis_id, flows))

        findings.sort(
            key=lambda item: (
                _SEVERITY_SORT_ORDER[item.severity],
                -item.confidence_score,
                item.category,
            )
        )
        return findings
