"""Streaming accumulator for traffic summaries and 5-tuple network flows."""

from collections import Counter, defaultdict
from dataclasses import dataclass

from tracenet.pcap.schemas import (
    FlowRecord,
    PacketRecord,
    TopIpStat,
    TopPortStat,
    TrafficSummary,
)

FlowKey = tuple[str | None, str | None, int | None, int | None, str]


@dataclass
class _IpCounter:
    packets_sent: int = 0
    packets_received: int = 0
    total_bytes: int = 0


@dataclass
class _PortCounter:
    packet_count: int = 0
    total_bytes: int = 0


@dataclass
class _FlowAccumulator:
    packet_count: int
    total_bytes: int
    first_seen: str
    last_seen: str


class TrafficAccumulator:
    """Incrementally aggregates packet statistics and communication flows."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.total_bytes = 0
        self._src_ips: set[str] = set()
        self._dst_ips: set[str] = set()
        self._protocols: Counter[str] = Counter()
        self._ip_stats: dict[str, _IpCounter] = defaultdict(_IpCounter)
        self._dst_ports: dict[tuple[int, str], _PortCounter] = defaultdict(_PortCounter)
        self._flows: dict[FlowKey, _FlowAccumulator] = {}

    def add_packet(self, packet: PacketRecord) -> None:
        """Update summary counters and flow state with one extracted packet."""
        self.total_packets += 1
        self.total_bytes += packet.packet_size
        self._protocols[packet.protocol] += 1

        if packet.src_ip:
            self._src_ips.add(packet.src_ip)
            src_stat = self._ip_stats[packet.src_ip]
            src_stat.packets_sent += 1
            src_stat.total_bytes += packet.packet_size

        if packet.dst_ip:
            self._dst_ips.add(packet.dst_ip)
            dst_stat = self._ip_stats[packet.dst_ip]
            dst_stat.packets_received += 1
            if packet.dst_ip != packet.src_ip:
                dst_stat.total_bytes += packet.packet_size

        if packet.dst_port is not None:
            port_stat = self._dst_ports[(packet.dst_port, packet.protocol)]
            port_stat.packet_count += 1
            port_stat.total_bytes += packet.packet_size

        flow_key: FlowKey = (
            packet.src_ip,
            packet.dst_ip,
            packet.src_port,
            packet.dst_port,
            packet.protocol,
        )
        existing_flow = self._flows.get(flow_key)
        if existing_flow is None:
            self._flows[flow_key] = _FlowAccumulator(
                packet_count=1,
                total_bytes=packet.packet_size,
                first_seen=packet.timestamp,
                last_seen=packet.timestamp,
            )
        else:
            existing_flow.packet_count += 1
            existing_flow.total_bytes += packet.packet_size
            if packet.timestamp < existing_flow.first_seen:
                existing_flow.first_seen = packet.timestamp
            if packet.timestamp > existing_flow.last_seen:
                existing_flow.last_seen = packet.timestamp

    def build_summary(self, top_n: int = 10) -> TrafficSummary:
        """Return the finalized TrafficSummary from accumulated packets."""
        top_ips = [
            TopIpStat(
                ip=ip,
                packets_sent=stat.packets_sent,
                packets_received=stat.packets_received,
                total_packets=stat.packets_sent + stat.packets_received,
                total_bytes=stat.total_bytes,
            )
            for ip, stat in self._ip_stats.items()
        ]
        top_ips.sort(key=lambda item: (item.total_packets, item.total_bytes), reverse=True)

        top_ports = [
            TopPortStat(
                port=port,
                protocol=protocol,
                packet_count=stat.packet_count,
                total_bytes=stat.total_bytes,
            )
            for (port, protocol), stat in self._dst_ports.items()
        ]
        top_ports.sort(key=lambda item: (item.packet_count, item.total_bytes), reverse=True)

        return TrafficSummary(
            total_packets=self.total_packets,
            total_bytes=self.total_bytes,
            unique_src_ips=len(self._src_ips),
            unique_dst_ips=len(self._dst_ips),
            protocol_distribution=dict(self._protocols.most_common()),
            top_communicating_ips=top_ips[:top_n],
            top_destination_ports=top_ports[:top_n],
        )

    def build_flows(self) -> list[FlowRecord]:
        """Return aggregated communication flows sorted by packet count descending."""
        flows = [
            FlowRecord(
                src_ip=key[0],
                dst_ip=key[1],
                src_port=key[2],
                dst_port=key[3],
                protocol=key[4],
                packet_count=acc.packet_count,
                total_bytes=acc.total_bytes,
                first_seen=acc.first_seen,
                last_seen=acc.last_seen,
            )
            for key, acc in self._flows.items()
        ]
        flows.sort(key=lambda item: (item.packet_count, item.total_bytes), reverse=True)
        return flows
