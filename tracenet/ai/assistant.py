"""AI investigation service coordinating context, providers, fallback, and grounding."""

from datetime import datetime, timezone
import ipaddress
import re
from typing import Literal

import httpx

from tracenet.ai.config import AIConfig
from tracenet.ai.context import EvidenceContextBuilder
from tracenet.ai.grounding import (
    _FINDING_ID_RE,
    _INDEX_REF_RE,
    _PACKET_WORD_RE,
    _PKT_LIST_RE,
    _PKT_MENTION_RE,
    GroundingValidator,
    _extract_packet_refs_from_text,
    _valid_ipv4,
    clean_limitation_item,
    clean_limitation_list,
)
from tracenet.ai.prompts import (
    build_explanation_prompts,
    build_progression_prompts,
    build_question_prompts,
    build_report_prompts,
)
from tracenet.ai.providers import (
    AIProviderRequestError,
    LLMProvider,
    create_llm_provider,
)
from tracenet.ai.schemas import (
    AttackProgressionResponse,
    EvidenceBundle,
    FindingExplanationResponse,
    InvestigationQuestionResponse,
    InvestigationReportResponse,
)
from tracenet.detection.schemas import DetectionFinding
from tracenet.investigation.narrative import build_narrative
from tracenet.pcap.schemas import PcapSummaryResponse
from tracenet.storage.database import InvestigationStore

_IPV4_RE = re.compile(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d)")

_FALSE_POSITIVE_NOTES: dict[str, str] = {
    "port_scan": "Authorized vulnerability scanners, service health checks, or load-balancer probes can resemble port scanning.",
    "brute_force": "Misconfigured automation scripts, expired cached credentials, or QA load tests can trigger repeated HTTP 401/403 responses.",
    "dns_anomaly": "CDN telemetry, anti-spam lookups, or microservice health checks can produce long or frequent DNS queries.",
    "c2_beaconing": "Legitimate heartbeat agents, monitoring pollers, or scheduled webhooks often communicate at fixed intervals.",
    "data_exfiltration": "Authorized cloud backups, software artifact uploads, or media transfers can produce large outbound byte volumes.",
    "suspicious_http": "Benign query parameters, security scanners, or penetration tests can contain syntax matching web attack patterns.",
    "icmp_anomaly": "Continuous network reachability diagnostics (`ping -t`) or path-MTU tests can generate high or large ICMP traffic.",
}

_UNANSWERABLE_MARKERS: list[tuple[tuple[str, ...], str]] = [
    (
        ("decrypt", "https payload", "tls payload", "ssl payload", "encrypted payload"),
        "Encrypted TLS/HTTPS, SSH, or DoH payloads are not decrypted in PCAP metadata.",
    ),
    (
        ("process", "pid", "executable", "binary", "service name", "malware name"),
        "Passive network captures do not record endpoint process IDs, executable paths, or local binaries.",
    ),
    (
        ("username", "password", "credential", "who logged in"),
        "Authentication usernames/credentials are unavailable unless present in unencrypted metadata; host/IAM logs are required.",
    ),
    (
        ("did it succeed", "was it compromised", "did execution succeed", "breach confirmed"),
        "Network packet telemetry alone cannot confirm endpoint execution, credential validity, or compromise outcome without host/EDR logs.",
    ),
]


_SECTION_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}\s*(.+?)\s*$")
_DUPLICATE_SECTION_TITLES = {
    "executive overview",
    "executive summary",
    "observed facts",
    "detection findings",
    "correlated sequences",
    "potential attack stages",
    "potential attack progression",
    "attack progression",
    "evidence references",
    "uncertainties and limitations",
    "limitations",
    "uncertainties",
    "recommended actions",
    "recommended verification steps",
    "recommended next steps",
    "tracenet ai investigation report",
}


_EMPTY_PLACEHOLDER_LINE_RE = re.compile(
    r"^\s*(?:[-*•—–]+|(?:[-*•]+|\d+[.)])\s*(?:[-*•—–:`\*]+|\(?\s*(?:n/?a|none|null|unknown|not\s+applicable|not\s+available)\s*\)?\.?)?)\s*$",
    re.IGNORECASE,
)
_LIMITATIONS_HEADING_RE = re.compile(
    r"^\s*(?:#{1,6}\s*)?(?:\*{1,2})?"
    r"(?:(?:explicit\s+)?(?:uncertainties|limitations)(?:\s*(?:&|and|,)\s*(?:uncertainties|limitations|telemetry\s+gaps|missing\s+telemetry|gaps))*)"
    r"(?:\s*[:*])*\s*$",
    re.IGNORECASE,
)
_ANY_HEADING_RE = re.compile(
    r"^\s*(?:#{1,6}\s+\S|[A-Z][A-Za-z0-9 &/\-]{2,60}:\s*$|\*{2}[^*\n]+:\*{2}\s*$|\*{2}[^*\n]+\*{2}:\s*$)"
)


def _has_dns_evidence(bundle: EvidenceBundle) -> bool:
    """Return True when the EvidenceBundle contains observed DNS protocol or query telemetry."""
    if "DNS" in bundle.summary.protocol_distribution:
        return True
    if any(f.category == "dns_anomaly" for f in bundle.findings):
        return True
    return any(
        pkt.dns_query is not None or pkt.dst_port in (53, 5353) or pkt.src_port in (53, 5353)
        for pkt in bundle.targeted_packets
    )


def _build_evidence_based_limitations(bundle: EvidenceBundle) -> list[str]:
    """Build concise, capture-grounded limitations without inventing unconfirmed threats."""
    items = [
        "Endpoint process/PID information is unavailable from passive PCAP evidence alone, and host compromise or malware execution cannot be confirmed without host/EDR logs.",
        "Encrypted HTTPS/TLS, SSH, and DoH payloads cannot be inspected without decryption; standard UDP/TCP port 53 DNS is plaintext and unencrypted. Activity outside the capture window is unobserved.",
    ]
    if _has_dns_evidence(bundle):
        has_dns_domains = any(pkt.dns_query for pkt in bundle.targeted_packets)
        if has_dns_domains:
            items.append(
                "DNS query names, types, and QR flags are extracted from retrieved packet records; DNS response codes (RCODE/NXDOMAIN) are not stored in packet metadata, so response-code analysis is incomplete."
            )
        else:
            items.append(
                "DNS packet records were not included in the retrieved context sample; query names and response codes (RCODE/NXDOMAIN) could not be inspected from the omitted packets."
            )
    for stage in bundle.stages:
        cleaned = clean_limitation_item(stage.limitations)
        if cleaned:
            items.append(cleaned)
    return clean_limitation_list(items, fallback_items=items)


_UNVERIFIED_IP_STATEMENT = (
    "An unverified IP address claim was removed because it could not be confirmed "
    "from the available evidence bundle; refer to Observed Facts and Detection Findings "
    "for verified host addresses."
)
_SENTENCE_SPLIT_RE = re.compile(r"(\n+|(?<=[.!?])\s+)")


def _enforce_ip_grounding_on_text(
    text: str,
    *,
    bundle: EvidenceBundle,
    known_ips: set[str],
) -> tuple[str, dict[str, str], list[str]]:
    """Validate IPv4 addresses in text against known_ips; correct only unambiguous finding matches.

    Returns (sanitized_text, corrections_map, unresolved_ungrounded_ips).
    """
    if not text:
        return text, {}, []

    findings_by_id = {f.finding_id: f for f in bundle.findings}
    corrections: dict[str, str] = {}
    unresolved: set[str] = set()

    parts = _SENTENCE_SPLIT_RE.split(text)
    updated_parts: list[str] = []

    for part in parts:
        if not part or _SENTENCE_SPLIT_RE.fullmatch(part):
            updated_parts.append(part)
            continue

        part_ips = {
            valid_ip
            for raw_ip in _IPV4_RE.findall(part)
            if (valid_ip := _valid_ipv4(raw_ip)) is not None
        }
        bad_ips = sorted(part_ips - known_ips)
        if not bad_ips:
            updated_parts.append(part)
            continue

        valid_in_part = part_ips & known_ips
        cited_fids = {
            fid
            for fid in _FINDING_ID_RE.findall(part)
            if fid in findings_by_id
        }

        # Correct ONLY when a single explicit finding_id in this sentence leaves
        # exactly one unmentioned structured endpoint IP and one ungrounded IP.
        replacement: str | None = None
        if len(bad_ips) == 1 and len(cited_fids) == 1:
            finding = findings_by_id[next(iter(cited_fids))]
            finding_ips = {ip for ip in (finding.src_ip, finding.dst_ip) if ip}
            remaining = finding_ips - valid_in_part
            if len(remaining) == 1:
                candidate = next(iter(remaining))
                if candidate in known_ips:
                    replacement = candidate

        if replacement is not None:
            bad_ip = bad_ips[0]
            corrections[bad_ip] = replacement
            re_bad = re.compile(rf"(?<!\d){re.escape(bad_ip)}(?!\d)")
            updated_parts.append(re_bad.sub(replacement, part))
        else:
            unresolved.update(bad_ips)
            updated_parts.append(_UNVERIFIED_IP_STATEMENT)

    return "".join(updated_parts), corrections, sorted(unresolved)


def _enforce_ip_grounding_on_items(
    items: list[str],
    *,
    bundle: EvidenceBundle,
    known_ips: set[str],
) -> tuple[list[str], dict[str, str], list[str]]:
    """Apply IP grounding enforcement uniformly across a list of report section bullets."""
    sanitized_items: list[str] = []
    all_corrections: dict[str, str] = {}
    all_unresolved: set[str] = set()

    for item in items:
        clean_item, corr_map, unres = _enforce_ip_grounding_on_text(
            item,
            bundle=bundle,
            known_ips=known_ips,
        )
        sanitized_items.append(clean_item)
        all_corrections.update(corr_map)
        all_unresolved.update(unres)

    return sanitized_items, all_corrections, sorted(all_unresolved)


def _scrub_ungrounded_packet_refs(
    text: str,
    *,
    valid_refs: set[int],
    ungrounded_refs: set[int],
) -> str:
    """Remove ungrounded packet citations from displayed prose while preserving valid refs."""
    if not ungrounded_refs:
        return text

    def _replace_list(match: re.Match[str]) -> str:
        raw_list = match.group(1)
        nums = [
            int(tok)
            for raw_tok in raw_list.split(",")
            if (tok := raw_tok.strip(" \t\r\n*`#")).isdigit()
        ]
        if not any(n in ungrounded_refs for n in nums):
            return match.group(0)
        kept = [n for n in nums if n in valid_refs and n not in ungrounded_refs]
        bracket_start = match.group(0).rfind("[")
        prefix = match.group(0)[:bracket_start]
        if kept:
            return f"{prefix}[{', '.join(str(n) for n in kept)}]"
        return f"{prefix}[none verified in EvidenceBundle]"

    scrubbed = _PKT_LIST_RE.sub(_replace_list, text)

    def _replace_mention(match: re.Match[str]) -> str:
        full = match.group(0)
        group_str = match.group(1)
        nums = [int(n) for n in re.findall(r"\d+", group_str)]
        if not any(n in ungrounded_refs for n in nums):
            return full
        kept = [n for n in nums if n in valid_refs and n not in ungrounded_refs]
        if not kept:
            return "[unverified packet reference removed]"
        label_prefix = full[: match.start(1) - match.start(0)]
        has_hash = "#" in group_str
        formatted_kept = ", ".join(f"#{n}" if has_hash else str(n) for n in kept)
        return f"{label_prefix}{formatted_kept}"

    scrubbed = _PKT_MENTION_RE.sub(_replace_mention, scrubbed)

    def _replace_index(match: re.Match[str]) -> str:
        num = int(match.group(1))
        if num in ungrounded_refs:
            return "[unverified packet reference removed]"
        return match.group(0)

    lines_out: list[str] = []
    for line in scrubbed.splitlines():
        if _PACKET_WORD_RE.search(line):
            lines_out.append(_INDEX_REF_RE.sub(_replace_index, line))
        else:
            lines_out.append(line)
    return "\n".join(lines_out)


def _clean_ai_prose_text(text: str, *, fallback_limitations: list[str] | None = None) -> str:
    """Strip empty bullet lines and backfill empty Uncertainties & Limitations prose sections."""
    filtered: list[str] = []
    for line in text.splitlines():
        if _EMPTY_PLACEHOLDER_LINE_RE.match(line):
            continue
        filtered.append(line)

    result: list[str] = []
    idx = 0
    while idx < len(filtered):
        line = filtered[idx]
        if _LIMITATIONS_HEADING_RE.match(line):
            j = idx + 1
            body_lines: list[str] = []
            while j < len(filtered) and not _ANY_HEADING_RE.match(filtered[j]):
                if filtered[j].strip():
                    body_lines.append(filtered[j])
                j += 1
            result.append(line)
            if body_lines:
                result.extend(filtered[idx + 1 : j])
            elif fallback_limitations:
                for lim in fallback_limitations[:4]:
                    result.append(f"- {lim}")
            idx = j
        else:
            result.append(line)
            idx += 1

    return re.sub(r"\n{3,}", "\n\n", "\n".join(result)).strip()


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _dedupe_limitations(
    items: list[str],
    *,
    fallback_items: list[str] | None = None,
) -> list[str]:
    """Normalize, clean, and deduplicate limitations using the shared grounding helper."""
    return clean_limitation_list(items, fallback_items=fallback_items)


def _sanitize_executive_overview(text: str) -> str:
    """Strip Markdown section headings and collapse multi-paragraph prose into one paragraph."""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        match = _SECTION_HEADING_LINE_RE.match(line)
        if match:
            heading_text = match.group(1).strip().strip("*`:")
            canonical = re.sub(r"^\d+[\.\)]\s*", "", heading_text).strip().lower()
            if canonical in _DUPLICATE_SECTION_TITLES:
                continue
            cleaned_lines.append(f"**{heading_text}**")
        else:
            cleaned_lines.append(line)
    collapsed = re.sub(r"\n{3,}", "\n\n", "\n".join(cleaned_lines)).strip()
    if not collapsed:
        return ""
    if collapsed.startswith("[Grounding Warning:"):
        banner, _, rest = collapsed.partition("\n\n")
        single_prose = re.sub(r"\s+", " ", rest).strip()
        return f"{banner}\n\n{single_prose}".strip() if single_prose else banner
    return re.sub(r"\s+", " ", collapsed).strip()


def _mislabeled_packet_bytes_as_file_size(
    prose: str,
    *,
    file_size_bytes: int,
    total_bytes: int,
) -> bool:
    """Return True if prose appears to label total captured packet bytes as PCAP file size."""
    if file_size_bytes <= 0 or total_bytes <= 0 or file_size_bytes == total_bytes:
        return False

    total_pattern = re.compile(rf"\b(?:{total_bytes}|{total_bytes:,})\b")
    file_pattern = re.compile(rf"\b(?:{file_size_bytes}|{file_size_bytes:,})\b")
    clauses = re.split(r"\.\s+|[;\n]|,\s+|\band\b", prose, flags=re.IGNORECASE)
    for clause in clauses:
        low = clause.lower()
        if not total_pattern.search(clause):
            continue
        if file_pattern.search(clause):
            continue
        if any(tok in low for tok in ("packet bytes", "captured bytes", "captured packet", "wire bytes", "payload")):
            continue
        if any(tok in low for tok in ("file size", "evidence file", "pcap file", "capture file", "bytes on disk")):
            return True
    return False


_ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
)
_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})(?!T)\b")

_PKT_SIZE_CLAIM_RE = re.compile(
    r"(?:\b(?:packet_size|packet\s+size|size)\s*(?:[:=]|is|of|listed\s+as)?\s*[`\"'*]*(\d+)[`\"'*]*\s*(?:bytes?|B)?\b|\b(\d+)\s*(?:bytes?|B)\b)",
    re.IGNORECASE,
)
_NON_PKT_SIZE_PREFIX_RE = re.compile(
    r"\b(?:total|captured|file|payload|window|disk|aggregate)\s+(?:packet\s+)?$",
    re.IGNORECASE,
)
_SRC_PORT_CLAIM_RE = re.compile(
    r"\b(?:source\s+port|src_port|src\s+port)\s*(?:[:=]|is|of)?\s*[`\"'*]*(\d+)[`\"'*]*\b",
    re.IGNORECASE,
)
_DST_PORT_CLAIM_RE = re.compile(
    r"\b(?:destination\s+port|dst_port|dst\s+port)\s*(?:[:=]|is|of)?\s*[`\"'*]*(\d+)[`\"'*]*\b",
    re.IGNORECASE,
)
_PORT_PAIR_CLAIM_RE = re.compile(
    r"\bport\s+[`\"'*]*(\d+)[`\"'*]*\s*(?:->|→)\s*[`\"'*]*(\d+)[`\"'*]*\b",
    re.IGNORECASE,
)
_CONTRADICTORY_SIZE_NOTE_RE = re.compile(
    r"(?:\(\s*note\s*:\s*packet_?size\s*(?:is|listed\s+as|=|:)\s*\d+\s*(?:bytes?|B)?\s*\)|\.\.\.\s*wait\b[^)\n]*)",
    re.IGNORECASE,
)
_CONCLUSIVE_BENIGN_SENTENCE_RE = re.compile(
    r"[^.\n]*(?:\brather\s+than\s+malicious\b|\brules?\s+out\s+malicious\b|\bdefinitely\s+benign\b|\bcompletely\s+safe\b)[^.\n]*\.",
    re.IGNORECASE,
)


def _format_authoritative_packet_line(pkt) -> str:
    """Format a single packet line strictly from authoritative stored PacketRecord metadata."""
    parts = [f"timestamp `{pkt.timestamp}`"]
    if pkt.src_ip is not None:
        parts.append(f"src_ip `{pkt.src_ip}`")
    if pkt.dst_ip is not None:
        parts.append(f"dst_ip `{pkt.dst_ip}`")
    if pkt.src_port is not None:
        parts.append(f"src_port `{pkt.src_port}`")
    if pkt.dst_port is not None:
        parts.append(f"dst_port `{pkt.dst_port}`")
    parts.append(f"protocol `{pkt.protocol}`")
    parts.append(f"packet_size `{pkt.packet_size}` bytes")
    if pkt.dns_query:
        parts.append(f"dns_query `{pkt.dns_query}`")
    if pkt.dns_qtype:
        parts.append(f"dns_qtype `{pkt.dns_qtype}`")
    if pkt.tcp_flags:
        parts.append(f"tcp_flags `{pkt.tcp_flags}`")
    if pkt.http_metadata and pkt.http_metadata.path:
        http_val = f"{pkt.http_metadata.method or ''} {pkt.http_metadata.path}".strip()
        parts.append(f"http `{http_val}`")
    return ", ".join(parts)


def _soften_conclusive_benign_claims(text: str) -> str:
    """Rewrite overly conclusive statements dismissing malicious activity into cautious wording."""
    if not text:
        return text
    has_windows_dns = any(
        tok in text.lower()
        for tok in (
            "msftconnecttest",
            "windowsupdate",
            "definitionupdates.microsoft.com",
            "adl.windows.com",
            "captive portal",
        )
    )
    replacement = (
        "The observed domains are consistent with routine Windows connectivity checks and software updates. "
        "However, the available DNS evidence alone cannot establish whether all activity is benign or exclude other malicious activity."
        if has_windows_dns
        else "This traffic pattern may reflect routine background or administrative activity. "
        "However, the available network evidence alone cannot establish whether all activity is benign or exclude other malicious activity."
    )
    return _CONCLUSIVE_BENIGN_SENTENCE_RE.sub(replacement, text)
_TRANSPORT_PROTO_RE = re.compile(r"\b(TCP|UDP|ICMP|ARP)\b", re.IGNORECASE)
_DNS_QUERY_NAME_CLAIM_RE = re.compile(
    r"\b(?:dns\s+query|dns_query|query)\s*(?:[:=]\s*)?[`\"']([A-Za-z0-9._-]+\.[A-Za-z0-9._-]+)[`\"']",
    re.IGNORECASE,
)
_DNS_QTYPE_CLAIM_RE = re.compile(
    r"\b(?:[Dd][Nn][Ss]_[Qq][Tt][Yy][Pp][Ee]|[Qq]uery\s+[Tt]ype|[Tt]ype)\s*(?:[:=]\s*)?[`\"']?(AAAA|CNAME|HTTPS|TXT|PTR|SOA|SRV|ANY|MX|NS|A)[`\"']?\b"
)
_BULLET_PREFIX_RE = re.compile(r"^(\s*(?:[-*•]|\d+[.)])\s*)")
_TRANSPORT_PROTOS = {"TCP", "UDP", "ICMP", "ARP"}


def _validate_and_scrub_packet_metadata(
    text: str,
    bundle: EvidenceBundle,
) -> tuple[str, list[str]]:
    """Verify explicit single-packet metadata claims against authoritative EvidenceBundle records.

    Replaces lines whose claimed size, timestamp, ports, transport protocol, DNS query name,
    or DNS query type contradict the retrieved PacketRecord, preserving packet #<index>.
    """
    if not text or not bundle.targeted_packets:
        return text, []

    packets_by_idx = {p.packet_index: p for p in bundle.targeted_packets}
    warnings: list[str] = []
    lines_out: list[str] = []

    for line in text.splitlines():
        line_refs = _extract_packet_refs_from_text(line) & packets_by_idx.keys()
        if len(line_refs) != 1:
            lines_out.append(line)
            continue

        pkt = packets_by_idx[next(iter(line_refs))]
        mismatches: list[str] = []

        # Packet size (bytes)
        size_mismatches: list[str] = []
        for match in _PKT_SIZE_CLAIM_RE.finditer(line):
            prefix_ctx = line[max(0, match.start() - 24) : match.start()]
            if _NON_PKT_SIZE_PREFIX_RE.search(prefix_ctx):
                continue
            claimed_size = int(match.group(1) or match.group(2))
            if claimed_size != pkt.packet_size:
                msg = f"size mismatch: claimed {claimed_size}B vs authoritative {pkt.packet_size}B"
                size_mismatches.append(msg)
                mismatches.append(msg)
        has_contradictory_note = bool(_CONTRADICTORY_SIZE_NOTE_RE.search(line))

        # Timestamp (exact ISO-8601)
        for ts in _ISO_TIMESTAMP_RE.findall(line):
            if ts != pkt.timestamp:
                mismatches.append(
                    f"timestamp mismatch: claimed {ts} vs authoritative {pkt.timestamp}"
                )

        # Source / destination ports
        if pkt.src_port is not None:
            for sp in _SRC_PORT_CLAIM_RE.findall(line):
                if int(sp) != pkt.src_port:
                    mismatches.append(
                        f"src_port mismatch: claimed {sp} vs authoritative {pkt.src_port}"
                    )
        if pkt.dst_port is not None:
            for dp in _DST_PORT_CLAIM_RE.findall(line):
                if int(dp) != pkt.dst_port:
                    mismatches.append(
                        f"dst_port mismatch: claimed {dp} vs authoritative {pkt.dst_port}"
                    )
        if pkt.src_port is not None and pkt.dst_port is not None:
            for sp, dp in _PORT_PAIR_CLAIM_RE.findall(line):
                if int(sp) != pkt.src_port or int(dp) != pkt.dst_port:
                    mismatches.append(
                        f"port pair mismatch: claimed {sp}->{dp} vs authoritative {pkt.src_port}->{pkt.dst_port}"
                    )

        # Transport protocol (ignore application labels like DNS/HTTP)
        if pkt.protocol and pkt.protocol.upper() in _TRANSPORT_PROTOS:
            expected_proto = pkt.protocol.upper()
            for proto in _TRANSPORT_PROTO_RE.findall(line):
                if proto.upper() != expected_proto:
                    mismatches.append(
                        f"protocol mismatch: claimed {proto.upper()} vs authoritative {expected_proto}"
                    )

        # DNS query name & query type
        if pkt.dns_query:
            expected_qname = pkt.dns_query.lower().rstrip(".")
            for qname in _DNS_QUERY_NAME_CLAIM_RE.findall(line):
                if qname.lower().rstrip(".") != expected_qname:
                    mismatches.append(
                        f"dns_query mismatch: claimed {qname} vs authoritative {pkt.dns_query}"
                    )
        if pkt.dns_qtype:
            expected_qtype = pkt.dns_qtype.upper()
            for qtype in _DNS_QTYPE_CLAIM_RE.findall(line):
                if qtype.upper() != expected_qtype:
                    mismatches.append(
                        f"dns_qtype mismatch: claimed {qtype.upper()} vs authoritative {expected_qtype}"
                    )

        if mismatches:
            unique_mismatches = _dedupe_preserve_order(mismatches)
            bullet_match = _BULLET_PREFIX_RE.match(line)
            prefix = bullet_match.group(1) if bullet_match else ""
            if len(unique_mismatches) == len(_dedupe_preserve_order(size_mismatches)):
                lines_out.append(
                    f"{prefix}packet #{pkt.packet_index}: {_format_authoritative_packet_line(pkt)}"
                )
            else:
                lines_out.append(
                    f"{prefix}packet #{pkt.packet_index} "
                    "(packet metadata could not be verified against the retrieved packet record)"
                )
            warnings.append(
                f"Packet #{pkt.packet_index} metadata could not be verified against retrieved "
                f"evidence ({'; '.join(unique_mismatches)})."
            )
        elif has_contradictory_note:
            bullet_match = _BULLET_PREFIX_RE.match(line)
            prefix = bullet_match.group(1) if bullet_match else ""
            lines_out.append(
                f"{prefix}packet #{pkt.packet_index}: {_format_authoritative_packet_line(pkt)}"
            )
        else:
            lines_out.append(line)

    return "\n".join(lines_out), warnings


def _has_inconsistent_timestamps(prose: str, *, bundle: EvidenceBundle) -> bool:
    """Return True if prose cites ISO timestamps or dates inconsistent with EvidenceBundle."""
    valid_timestamps = {
        ts
        for ts in [
            bundle.capture_start,
            bundle.capture_end,
            *(f.first_observed for f in bundle.findings),
            *(f.last_observed for f in bundle.findings),
        ]
        if ts
    }
    valid_dates = {ts[:10] for ts in valid_timestamps if len(ts) >= 10}

    for ts in _ISO_TIMESTAMP_RE.findall(prose):
        if ts not in valid_timestamps:
            return True
    for date_str in _ISO_DATE_RE.findall(prose):
        if date_str not in valid_dates:
            return True
    return False


def _join_natural_list(items: list[str]) -> str:
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _ensure_finding_ips_in_overview(overview: str, bundle: EvidenceBundle) -> str:
    """Ensure every distinct finding source IP appears in the report Executive Overview."""
    if not bundle.findings:
        return overview
    src_ips = sorted({f.src_ip for f in bundle.findings if f.src_ip})
    if not src_ips:
        return overview
    if all(re.search(rf"(?<!\d){re.escape(ip)}(?!\d)", overview) for ip in src_ips):
        return overview

    dst_ips = sorted({f.dst_ip for f in bundle.findings if f.dst_ip})
    src_phrase = _join_natural_list(src_ips)
    dst_phrase = _join_natural_list(dst_ips)
    categories = {f.category for f in bundle.findings}

    if categories == {"dns_anomaly"} and len(dst_ips) == 1:
        label = (
            "High-frequency DNS query activity"
            if all("high-frequency" in f.detection_name.lower() for f in bundle.findings)
            else "DNS anomaly activity"
        )
        if len(src_ips) == 2:
            addition = f"{label} was detected from {src_phrase}, both communicating with DNS server {dst_ips[0]}."
        elif len(src_ips) > 2:
            addition = f"{label} was detected from {src_phrase}, all communicating with DNS server {dst_ips[0]}."
        else:
            addition = f"{label} was detected from {src_phrase} communicating with DNS server {dst_ips[0]}."
    else:
        addition = f"Detection findings involved source IP address(es) {src_phrase}"
        if dst_ips:
            addition += f" communicating with destination IP address(es) {dst_phrase}"
        addition += "."

    if not overview.strip():
        return addition
    return f"{overview.rstrip()} {addition}"


_OBSERVED_WITHIN_RE = re.compile(r"\bobserved within (\d+(?:\.\d+)?)s\b", re.IGNORECASE)


def _clarify_correlation_timing(
    items: list[str],
    correlations: list,
) -> list[str]:
    """Replace ambiguous 'observed within 0.0s' with interval-overlap and total-duration wording."""
    updated: list[str] = []
    for item in items:
        match = _OBSERVED_WITHIN_RE.search(item)
        if not match:
            updated.append(item)
            continue
        gap_val = float(match.group(1))
        matched_duration: float | None = None
        for corr in correlations:
            if corr.finding_ids and all(fid in item for fid in corr.finding_ids):
                matched_duration = corr.duration_seconds
                break
        if gap_val == 0.0:
            replacement = "overlapping time intervals (0.0s gap between findings)"
        else:
            replacement = f"time gap of {gap_val:.1f}s between finding intervals"
        if matched_duration is not None:
            replacement += f"; total combined duration {matched_duration:.2f}s"
        updated.append(_OBSERVED_WITHIN_RE.sub(replacement, item, count=1))
    return updated


def _build_zero_finding_report_actions(bundle: EvidenceBundle) -> list[str]:
    """Return cautious Recommended Actions when no rule-based threat detections triggered."""
    has_printing_evidence = any(
        fl.dst_port == 631 or fl.src_port == 631 for fl in bundle.top_flows
    ) or any(
        pkt.dst_port == 631
        or pkt.src_port == 631
        or (
            pkt.http_metadata is not None
            and (
                "cups" in (pkt.http_metadata.user_agent or "").lower()
                or "ipp" in (pkt.http_metadata.path or "").lower()
            )
        )
        for pkt in bundle.targeted_packets
    )
    verify_step = (
        "If this traffic is unexpected, verify the printing activity using host-side system logs "
        "and printer configuration on both endpoints."
        if has_printing_evidence
        else "If this traffic is unexpected, verify it using host-side system logs on the involved endpoints."
    )
    return [
        "No immediate remediation is indicated by the available PCAP evidence because no rule-based threat detections were triggered.",
        verify_step,
        "Retain the capture if it is needed for future baseline comparison or host-log correlation.",
    ]


def _format_capture_timeframe_prefix(bundle: EvidenceBundle) -> str:
    """Build deterministic capture-timeframe lead-in using exact EvidenceBundle timestamps."""
    if not bundle.capture_start or not bundle.capture_end:
        return ""
    date_note = ""
    try:
        first_dt = datetime.fromisoformat(bundle.capture_start.replace("Z", "+00:00"))
        if first_dt.year < datetime.now(timezone.utc).year:
            date_note = f" (historical capture dated {first_dt.date().isoformat()})"
    except ValueError:
        date_note = ""
    return (
        f"Capture time range (original timestamps preserved): "
        f"{bundle.capture_start} to {bundle.capture_end}{date_note}. "
    )


def _merge_uncertainties(bundle: EvidenceBundle, extra: list[str] | None = None) -> list[str]:
    evidence_limits = _build_evidence_based_limitations(bundle)
    combined = list(evidence_limits)
    for item in extra or []:
        cleaned = clean_limitation_item(item)
        if cleaned:
            combined.append(cleaned)
    return clean_limitation_list(combined, fallback_items=evidence_limits)


def _format_packet_snippet(bundle: EvidenceBundle, refs: list[int]) -> list[str]:
    ref_set = set(refs)
    lines: list[str] = []
    for pkt in bundle.targeted_packets:
        if ref_set and pkt.packet_index not in ref_set:
            continue
        detail = f"packet #{pkt.packet_index} [{pkt.timestamp}] {pkt.src_ip or '-'} -> {pkt.dst_ip or '-'} ({pkt.protocol}, {pkt.packet_size}B"
        if pkt.dst_port is not None:
            detail += f", dst_port={pkt.dst_port}"
        if pkt.tcp_flags:
            detail += f", flags={pkt.tcp_flags}"
        if pkt.dns_query:
            detail += f", dns={pkt.dns_query}"
        if pkt.http_metadata and pkt.http_metadata.path:
            detail += f", http={pkt.http_metadata.method or ''} {pkt.http_metadata.path}".rstrip()
        detail += ")"
        lines.append(detail)
        if len(lines) >= 10:
            break
    return lines


class AIInvestigationService:
    """Coordinates EvidenceContextBuilder, LLMProvider/fallback, and GroundingValidator."""

    def __init__(
        self,
        store: InvestigationStore,
        config: AIConfig,
        *,
        provider: LLMProvider | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.context_builder = EvidenceContextBuilder(store, config)
        self._provider = provider or create_llm_provider(config, transport=transport)

    def _call_provider(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> tuple[str | None, str, str, bool, list[str]]:
        """Invoke configured provider safely; fall back deterministically on request failure."""
        if self._provider.is_fallback:
            return None, self._provider.provider_name, self._provider.model_name, True, []

        try:
            llm_resp = self._provider.generate(system_prompt, user_prompt)
            return (
                llm_resp.content,
                llm_resp.provider,
                llm_resp.model,
                llm_resp.is_fallback,
                [],
            )
        except AIProviderRequestError as exc:
            warning = (
                f"Configured provider '{self._provider.provider_name}' was unavailable or "
                f"returned an invalid response ({exc}); deterministic fallback was used."
            )
            return None, "deterministic_fallback", "deterministic", True, [warning]

    def _apply_grounding(
        self,
        text: str,
        bundle: EvidenceBundle,
        *,
        claimed_finding_ids: list[str] | None = None,
        claimed_packet_refs: list[int] | None = None,
        extra_uncertainties: list[str] | None = None,
    ) -> tuple[str, list[str], list[int], list[str], list[str]]:
        """Validate references in LLM output and isolate any ungrounded claims."""
        evidence_limits = _build_evidence_based_limitations(bundle)
        stripped_input = _clean_ai_prose_text(text, fallback_limitations=None)
        validator = GroundingValidator(bundle)
        result = validator.validate(
            stripped_input,
            claimed_finding_ids=claimed_finding_ids,
            claimed_packet_refs=claimed_packet_refs,
            extra_uncertainties=extra_uncertainties,
        )
        scrubbed_text = _scrub_ungrounded_packet_refs(
            stripped_input,
            valid_refs=set(result.valid_packet_refs),
            ungrounded_refs=set(result.ungrounded_packet_refs),
        )
        ip_checked_text, _, unresolved_ips = _enforce_ip_grounding_on_text(
            scrubbed_text,
            bundle=bundle,
            known_ips=validator.known_ips,
        )
        metadata_checked_text, metadata_warnings = _validate_and_scrub_packet_metadata(
            ip_checked_text,
            bundle,
        )
        cautious_text = _soften_conclusive_benign_claims(metadata_checked_text)
        final_text = _clean_ai_prose_text(cautious_text, fallback_limitations=evidence_limits)
        uncertainties = clean_limitation_list(
            evidence_limits + list(result.preserved_uncertainties),
            fallback_items=evidence_limits,
        )

        # Keep warnings for ungrounded non-IP items, unresolved ungrounded IPs, and metadata mismatches.
        effective_warnings: list[str] = [
            w for w in result.warnings if not w.startswith("IP address(es) not present in evidence bundle:")
        ]
        banner_warnings = list(effective_warnings)
        if unresolved_ips:
            effective_warnings.append(
                f"IP address(es) not present in evidence bundle: {', '.join(unresolved_ips)}"
            )
            banner_warnings.append(
                "Unverified IP address claim(s) absent from the evidence bundle were removed "
                "(see grounding_warnings for details)"
            )
        if metadata_warnings:
            effective_warnings.extend(metadata_warnings)
            banner_warnings.append(
                "Contradictory or unverified packet metadata description(s) were replaced "
                "(see grounding_warnings for details)"
            )

        if effective_warnings:
            caution = (
                "[Grounding Warning: Response contained unverified reference(s) absent from "
                "retrieved evidence: "
                + "; ".join(banner_warnings)
                + ". Do not treat ungrounded claims as verified facts.]"
            )
            final_text = f"{caution}\n\n{final_text}"
        return (
            final_text,
            result.valid_finding_ids,
            result.valid_packet_refs,
            uncertainties,
            effective_warnings,
        )

    def _build_deterministic_explanation(
        self,
        bundle: EvidenceBundle,
        target_finding_id: str | None,
    ) -> tuple[str, list[str], list[int]]:
        target_findings = (
            [f for f in bundle.findings if f.finding_id == target_finding_id]
            if target_finding_id
            else bundle.findings
        )
        if not target_findings:
            text = (
                f"Observed Facts: Capture '{bundle.filename}' ({bundle.summary.total_packets} packets, "
                f"{bundle.summary.total_bytes:,} bytes) triggered 0 threat detection findings.\n\n"
                "Interpretation: No rule thresholds were exceeded in the analyzed packet metadata."
            )
            return text, [], []

        sections: list[str] = []
        cited_ids: list[str] = []
        packet_refs: list[int] = []
        retrieved_set = {p.packet_index for p in bundle.targeted_packets}

        for finding in target_findings:
            cited_ids.append(finding.finding_id)
            matching_refs = [r for r in finding.packet_references if r in retrieved_set]
            packet_refs.extend(matching_refs)
            fp_note = _FALSE_POSITIVE_NOTES.get(
                finding.category,
                "Legitimate administrative or application traffic may resemble this pattern.",
            )
            snippets = _format_packet_snippet(bundle, matching_refs)
            snippet_block = "\n  - ".join(snippets) if snippets else "No packet snippet retrieved."
            steps_block = "\n  - ".join(finding.recommended_steps)

            sections.append(
                f"Finding: [{finding.severity}] {finding.detection_name} ({finding.finding_id})\n"
                f"Observed Facts:\n"
                f"  - Source -> Destination: {finding.src_ip or '-'} -> {finding.dst_ip or '-'}\n"
                f"  - Time Window: {finding.first_observed} to {finding.last_observed}\n"
                f"  - Why Triggered: {finding.evidence_summary}\n"
                f"  - Confidence Score: {finding.confidence_score:.2f}\n"
                f"  - Retrieved Packet Evidence:\n  - {snippet_block}\n"
                f"Possible False Positives (Interpretation):\n  - {fp_note}\n"
                f"Recommended Verification Steps:\n  - {steps_block}"
            )

        return "\n\n".join(sections), cited_ids, sorted(set(packet_refs))

    def explain_findings(
        self,
        analysis_id: str,
        *,
        finding_id: str | None = None,
        include_packet_context: bool = True,
    ) -> FindingExplanationResponse:
        """Explain one or all findings for an analysis using bounded, sanitized evidence."""
        bundle, evidence_block = self.context_builder.build_prompt_context(
            analysis_id,
            target_finding_id=finding_id,
            include_packets=include_packet_context,
        )
        system_prompt, user_prompt = build_explanation_prompts(
            evidence_block,
            target_finding_id=finding_id,
        )
        llm_text, provider_used, model_used, is_fallback, provider_warnings = self._call_provider(
            system_prompt, user_prompt
        )

        if llm_text is None:
            text, cited_ids, pkt_refs = self._build_deterministic_explanation(bundle, finding_id)
            uncertainties = _merge_uncertainties(bundle, provider_warnings)
            return FindingExplanationResponse(
                analysis_id=analysis_id,
                finding_id=finding_id,
                explanation=text,
                cited_finding_ids=cited_ids,
                packet_references=pkt_refs,
                uncertainties=uncertainties,
                grounding_warnings=provider_warnings,
                provider_used=provider_used,
                model_used=model_used,
                is_fallback=is_fallback,
            )

        validated_text, cited_ids, pkt_refs, uncertainties, grounding_warnings = (
            self._apply_grounding(llm_text, bundle, extra_uncertainties=provider_warnings)
        )
        return FindingExplanationResponse(
            analysis_id=analysis_id,
            finding_id=finding_id,
            explanation=validated_text,
            cited_finding_ids=cited_ids,
            packet_references=pkt_refs,
            uncertainties=uncertainties,
            grounding_warnings=grounding_warnings,
            provider_used=provider_used,
            model_used=model_used,
            is_fallback=is_fallback,
        )

    def _build_deterministic_answer(
        self,
        bundle: EvidenceBundle,
        question: str,
    ) -> tuple[str, list[str], list[int], str]:
        q_lower = question.lower()
        retrieved_indices = {p.packet_index for p in bundle.targeted_packets}

        if bundle.summary.total_packets == 0:
            return (
                "Insufficient evidence in this capture: the uploaded PCAP contains 0 packets, "
                "so no traffic or threat activity can be observed.",
                [],
                [],
                "Low confidence (empty capture).",
            )

        for markers, reason in _UNANSWERABLE_MARKERS:
            if any(marker in q_lower for marker in markers):
                return (
                    f"Insufficient evidence in this PCAP capture to answer that question directly. {reason}",
                    [f.finding_id for f in bundle.findings[:3]],
                    sorted(retrieved_indices)[:5],
                    "Insufficient telemetry for endpoint or encrypted-payload attribution.",
                )

        # Check if analyst asked about a specific IPv4 address
        asked_ips = []
        for raw_ip in _IPV4_RE.findall(question):
            try:
                addr = ipaddress.ip_address(raw_ip)
                if addr.version == 4:
                    asked_ips.append(str(addr))
            except ValueError:
                continue

        validator = GroundingValidator(bundle)
        if asked_ips:
            missing_ips = [ip for ip in asked_ips if ip not in validator.known_ips]
            if missing_ips and len(missing_ips) == len(asked_ips):
                return (
                    f"Insufficient evidence: IP address(es) {', '.join(missing_ips)} were not "
                    f"observed in the retrieved summary, flows, or findings for '{bundle.filename}'.",
                    [],
                    [],
                    "No matching IP evidence found in this capture.",
                )

        # Gather relevant findings and packet evidence based on question tokens
        matched_findings: list[DetectionFinding] = []
        for f in bundle.findings:
            if asked_ips and (f.src_ip in asked_ips or f.dst_ip in asked_ips):
                matched_findings.append(f)
            elif any(
                tok in q_lower
                for tok in (f.category.replace("_", " "), f.category, "finding", "threat", "alert", "suspicious")
            ):
                matched_findings.append(f)
            elif "dns" in q_lower and f.category == "dns_anomaly":
                matched_findings.append(f)
            elif "http" in q_lower and f.category in {"suspicious_http", "brute_force"}:
                matched_findings.append(f)
            elif "scan" in q_lower and f.category == "port_scan":
                matched_findings.append(f)
            elif ("c2" in q_lower or "beacon" in q_lower) and f.category == "c2_beaconing":
                matched_findings.append(f)
            elif ("exfil" in q_lower or "transfer" in q_lower) and f.category == "data_exfiltration":
                matched_findings.append(f)

        if not matched_findings and not asked_ips:
            matched_findings = list(bundle.findings)

        cited_ids = _dedupe_preserve_order([f.finding_id for f in matched_findings])
        relevant_packets = [
            p
            for p in bundle.targeted_packets
            if (not asked_ips or p.src_ip in asked_ips or p.dst_ip in asked_ips)
            and (
                ("dns" not in q_lower or p.dns_query is not None)
                and ("http" not in q_lower or p.http_metadata is not None)
            )
        ]
        if not relevant_packets:
            relevant_packets = [
                p
                for p in bundle.targeted_packets
                if not asked_ips or p.src_ip in asked_ips or p.dst_ip in asked_ips
            ]

        pkt_refs = sorted({p.packet_index for p in relevant_packets})
        parts = [
            f"Observed Facts for '{bundle.filename}' ({bundle.summary.total_packets} packets, "
            f"{bundle.summary.total_bytes:,} bytes):"
        ]
        if matched_findings:
            parts.append("Matching Detection Findings:")
            for f in matched_findings:
                parts.append(f"- [{f.severity}] {f.detection_name} ({f.finding_id}): {f.evidence_summary}")
        else:
            parts.append("No threat detection findings matched the queried criteria.")

        if relevant_packets:
            parts.append("Relevant Packet Telemetry:")
            for line in _format_packet_snippet(bundle, pkt_refs):
                parts.append(f"- {line}")
        elif "dns" in q_lower or "http" in q_lower:
            parts.append(
                "No targeted DNS/HTTP packet records matched the query within the retrieved evidence bundle."
            )

        confidence_note = (
            "Grounded directly in stored SQLite summary, flows, findings, and targeted packet records."
        )
        return "\n".join(parts), cited_ids, pkt_refs, confidence_note

    def answer_question(
        self,
        analysis_id: str,
        *,
        question: str,
    ) -> InvestigationQuestionResponse:
        """Answer an analyst's natural-language question grounded in SQLite evidence."""
        bundle, evidence_block = self.context_builder.build_prompt_context(analysis_id)
        system_prompt, user_prompt = build_question_prompts(evidence_block, question=question)
        llm_text, provider_used, model_used, is_fallback, provider_warnings = self._call_provider(
            system_prompt, user_prompt
        )

        if llm_text is None:
            answer, cited_ids, pkt_refs, confidence_note = self._build_deterministic_answer(
                bundle, question
            )
            uncertainties = _merge_uncertainties(bundle, provider_warnings)
            return InvestigationQuestionResponse(
                analysis_id=analysis_id,
                question=question,
                answer=answer,
                cited_finding_ids=cited_ids,
                packet_references=pkt_refs,
                confidence_note=confidence_note,
                uncertainties=uncertainties,
                grounding_warnings=provider_warnings,
                provider_used=provider_used,
                model_used=model_used,
                is_fallback=is_fallback,
            )

        validated_answer, cited_ids, pkt_refs, uncertainties, grounding_warnings = (
            self._apply_grounding(llm_text, bundle, extra_uncertainties=provider_warnings)
        )
        confidence_note = (
            "All cited references were verified against the retrieved EvidenceBundle."
            if not grounding_warnings
            else "Grounding check flagged unsupported references in the LLM response; review grounding_warnings."
        )
        return InvestigationQuestionResponse(
            analysis_id=analysis_id,
            question=question,
            answer=validated_answer,
            cited_finding_ids=cited_ids,
            packet_references=pkt_refs,
            confidence_note=confidence_note,
            uncertainties=uncertainties,
            grounding_warnings=grounding_warnings,
            provider_used=provider_used,
            model_used=model_used,
            is_fallback=is_fallback,
        )

    def _build_deterministic_progression(self, bundle: EvidenceBundle) -> str:
        if not bundle.findings:
            return (
                f"Insufficient evidence to reconstruct an attack progression for '{bundle.filename}': "
                f"0 detection findings and {len(bundle.correlations)} correlations were produced from "
                f"{bundle.summary.total_packets} packets."
            )

        lines = [
            f"Progression Assessment for '{bundle.filename}': "
            f"{len(bundle.findings)} finding(s), {len(bundle.correlations)} correlation(s), "
            f"{len(bundle.stages)} cautious stage classification(s)."
        ]
        if bundle.correlations:
            lines.append("Correlated Activity Sequences:")
            for corr in bundle.correlations:
                lines.append(f"- ({corr.correlation_id}, score {corr.correlation_score:.2f}) {corr.explanation}")
        else:
            lines.append(
                "Correlated Activity Sequences: None. Findings did not share sufficient IP and temporal/progression links."
            )

        lines.append("Classified Stages (Cautious Certainty Levels):")
        for stage in bundle.stages:
            lines.append(
                f"- [{stage.classification_status}] {stage.stage_name} "
                f"(confidence {stage.confidence:.2f}): {stage.explanation}"
            )
        return "\n".join(lines)

    def analyze_progression(self, analysis_id: str) -> AttackProgressionResponse:
        """Analyze possible attack progression preserving cautious stage certainty."""
        bundle, evidence_block = self.context_builder.build_prompt_context(analysis_id)
        system_prompt, user_prompt = build_progression_prompts(evidence_block)
        llm_text, provider_used, model_used, is_fallback, provider_warnings = self._call_provider(
            system_prompt, user_prompt
        )

        if llm_text is None:
            summary_text = self._build_deterministic_progression(bundle)
            uncertainties = _merge_uncertainties(bundle, provider_warnings)
            return AttackProgressionResponse(
                analysis_id=analysis_id,
                progression_summary=summary_text,
                observed_stages=bundle.stages,
                correlations_count=len(bundle.correlations),
                uncertainties=uncertainties,
                grounding_warnings=provider_warnings,
                provider_used=provider_used,
                model_used=model_used,
                is_fallback=is_fallback,
            )

        validated_text, _, _, uncertainties, grounding_warnings = self._apply_grounding(
            llm_text, bundle, extra_uncertainties=provider_warnings
        )
        return AttackProgressionResponse(
            analysis_id=analysis_id,
            progression_summary=validated_text,
            observed_stages=bundle.stages,
            correlations_count=len(bundle.correlations),
            uncertainties=uncertainties,
            grounding_warnings=grounding_warnings,
            provider_used=provider_used,
            model_used=model_used,
            is_fallback=is_fallback,
        )

    @staticmethod
    def _render_markdown_report(
        *,
        title: str,
        executive_overview: str,
        observed_facts: list[str],
        findings_summary: list[str],
        correlated_sequences: list[str],
        attack_progression: list[str],
        observed_packet_references: list[int],
        retrieved_packet_references: list[int],
        evidence_references: dict[str, list[int]],
        uncertainties_and_limitations: list[str],
        recommended_steps: list[str],
    ) -> str:
        def _bullets(items: list[str], empty_msg: str) -> str:
            if not items:
                return f"- {empty_msg}"
            return "\n".join(f"- {item}" for item in items)

        ref_lines: list[str] = []
        if observed_packet_references:
            ref_lines.append(
                f"Observed-fact / report-cited packet references (verified in EvidenceBundle): "
                f"packets {observed_packet_references}"
            )
        elif retrieved_packet_references:
            ref_lines.append(
                "Observed-fact / report-cited packet references: None explicitly cited in narrative "
                f"(EvidenceBundle retrieved packets: {retrieved_packet_references})."
            )
        else:
            ref_lines.append(
                "Observed-fact / report-cited packet references: None available (0 packets in EvidenceBundle)."
            )

        if evidence_references:
            for fid, refs in evidence_references.items():
                ref_lines.append(f"Finding-linked packet references (`{fid}`): packets {refs}")
        else:
            ref_lines.append(
                "Finding-linked packet references: No finding-linked packet references are available "
                "(0 detection findings triggered)."
            )

        return "\n\n".join(
            [
                f"# {title}",
                f"## Executive Overview\n{executive_overview}",
                f"## Observed Facts\n{_bullets(observed_facts, 'No traffic records observed.')}",
                f"## Detection Findings\n{_bullets(findings_summary, 'No detection findings triggered.')}",
                f"## Correlated Sequences\n{_bullets(correlated_sequences, 'No correlated sequences identified.')}",
                f"## Potential Attack Stages\n{_bullets(attack_progression, 'Insufficient evidence to classify attack stages.')}",
                f"## Evidence References\n{_bullets(ref_lines, 'No packet-level references recorded.')}",
                f"## Uncertainties and Limitations\n{_bullets(uncertainties_and_limitations, 'Standard network telemetry limitations apply.')}",
                f"## Recommended Actions\n{_bullets(recommended_steps, 'No immediate remediation is indicated by the available PCAP evidence because no rule-based threat detections were triggered.')}",
            ]
        )

    def generate_report(
        self,
        analysis_id: str,
        *,
        report_format: Literal["json", "markdown"] = "json",
    ) -> InvestigationReportResponse:
        """Generate a structured JSON and Markdown investigation report."""
        bundle, evidence_block = self.context_builder.build_prompt_context(analysis_id)
        pcap_summary = self.store.get_summary(analysis_id)
        assert pcap_summary is not None  # Already verified by EvidenceContextBuilder

        narrative = build_narrative(
            pcap_summary=pcap_summary,
            findings=bundle.findings,
            timeline=bundle.timeline_highlights,
            correlations=bundle.correlations,
            stages=bundle.stages,
        )

        observed_facts = list(narrative.observed_facts)
        ua_examples: dict[str, list[int]] = {}
        for pkt in bundle.targeted_packets:
            if pkt.http_metadata and pkt.http_metadata.user_agent:
                ua_examples.setdefault(pkt.http_metadata.user_agent, []).append(pkt.packet_index)
        if ua_examples:
            ua_parts = [
                f"'{ua}' at {'packet' if len(idxs) == 1 else 'packets'} "
                + ", ".join(f"#{idx}" for idx in idxs[:5])
                for ua, idxs in ua_examples.items()
            ]
            observed_facts.append(
                "Observed HTTP User-Agent header(s): "
                + "; ".join(ua_parts)
                + " (HTTP header metadata observation only; does not confirm software authenticity or endpoint role)."
            )

        system_prompt, user_prompt = build_report_prompts(evidence_block)
        llm_text, provider_used, model_used, is_fallback, provider_warnings = self._call_provider(
            system_prompt, user_prompt
        )

        evidence_limits = _build_evidence_based_limitations(bundle)
        executive_overview = narrative.overview
        uncertainties = clean_limitation_list(
            list(narrative.uncertainties_and_limitations) + evidence_limits,
            fallback_items=evidence_limits,
        )
        for warn in provider_warnings:
            cleaned_warn = clean_limitation_item(warn)
            if cleaned_warn and cleaned_warn not in uncertainties:
                uncertainties.append(cleaned_warn)
        grounding_warnings = list(provider_warnings)
        llm_valid_pkt_refs: list[int] = []

        if llm_text is not None:
            validated_text, _, llm_valid_pkt_refs, validated_uncertainties, llm_warnings = (
                self._apply_grounding(
                    llm_text,
                    bundle,
                    extra_uncertainties=provider_warnings,
                )
            )
            cleaned_overview = _sanitize_executive_overview(validated_text)
            if cleaned_overview:
                if cleaned_overview.startswith("[Grounding Warning:"):
                    warning_banner, _, prose_body = cleaned_overview.partition("\n\n")
                else:
                    warning_banner, prose_body = "", cleaned_overview

                if _mislabeled_packet_bytes_as_file_size(
                    prose_body,
                    file_size_bytes=pcap_summary.file_size_bytes,
                    total_bytes=bundle.summary.total_bytes,
                ):
                    size_warning = (
                        "Executive overview replaced with deterministic summary because LLM text "
                        f"confused total captured packet bytes ({bundle.summary.total_bytes:,}) "
                        f"with PCAP file size on disk ({pcap_summary.file_size_bytes:,})."
                    )
                    llm_warnings = _dedupe_preserve_order(llm_warnings + [size_warning])
                    llm_valid_pkt_refs = []
                    executive_overview = f"[Grounding Warning: {size_warning}]\n\n{narrative.overview}"
                    uncertainties = clean_limitation_list(
                        uncertainties + validated_uncertainties,
                        fallback_items=evidence_limits,
                    )
                elif _has_inconsistent_timestamps(prose_body, bundle=bundle):
                    ts_warning = (
                        "Executive overview replaced with deterministic summary because LLM text "
                        "contained timestamp(s) inconsistent with exact capture timeframe "
                        f"({bundle.capture_start or 'none'} to {bundle.capture_end or 'none'})."
                    )
                    llm_warnings = _dedupe_preserve_order(llm_warnings + [ts_warning])
                    llm_valid_pkt_refs = []
                    executive_overview = f"[Grounding Warning: {ts_warning}]\n\n{narrative.overview}"
                    uncertainties = clean_limitation_list(
                        uncertainties + validated_uncertainties,
                        fallback_items=evidence_limits,
                    )
                else:
                    if (
                        bundle.capture_start
                        and bundle.capture_end
                        and (
                            bundle.capture_start not in prose_body
                            or bundle.capture_end not in prose_body
                        )
                    ):
                        timeframe_prefix = _format_capture_timeframe_prefix(bundle)
                        prose_body = f"{timeframe_prefix}{prose_body}".strip()
                    executive_overview = (
                        f"{warning_banner}\n\n{prose_body}".strip()
                        if warning_banner
                        else prose_body
                    )
                    uncertainties = clean_limitation_list(
                        uncertainties + validated_uncertainties,
                        fallback_items=evidence_limits,
                    )
            else:
                uncertainties = clean_limitation_list(
                    uncertainties + validated_uncertainties,
                    fallback_items=evidence_limits,
                )
            grounding_warnings = llm_warnings
        else:
            uncertainties = clean_limitation_list(uncertainties, fallback_items=evidence_limits)

        # Keep grounding warning details in grounding_warnings (rendered in dashboard),
        # never repeating warning banners inside Uncertainties and Limitations.
        uncertainties = clean_limitation_list(
            [u for u in uncertainties if not u.startswith("[Grounding Warning:")],
            fallback_items=evidence_limits,
        )

        title = f"TraceNet AI Investigation Report — {bundle.filename} ({analysis_id})"
        validator = GroundingValidator(bundle)
        known_ips = validator.known_ips

        executive_overview, _, ov_unresolved_ips = _enforce_ip_grounding_on_text(
            executive_overview,
            bundle=bundle,
            known_ips=known_ips,
        )
        executive_overview = _ensure_finding_ips_in_overview(executive_overview, bundle)
        observed_facts, _, obs_unresolved_ips = _enforce_ip_grounding_on_items(
            observed_facts,
            bundle=bundle,
            known_ips=known_ips,
        )
        findings_summary, _, fnd_unresolved_ips = _enforce_ip_grounding_on_items(
            list(narrative.detection_conclusions),
            bundle=bundle,
            known_ips=known_ips,
        )
        correlated_sequences, _, corr_unresolved_ips = _enforce_ip_grounding_on_items(
            _clarify_correlation_timing(list(narrative.related_activities), bundle.correlations),
            bundle=bundle,
            known_ips=known_ips,
        )
        attack_progression, _, prog_unresolved_ips = _enforce_ip_grounding_on_items(
            [
                f"[{s.classification_status}] {s.stage_name} (confidence {s.confidence:.2f}): {s.explanation}"
                for s in bundle.stages
            ],
            bundle=bundle,
            known_ips=known_ips,
        )
        report_actions = (
            list(narrative.recommended_steps)
            if bundle.findings
            else _build_zero_finding_report_actions(bundle)
        )
        recommended_steps, _, rec_unresolved_ips = _enforce_ip_grounding_on_items(
            report_actions,
            bundle=bundle,
            known_ips=known_ips,
        )

        section_unresolved_ips = sorted(
            set(ov_unresolved_ips)
            | set(obs_unresolved_ips)
            | set(fnd_unresolved_ips)
            | set(corr_unresolved_ips)
            | set(prog_unresolved_ips)
            | set(rec_unresolved_ips)
        )
        if section_unresolved_ips:
            sec_ip_warning = (
                "IP address(es) not present in evidence bundle: "
                + ", ".join(section_unresolved_ips)
            )
            grounding_warnings = _dedupe_preserve_order(grounding_warnings + [sec_ip_warning])

        retrieved_packet_references = sorted(pkt.packet_index for pkt in bundle.targeted_packets)
        retrieved_set = set(retrieved_packet_references)
        section_cited_refs = _extract_packet_refs_from_text(
            "\n".join(observed_facts + correlated_sequences + attack_progression)
        )
        observed_packet_references = sorted(
            (set(llm_valid_pkt_refs) | section_cited_refs) & retrieved_set
        )

        markdown_content = self._render_markdown_report(
            title=title,
            executive_overview=executive_overview,
            observed_facts=observed_facts,
            findings_summary=findings_summary,
            correlated_sequences=correlated_sequences,
            attack_progression=attack_progression,
            observed_packet_references=observed_packet_references,
            retrieved_packet_references=retrieved_packet_references,
            evidence_references=narrative.evidence_references,
            uncertainties_and_limitations=uncertainties,
            recommended_steps=recommended_steps,
        )

        return InvestigationReportResponse(
            analysis_id=analysis_id,
            report_format=report_format,
            title=title,
            executive_overview=executive_overview,
            observed_facts=observed_facts,
            findings_summary=findings_summary,
            attack_progression=attack_progression,
            observed_packet_references=observed_packet_references,
            evidence_references=narrative.evidence_references,
            uncertainties_and_limitations=uncertainties,
            recommended_steps=recommended_steps,
            markdown_content=markdown_content,
            grounding_warnings=grounding_warnings,
            provider_used=provider_used,
            model_used=model_used,
            is_fallback=is_fallback,
        )
