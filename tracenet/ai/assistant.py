"""AI investigation service coordinating context, providers, fallback, and grounding."""

import ipaddress
import re
from typing import Literal

import httpx

from tracenet.ai.config import AIConfig
from tracenet.ai.context import EvidenceContextBuilder
from tracenet.ai.grounding import GroundingValidator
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


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _merge_uncertainties(bundle: EvidenceBundle, extra: list[str] | None = None) -> list[str]:
    uncertainties = [
        "Network packet captures cannot verify endpoint execution, credential validity, or host compromise without host/EDR logs.",
        "Encrypted traffic (TLS/HTTPS, SSH, RDP, DoH) is opaque to payload inspection.",
    ]
    for stage in bundle.stages:
        if stage.limitations:
            uncertainties.append(stage.limitations)
    for item in extra or []:
        if item:
            uncertainties.append(item)
    return _dedupe_preserve_order(uncertainties)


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
        validator = GroundingValidator(bundle)
        result = validator.validate(
            text,
            claimed_finding_ids=claimed_finding_ids,
            claimed_packet_refs=claimed_packet_refs,
            extra_uncertainties=extra_uncertainties,
        )
        final_text = text
        uncertainties = list(result.preserved_uncertainties)
        if not result.is_valid:
            caution = (
                "[Grounding Warning: Response contained unverified reference(s) absent from "
                "retrieved evidence: "
                + "; ".join(result.warnings)
                + ". Do not treat ungrounded claims as verified facts.]"
            )
            final_text = f"{caution}\n\n{text}"
            uncertainties = _dedupe_preserve_order([caution] + uncertainties)
        return (
            final_text,
            result.valid_finding_ids,
            result.valid_packet_refs,
            uncertainties,
            result.warnings,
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
        evidence_references: dict[str, list[int]],
        uncertainties_and_limitations: list[str],
        recommended_steps: list[str],
    ) -> str:
        def _bullets(items: list[str], empty_msg: str) -> str:
            if not items:
                return f"- {empty_msg}"
            return "\n".join(f"- {item}" for item in items)

        ref_lines = [
            f"- `{fid}`: packets {refs}"
            for fid, refs in evidence_references.items()
        ]
        return "\n\n".join(
            [
                f"# {title}",
                f"## Executive Overview\n{executive_overview}",
                f"## Observed Facts\n{_bullets(observed_facts, 'No traffic records observed.')}",
                f"## Detection Findings\n{_bullets(findings_summary, 'No detection findings triggered.')}",
                f"## Correlated Sequences\n{_bullets(correlated_sequences, 'No correlated sequences identified.')}",
                f"## Potential Attack Stages\n{_bullets(attack_progression, 'Insufficient evidence to classify attack stages.')}",
                f"## Evidence References\n{_bullets(ref_lines, 'No packet-level finding references recorded.')}",
                f"## Uncertainties and Limitations\n{_bullets(uncertainties_and_limitations, 'Standard network telemetry limitations apply.')}",
                f"## Recommended Actions\n{_bullets(recommended_steps, 'No remediation actions triggered.')}",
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

        system_prompt, user_prompt = build_report_prompts(evidence_block)
        llm_text, provider_used, model_used, is_fallback, provider_warnings = self._call_provider(
            system_prompt, user_prompt
        )

        executive_overview = narrative.overview
        uncertainties = list(narrative.uncertainties_and_limitations)
        for warn in provider_warnings:
            if warn not in uncertainties:
                uncertainties.append(warn)
        grounding_warnings = list(provider_warnings)

        if llm_text is not None:
            validated_text, _, _, validated_uncertainties, llm_warnings = (
                self._apply_grounding(
                    llm_text,
                    bundle,
                    extra_uncertainties=provider_warnings,
                )
            )
            executive_overview = f"{narrative.overview}\n\n{validated_text}"
            uncertainties = _dedupe_preserve_order(uncertainties + validated_uncertainties)
            grounding_warnings = llm_warnings

        title = f"TraceNet AI Investigation Report — {bundle.filename} ({analysis_id})"
        findings_summary = list(narrative.detection_conclusions)
        correlated_sequences = list(narrative.related_activities)
        attack_progression = [
            f"[{s.classification_status}] {s.stage_name} (confidence {s.confidence:.2f}): {s.explanation}"
            for s in bundle.stages
        ]

        markdown_content = self._render_markdown_report(
            title=title,
            executive_overview=executive_overview,
            observed_facts=narrative.observed_facts,
            findings_summary=findings_summary,
            correlated_sequences=correlated_sequences,
            attack_progression=attack_progression,
            evidence_references=narrative.evidence_references,
            uncertainties_and_limitations=uncertainties,
            recommended_steps=narrative.recommended_steps,
        )

        return InvestigationReportResponse(
            analysis_id=analysis_id,
            report_format=report_format,
            title=title,
            executive_overview=executive_overview,
            observed_facts=narrative.observed_facts,
            findings_summary=findings_summary,
            attack_progression=attack_progression,
            evidence_references=narrative.evidence_references,
            uncertainties_and_limitations=uncertainties,
            recommended_steps=narrative.recommended_steps,
            markdown_content=markdown_content,
            grounding_warnings=grounding_warnings,
            provider_used=provider_used,
            model_used=model_used,
            is_fallback=is_fallback,
        )
