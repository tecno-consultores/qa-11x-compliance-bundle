# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Executive audit report renderer (`EXECUTIVE_AUDIT_REPORT.md`) in EN and ES."""

from __future__ import annotations

from dataclasses import dataclass

from compliance_bundle.collectors import AttestationEvidence, CiGateEvidence, CollectedEvidence
from compliance_bundle.control_catalog import (
    DEFAULT_FRAMEWORKS,
    FRAMEWORK_LABELS,
    is_default_frameworks,
    lookup_control,
)
from compliance_bundle.traceability import TraceabilityRow

SUPPORTED_LANGS = frozenset({"en", "es"})
BLOCKING_SEVERITIES = frozenset({"CRITICAL", "HIGH"})

_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "title": "QA-11X Executive Audit Report",
        "repo": "Repository",
        "commit": "Commit SHA",
        "generated": "Generated (UTC)",
        "verdict": "Executive Verdict",
        "frameworks": "Compliance Frameworks",
        "frameworks_heading": "Multi-Framework Compliance Coverage",
        "framework_col": "Framework",
        "mapped_controls_col": "Mapped Controls",
        "inventory_heading": "Evidence Inventory",
        "metric": "Evidence Artifact",
        "summary": "Summary",
        "attestation": "PR Verdict Attestation",
        "ci_gate": "CI Verification Gate",
        "not_present": "Not present",
        "sarif_active": "Active SARIF Findings",
        "sarif_suppressed": "Suppressed SARIF Findings",
        "ears": "EARS Requirements",
        "calm": "FINOS CALM Architecture",
        "sbom": "CycloneDX SBOMs",
        "openvex": "VEX / OpenVEX Statements",
        "fleet": "Fleet Lock Images",
        "mutation_summary": "AST Mutation Summary",
        "sarif_baseline": "SARIF Baseline",
        "findings_heading": "Security Control Findings (DISA STIG V6R5 / OWASP ASVS 5.0)",
        "no_findings": "No active non-suppressed SARIF findings detected.",
        "trace_heading": "Requirement Traceability Summary",
        "no_reqs": "No EARS specification files found under `docs/specs/features/*.spec.md`.",
        "integrity_heading": "Cryptographic Integrity",
        "integrity_note": (
            "Verify offline tamper-evidence with `./scripts/compliance-bundle.sh verify "
            "--bundle <dir|tar.gz>` (SHA-256 manifest + in-toto SLSA v1/v1.1 VSA + optional HMAC)."
        ),
    },
    "es": {
        "title": "Informe Ejecutivo de Auditoría QA-11X",
        "repo": "Repositorio",
        "commit": "Commit SHA",
        "generated": "Generado (UTC)",
        "verdict": "Veredicto Ejecutivo",
        "frameworks": "Marcos de Cumplimiento",
        "frameworks_heading": "Cobertura Multi-Framework de Cumplimiento",
        "framework_col": "Marco",
        "mapped_controls_col": "Controles Mapeados",
        "inventory_heading": "Inventario de Evidencias",
        "metric": "Artefacto de Evidencia",
        "summary": "Resumen",
        "attestation": "Atestación de Veredicto PR",
        "ci_gate": "Compuerta de Verificación CI",
        "not_present": "No presente",
        "sarif_active": "Hallazgos SARIF Activos",
        "sarif_suppressed": "Hallazgos SARIF Suprimidos",
        "ears": "Requisitos EARS",
        "calm": "Arquitectura FINOS CALM",
        "sbom": "SBOMs CycloneDX",
        "openvex": "Declaraciones VEX / OpenVEX",
        "fleet": "Imágenes Fleet Lock",
        "mutation_summary": "Resumen de Mutación AST",
        "sarif_baseline": "Línea Base SARIF",
        "findings_heading": "Hallazgos de Controles de Seguridad (DISA STIG V6R5 / OWASP ASVS 5.0)",
        "no_findings": "No se detectaron hallazgos SARIF activos sin supresión.",
        "trace_heading": "Resumen de Trazabilidad de Requisitos",
        "no_reqs": "No se encontraron especificaciones EARS en `docs/specs/features/*.spec.md`.",
        "integrity_heading": "Integridad Criptográfica",
        "integrity_note": (
            "Verifique la integridad sin red con `./scripts/compliance-bundle.sh verify "
            "--bundle <dir|tar.gz>` (manifiesto SHA-256 + SLSA v1/v1.1 VSA + HMAC opcional)."
        ),
    },
}


@dataclass(frozen=True)
class ReportContext:
    """Bundled parameters for executive report rendering."""

    evidence: CollectedEvidence
    rows: tuple[TraceabilityRow, ...]
    verdict: str
    timestamp: str
    lang: str = "en"
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS


def _attestation_is_blocked(att: AttestationEvidence) -> bool:
    upper = att.verdict.upper()
    return (
        att.breaker_blocked
        or att.release_gate_decision.upper() == "NO_GO"
        or "BLOQUEADO" in upper
        or "BLOCKED" in upper
    )


def _ci_gate_is_blocked(ci_gate: CiGateEvidence | None) -> bool:
    if ci_gate is None:
        return False
    return ci_gate.exit_code != 0 or ci_gate.verdict == "FAIL"


def _has_blocking_sarif(evidence: CollectedEvidence) -> bool:
    return any(
        not item.is_suppressed and item.severity in BLOCKING_SEVERITIES
        for item in evidence.sarif.findings
    )


def _attestation_blocked_signal(evidence: CollectedEvidence) -> bool:
    return evidence.attestation is not None and _attestation_is_blocked(evidence.attestation)


def _mutation_is_failed(evidence: CollectedEvidence) -> bool:
    return evidence.mutation_summary is not None and evidence.mutation_summary.status == "FAILED"


def _has_blocking_signals(evidence: CollectedEvidence) -> bool:
    return (
        _attestation_blocked_signal(evidence)
        or _ci_gate_is_blocked(evidence.ci_gate)
        or _mutation_is_failed(evidence)
        or _has_blocking_sarif(evidence)
    )


def _has_affected_openvex_counts(evidence: CollectedEvidence) -> bool:
    vex = evidence.supply_chain.openvex
    if vex is None:
        return False
    return any(status == "affected" and count > 0 for status, count in vex.status_counts)


def _has_affected_vex(evidence: CollectedEvidence) -> bool:
    if any(stmt.status == "affected" for stmt in evidence.supply_chain.vex_statements):
        return True
    return _has_affected_openvex_counts(evidence)


def _has_supply_chain_warnings(evidence: CollectedEvidence) -> bool:
    lock = evidence.supply_chain.fleet_lock
    if lock is not None and lock.certified_images < lock.total_images:
        return True
    return _has_affected_vex(evidence)


def _has_medium_findings(evidence: CollectedEvidence) -> bool:
    return any(
        not item.is_suppressed and item.severity == "MEDIUM" for item in evidence.sarif.findings
    )


def _has_draft_specs(evidence: CollectedEvidence) -> bool:
    return any(req.status != "APPROVED" for req in evidence.specs.requirements)


def _ci_gate_is_skipped(ci_gate: CiGateEvidence | None) -> bool:
    return ci_gate is not None and ci_gate.verdict == "SKIPPED"


def _has_expired_baseline(evidence: CollectedEvidence) -> bool:
    return evidence.sarif_baseline is not None and evidence.sarif_baseline.expired_count > 0


def _has_governance_warnings(evidence: CollectedEvidence) -> bool:
    return (
        _has_medium_findings(evidence)
        or _has_draft_specs(evidence)
        or _has_expired_baseline(evidence)
    )


def _has_conditional_signals(evidence: CollectedEvidence) -> bool:
    if evidence.attestation is None or _ci_gate_is_skipped(evidence.ci_gate):
        return True
    return _has_governance_warnings(evidence) or _has_supply_chain_warnings(evidence)


def compute_overall_verdict(evidence: CollectedEvidence) -> str:
    """Compute executive release verdict: `PASS`, `CONDITIONAL`, or `BLOCKED`."""
    if _has_blocking_signals(evidence):
        return "BLOCKED"
    if _has_conditional_signals(evidence):
        return "CONDITIONAL"
    return "PASS"


def _format_attestation_summary(att: AttestationEvidence | None, missing_label: str) -> str:
    if att is None:
        return missing_label
    return f"{att.verdict} (gate={att.release_gate_decision}, hmac={att.hmac_status})"


def _format_ci_coverage_detail(ci_gate: CiGateEvidence) -> str | None:
    if ci_gate.coverage is None:
        return None
    cov = ci_gate.coverage
    if cov.branch_pct is not None:
        return f"line_cov={cov.line_pct:.2f}%, branch_cov={cov.branch_pct:.2f}%"
    return f"line_cov={cov.line_pct:.2f}%"


def _ci_gate_extra_details(ci_gate: CiGateEvidence) -> list[str]:
    extras: list[str] = []
    cov_text = _format_ci_coverage_detail(ci_gate)
    if cov_text is not None:
        extras.append(cov_text)
    if ci_gate.tests is not None:
        extras.append(f"tests={ci_gate.tests.passed}/{ci_gate.tests.total}")
    if ci_gate.mutation_msi_pct is not None:
        extras.append(f"msi={ci_gate.mutation_msi_pct:.2f}%")
    if ci_gate.mutation_mode is not None:
        extras.append(f"mutation_mode={ci_gate.mutation_mode}")
    return extras


def _format_ci_gate_summary(ci_gate: CiGateEvidence | None, missing_label: str) -> str:
    if ci_gate is None:
        return missing_label
    details = [
        f"provider={ci_gate.provider}",
        f"tier={ci_gate.tier}",
        *_ci_gate_extra_details(ci_gate),
    ]
    return f"{ci_gate.verdict} ({', '.join(details)})"


def _format_supply_chain_text(evidence: CollectedEvidence) -> tuple[str, str]:
    sc = evidence.supply_chain
    vex_text = str(len(sc.vex_statements))
    fleet_text = (
        f"{sc.fleet_lock.certified_images}/{sc.fleet_lock.total_images}"
        if sc.fleet_lock is not None
        else "0"
    )
    return (vex_text, fleet_text)


def _format_wave45_inventory_lines(
    evidence: CollectedEvidence, labels: dict[str, str], timestamp: str
) -> list[str]:
    rows: list[str] = []
    if evidence.mutation_summary is not None:
        ms = evidence.mutation_summary
        msi = f"{ms.mutation_msi_pct:.2f}%" if ms.mutation_msi_pct is not None else "N/A"
        rows.append(
            f"| {labels['mutation_summary']} | {ms.status} (mode={ms.mutation_mode}, msi={msi}) |"
        )
    if evidence.sarif_baseline is not None:
        bl = evidence.sarif_baseline
        active_count, expired_count = bl.status_counts_at(timestamp)
        rows.append(
            f"| {labels['sarif_baseline']} | "
            f"{bl.entry_count} (active={active_count}, expired={expired_count}) |"
        )
    return rows


def _format_inventory_lines(
    evidence: CollectedEvidence, labels: dict[str, str], timestamp: str
) -> list[str]:
    active_count = sum(1 for item in evidence.sarif.findings if not item.is_suppressed)
    suppressed_count = len(evidence.sarif.findings) - active_count
    att_text = _format_attestation_summary(evidence.attestation, labels["not_present"])
    ci_text = _format_ci_gate_summary(evidence.ci_gate, labels["not_present"])
    vex_text, fleet_text = _format_supply_chain_text(evidence)
    calm_text = (
        f"{len(evidence.calm.nodes)} nodes, {len(evidence.calm.relationships)} relationships, "
        f"{len(evidence.calm.controls)} controls"
    )
    return [
        f"| {labels['metric']} | {labels['summary']} |",
        "| :--- | :--- |",
        f"| {labels['attestation']} | {att_text} |",
        f"| {labels['ci_gate']} | {ci_text} |",
        f"| {labels['sarif_active']} | {active_count} |",
        f"| {labels['sarif_suppressed']} | {suppressed_count} |",
        f"| {labels['ears']} | {len(evidence.specs.requirements)} |",
        f"| {labels['calm']} | {calm_text} |",
        f"| {labels['sbom']} | {len(evidence.supply_chain.sboms)} |",
        f"| {labels['openvex']} | {vex_text} |",
        f"| {labels['fleet']} | {fleet_text} |",
        *_format_wave45_inventory_lines(evidence, labels, timestamp),
    ]


def _format_finding_row(rule_id: str, severity: str, location: str) -> str:
    mapping = lookup_control(rule_id)
    stigs = ", ".join(mapping.stig_ids)
    asvs = ", ".join(mapping.asvs_ids)
    return f"| `{rule_id}` | {severity} | {stigs} | {asvs} | `{location}` |"


def _format_finding_location(uri: str, start_line: int | None) -> str:
    return f"{uri}:{start_line}" if start_line is not None else uri


def _format_findings_lines(evidence: CollectedEvidence, labels: dict[str, str]) -> list[str]:
    active = [item for item in evidence.sarif.findings if not item.is_suppressed]
    if not active:
        return [labels["no_findings"]]
    rows = [
        _format_finding_row(
            item.rule_id,
            item.severity,
            _format_finding_location(item.artifact_uri, item.start_line),
        )
        for item in active[:25]
    ]
    return [
        "| Rule | Severity | STIG V6R5 | OWASP ASVS 5.0 | Location |",
        "| :--- | :---: | :--- | :--- | :--- |",
        *rows,
    ]


def _format_traceability_lines(
    rows: tuple[TraceabilityRow, ...], labels: dict[str, str]
) -> list[str]:
    if not rows:
        return [labels["no_reqs"]]
    lines = [
        "| REQ-NNN | Status | Blockers | Verdict |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for row in rows[:50]:
        lines.append(
            f"| `{row.req_id}` | {row.status} | {row.sarif_blockers} | **{row.verdict}** |"
        )
    return lines


def _collect_rule_ids_for_coverage(
    evidence: CollectedEvidence, rows: tuple[TraceabilityRow, ...]
) -> set[str]:
    rule_ids = {item.rule_id for item in evidence.sarif.findings}
    for row in rows:
        rule_ids.update(row.linked_controls)
    for ctrl in evidence.calm.controls:
        rule_ids.add(ctrl.control_id)
    return rule_ids


def _format_frameworks_section(context: ReportContext, labels: dict[str, str]) -> list[str]:
    if is_default_frameworks(context.frameworks):
        return []
    rule_ids = _collect_rule_ids_for_coverage(context.evidence, context.rows)
    lines = [
        f"## {labels['frameworks_heading']}",
        "",
        f"| {labels['framework_col']} | {labels['mapped_controls_col']} |",
        "| :--- | :---: |",
    ]
    for fw in context.frameworks:
        mapped = {
            fw_id for rule_id in rule_ids for fw_id in lookup_control(rule_id).ids_for_framework(fw)
        }
        lines.append(f"| {FRAMEWORK_LABELS[fw]} (`{fw}`) | {len(mapped)} |")
    lines.append("")
    return lines


def render_executive_report(context: ReportContext) -> str:
    """Render deterministic `EXECUTIVE_AUDIT_REPORT.md` in English or Spanish."""
    lang = context.lang if context.lang in SUPPORTED_LANGS else "en"
    labels = _LABELS[lang]
    ev = context.evidence
    header_lines = [
        f"# {labels['title']}",
        "",
        f"- **{labels['repo']}:** `{ev.repo_name}`",
        f"- **{labels['commit']}:** `{ev.commit_sha}`",
        f"- **{labels['generated']}:** `{context.timestamp}`",
        f"- **{labels['verdict']}:** **`{context.verdict}`**",
    ]
    if not is_default_frameworks(context.frameworks):
        header_lines.append(f"- **{labels['frameworks']}:** `{', '.join(context.frameworks)}`")
    sections: list[str] = [
        *header_lines,
        "",
        f"## {labels['inventory_heading']}",
        "",
        *_format_inventory_lines(ev, labels, context.timestamp),
        "",
        *_format_frameworks_section(context, labels),
        f"## {labels['findings_heading']}",
        "",
        *_format_findings_lines(ev, labels),
        "",
        f"## {labels['trace_heading']}",
        "",
        *_format_traceability_lines(context.rows, labels),
        "",
        f"## {labels['integrity_heading']}",
        "",
        labels["integrity_note"],
        "",
    ]
    return "\n".join(sections)
