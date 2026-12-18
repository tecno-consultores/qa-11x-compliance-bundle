# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""NIST OSCAL v1.1.3 `assessment-results` deterministic builder."""

from __future__ import annotations

from typing import Any

from compliance_bundle import __version__
from compliance_bundle._oscal_vex import (
    build_back_matter,
    build_ci_gate_observation,
    build_mutation_summary_observation,
    build_sarif_baseline_observation,
    build_vex_risks,
    make_relevant_evidence,
)
from compliance_bundle._security import deterministic_uuid
from compliance_bundle.collectors import (
    AttestationEvidence,
    CollectedEvidence,
    SarifFinding,
)
from compliance_bundle.control_catalog import (
    DEFAULT_FRAMEWORKS,
    FRAMEWORK_PROP_NAMES,
    ControlMapping,
    is_default_frameworks,
    lookup_control,
)

OSCAL_VERSION = "1.1.3"
BASELINE_CONTROLS: tuple[str, ...] = ("QA-RULE-ZERO", "QA-GIT-GATE-01")


def _observation(
    seed_prefix: str,
    title: str,
    description: str,
    timestamp: str,
) -> dict[str, Any]:
    return {
        "uuid": deterministic_uuid(f"{seed_prefix}:obs:{title}"),
        "title": title,
        "description": description,
        "methods": ["EXAMINE", "TEST"],
        "collected": timestamp,
    }


def _attach_relevant_evidence(
    obs: dict[str, Any], rel_paths: tuple[str, ...], resource_map: dict[str, str]
) -> dict[str, Any]:
    relevant = make_relevant_evidence(rel_paths, resource_map)
    if relevant:
        obs["relevant-evidence"] = relevant
    return obs


def _build_attestation_observation(
    prefix: str,
    att: AttestationEvidence | None,
    timestamp: str,
    resource_map: dict[str, str],
) -> dict[str, Any]:
    if att is None:
        desc = "No pr_verdict_attestation.json found in workspace."
        paths: tuple[str, ...] = ()
    else:
        desc = (
            f"Verified SHA-256 attestation ({att.verdict}, "
            f"gate={att.release_gate_decision}, hmac={att.hmac_status})."
        )
        paths = (att.source_file,)
    obs = _observation(prefix, "PR Verdict Attestation", desc, timestamp)
    return _attach_relevant_evidence(obs, paths, resource_map)


def _build_supply_chain_observation(
    prefix: str,
    evidence: CollectedEvidence,
    timestamp: str,
    resource_map: dict[str, str],
) -> dict[str, Any]:
    sc = evidence.supply_chain
    vex_count = len(sc.vex_statements)
    fleet_desc = (
        f"{sc.fleet_lock.certified_images}/{sc.fleet_lock.total_images} certified images"
        if sc.fleet_lock is not None
        else "not present"
    )
    obs = _observation(
        prefix,
        "Supply Chain (CycloneDX SBOM, VEX/OpenVEX, Fleet Lock)",
        f"SBOMs={len(sc.sboms)}, VEX statements={vex_count}, fleet.lock={fleet_desc}.",
        timestamp,
    )
    paths = tuple(item.rel_path for item in sc.source_digests())
    return _attach_relevant_evidence(obs, paths, resource_map)


def _optional_observations(
    evidence: CollectedEvidence, timestamp: str, resource_map: dict[str, str]
) -> list[dict[str, Any]]:
    prefix = f"{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    extra: list[dict[str, Any]] = []
    if evidence.ci_gate is not None:
        extra.append(build_ci_gate_observation(prefix, evidence.ci_gate, timestamp, resource_map))
    if evidence.mutation_summary is not None:
        extra.append(
            build_mutation_summary_observation(
                prefix, evidence.mutation_summary, timestamp, resource_map
            )
        )
    if evidence.sarif_baseline is not None:
        extra.append(
            build_sarif_baseline_observation(
                prefix, evidence.sarif_baseline, timestamp, resource_map
            )
        )
    return extra


def _build_observations(
    evidence: CollectedEvidence, timestamp: str, resource_map: dict[str, str]
) -> list[dict[str, Any]]:
    prefix = f"{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    sarif_paths = tuple(item.rel_path for item in evidence.sarif.source_files)
    spec_calm_paths = tuple(
        item.rel_path for item in (*evidence.specs.source_files, *evidence.calm.source_files)
    )
    observations = [
        _build_attestation_observation(prefix, evidence.attestation, timestamp, resource_map),
        _attach_relevant_evidence(
            _observation(
                prefix,
                "SARIF v2.1.0 Static Security Scan",
                (
                    f"Ingested {len(evidence.sarif.source_files)} SARIF file(s) with "
                    f"{len(evidence.sarif.findings)} finding(s)."
                ),
                timestamp,
            ),
            sarif_paths,
            resource_map,
        ),
        _attach_relevant_evidence(
            _observation(
                prefix,
                "EARS Specs & FINOS CALM Architecture",
                (
                    f"Collected {len(evidence.specs.requirements)} EARS requirement(s) and "
                    f"{len(evidence.calm.controls)} CALM control(s) across "
                    f"{len(evidence.calm.nodes)} node(s)."
                ),
                timestamp,
            ),
            spec_calm_paths,
            resource_map,
        ),
        _build_supply_chain_observation(prefix, evidence, timestamp, resource_map),
    ]
    observations.extend(_optional_observations(evidence, timestamp, resource_map))
    return observations


def _control_props(mapping: ControlMapping, severity: str, source: str) -> list[dict[str, str]]:
    return [
        {"name": "qa-11x-rule-id", "value": mapping.rule_id},
        {"name": "severity", "value": severity},
        {"name": "stig-v6r5", "value": ",".join(mapping.stig_ids)},
        {"name": "owasp-asvs-5.0", "value": ",".join(mapping.asvs_ids)},
        {"name": "evidence-source", "value": source},
    ]


def _finding_entry(
    seed: str,
    mapping: ControlMapping,
    state: str,
    description: str,
) -> dict[str, Any]:
    return {
        "uuid": deterministic_uuid(seed),
        "title": f"{mapping.rule_id}: {mapping.title}",
        "description": description,
        "target": {
            "type": "objective-id",
            "target-id": mapping.rule_id,
            "status": {"state": state},
        },
        "props": _control_props(mapping, mapping.default_severity, "qa-11x"),
    }


def _sarif_finding_to_oscal(
    prefix: str, index: int, finding: SarifFinding, obs_uuid: str
) -> dict[str, Any]:
    mapping = lookup_control(finding.rule_id)
    state = "satisfied" if finding.is_suppressed else "not-satisfied"
    location = (
        f"{finding.artifact_uri}:{finding.start_line}"
        if finding.start_line is not None
        else finding.artifact_uri
    )
    entry = _finding_entry(
        f"{prefix}:sarif:{index}:{finding.rule_id}:{location}",
        mapping,
        state,
        f"{finding.message} ({location})",
    )
    entry["related-observations"] = [{"observation-uuid": obs_uuid}]
    entry["props"] = [
        *_control_props(mapping, finding.severity, finding.source_file),
        {"name": "suppressed", "value": "true" if finding.is_suppressed else "false"},
    ]
    return entry


def _attestation_blocked(att: AttestationEvidence) -> bool:
    verdict_upper = att.verdict.upper()
    return (
        att.breaker_blocked
        or att.release_gate_decision.upper() == "NO_GO"
        or "BLOQUEADO" in verdict_upper
        or "BLOCKED" in verdict_upper
    )


def _attestation_finding(prefix: str, att: AttestationEvidence, obs_uuid: str) -> dict[str, Any]:
    state = "not-satisfied" if _attestation_blocked(att) else "satisfied"
    item = _finding_entry(
        f"{prefix}:attestation",
        lookup_control("QA-GIT-GATE-01"),
        state,
        f"PR verdict attestation status: {att.verdict} (gate={att.release_gate_decision}).",
    )
    item["related-observations"] = [{"observation-uuid": obs_uuid}]
    return item


def _calm_findings(prefix: str, evidence: CollectedEvidence, obs_uuid: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for calm_ctrl in evidence.calm.controls:
        entry = _finding_entry(
            f"{prefix}:calm:{calm_ctrl.control_id}",
            lookup_control(calm_ctrl.control_id),
            "satisfied",
            f"Active FINOS CALM architectural control: {calm_ctrl.description}",
        )
        entry["related-observations"] = [{"observation-uuid": obs_uuid}]
        items.append(entry)
    return items


def _build_findings(
    evidence: CollectedEvidence,
    observations: list[dict[str, Any]],
    timestamp: str,
) -> list[dict[str, Any]]:
    prefix = f"{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    findings: list[dict[str, Any]] = []
    if evidence.attestation is not None:
        att_obs = str(observations[0]["uuid"])
        findings.append(_attestation_finding(prefix, evidence.attestation, att_obs))
    sarif_obs = str(observations[1]["uuid"])
    findings.extend(
        _sarif_finding_to_oscal(prefix, idx, item, sarif_obs)
        for idx, item in enumerate(evidence.sarif.findings)
    )
    findings.extend(_calm_findings(prefix, evidence, str(observations[2]["uuid"])))
    return findings


def _collect_reviewed_control_ids(
    evidence: CollectedEvidence, findings: list[dict[str, Any]]
) -> list[str]:
    control_ids: set[str] = set(BASELINE_CONTROLS)
    for finding in findings:
        target = finding.get("target")
        if isinstance(target, dict) and isinstance(target.get("target-id"), str):
            control_ids.add(target["target-id"])
    for req in evidence.specs.requirements:
        control_ids.update(req.referenced_controls)
    return sorted(control_ids)


def _framework_prop_entries(
    mapping: ControlMapping, frameworks: tuple[str, ...]
) -> list[dict[str, str]]:
    return [
        {"name": FRAMEWORK_PROP_NAMES[fw], "value": ",".join(mapping.ids_for_framework(fw))}
        for fw in frameworks
    ]


def _extract_prop_pair(item: Any) -> tuple[str, str] | None:
    if not isinstance(item, dict):
        return None
    name = item.get("name")
    value = item.get("value")
    if name is None or value is None:
        return None
    return (str(name), str(value))


def _props_to_dict(raw_props: Any) -> dict[str, str]:
    if not isinstance(raw_props, list):
        return {}
    result: dict[str, str] = {}
    for item in raw_props:
        pair = _extract_prop_pair(item)
        if pair is not None:
            result[pair[0]] = pair[1]
    return result


def _finding_rule_id(finding: dict[str, Any]) -> str:
    target = finding.get("target")
    if isinstance(target, dict):
        target_id = target.get("target-id")
        if isinstance(target_id, str):
            return target_id
    return "UNKNOWN"


def _rewrite_finding_props(finding: dict[str, Any], frameworks: tuple[str, ...]) -> None:
    mapping = lookup_control(_finding_rule_id(finding))
    by_name = _props_to_dict(finding.get("props"))
    props: list[dict[str, str]] = [
        {"name": "qa-11x-rule-id", "value": mapping.rule_id},
        {"name": "severity", "value": by_name.get("severity", mapping.default_severity)},
        *_framework_prop_entries(mapping, frameworks),
        {"name": "evidence-source", "value": by_name.get("evidence-source", "qa-11x")},
    ]
    if "suppressed" in by_name:
        props.append({"name": "suppressed", "value": by_name["suppressed"]})
    finding["props"] = props


def _apply_extended_framework_props(
    result_entry: dict[str, Any],
    observations: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    frameworks: tuple[str, ...],
) -> None:
    if is_default_frameworks(frameworks):
        return
    fw_prop = {"name": "compliance-frameworks", "value": ",".join(frameworks)}
    result_entry["props"] = [dict(fw_prop)]
    for obs in observations:
        obs_props = obs.setdefault("props", [])
        obs_props.append(dict(fw_prop))
    for finding in findings:
        _rewrite_finding_props(finding, frameworks)


def build_oscal_assessment_results(
    evidence: CollectedEvidence,
    timestamp: str,
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS,
) -> dict[str, Any]:
    """Build a deterministic NIST OSCAL v1.1.3 `assessment-results` document."""
    root_seed = f"oscal:{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    prefix = f"{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    ap_href, resource_map, back_matter = build_back_matter(evidence, root_seed)
    observations = _build_observations(evidence, timestamp, resource_map)
    findings = _build_findings(evidence, observations, timestamp)
    risks = build_vex_risks(prefix, evidence, str(observations[3]["uuid"]), frameworks)
    reviewed_ids = _collect_reviewed_control_ids(evidence, findings)

    result_entry: dict[str, Any] = {
        "uuid": deterministic_uuid(f"{root_seed}:result:0"),
        "title": "QA-11X Automated DevSecOps Assessment",
        "description": (
            "Deterministic offline aggregation of QA-11X attestation, SARIF v2.1.0, "
            "EARS specs, FINOS CALM architecture, CI gate results, and supply-chain VEX artifacts."
        ),
        "start": timestamp,
        "end": timestamp,
        "reviewed-controls": {
            "control-selections": [
                {"include-controls": [{"control-id": cid} for cid in reviewed_ids]}
            ]
        },
        "observations": observations,
    }
    if findings:
        result_entry["findings"] = findings
    if risks:
        result_entry["risks"] = risks
    _apply_extended_framework_props(result_entry, observations, findings, frameworks)

    return {
        "assessment-results": {
            "uuid": deterministic_uuid(f"{root_seed}:document"),
            "metadata": {
                "title": f"QA-11X Compliance Assessment Results — {evidence.repo_name}",
                "last-modified": timestamp,
                "version": __version__,
                "oscal-version": OSCAL_VERSION,
                "props": [
                    {"name": "qa-11x-bundle-version", "value": __version__},
                    {"name": "repository", "value": evidence.repo_name},
                    {"name": "commit-sha", "value": evidence.commit_sha},
                ],
            },
            "import-ap": {"href": ap_href},
            "results": [result_entry],
            "back-matter": back_matter,
        }
    }
