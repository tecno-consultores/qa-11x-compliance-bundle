# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Trimodal (Virgin / Nominal / Degraded) fixture builders for unit tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from compliance_bundle._security import canonical_json_bytes, hmac_sha256_hex, sha256_bytes

FAKE_ATTESTATION_KEY = "fake-attestation-key-qa11x-unit-0001"
FAKE_SIGNING_KEY = "fake-signing-key-qa11x-unit-0002"
FIXED_TS = "2026-12-13T18:00:00Z"
SAMPLE_HEAD_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"


def write_json(path: Path, payload: Any) -> Path:
    """Write deterministic JSON fixture file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def make_attestation_payload(
    *,
    verdict: str = "APTO PARA MERGE",
    decision: str = "GO",
    breaker_blocked: bool = False,
    hmac_key: str | None = FAKE_ATTESTATION_KEY,
    manifest_sha256: str | None = "f" * 64,
) -> dict[str, Any]:
    """Create a cryptographically valid pr_verdict_attestation.json payload (R1)."""
    core: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": FIXED_TS,
        "git_head_sha": SAMPLE_HEAD_SHA,
        "git_tree_sha": "0123456789abcdef0123456789abcdef01234567",
        "worktree_clean": True,
        "manifest_sha256": manifest_sha256,
        "verdict": verdict,
        "risk_level": "BAJO",
        "changed_files": ["src/app.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "release_gate": {"decision": decision, "scope": "full"},
        "diff_coverage": {
            "status": "PASSED",
            "line_coverage_pct": 98.5,
            "branch_coverage_pct": 96.0,
        },
        "breaker_health": {
            "blocked": breaker_blocked,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "blocking_reasons": ["gate blocked"] if breaker_blocked else [],
    }
    canonical = canonical_json_bytes(core)
    doc: dict[str, Any] = {**core, "attestation_sha256": sha256_bytes(canonical)}
    if hmac_key:
        doc["hmac_sha256"] = hmac_sha256_hex(hmac_key, canonical)
    return doc


def make_ci_gate_payload(
    *, verdict: str = "PASS", exit_code: int = 0, skipped_gates: int = 0
) -> dict[str, Any]:
    """Create a canonical `ci_gate_result.json` (schema_version 1.0.0) fixture."""
    return {
        "schema_version": "1.0.0",
        "provider": "gitlab",
        "tier": "enterprise",
        "lang": "en",
        "blast_plan_tier": "pr-targeted",
        "estimated_savings_pct": 50,
        "graph": "PASS",
        "skipped_gates": skipped_gates,
        "sarif_path": ".agents/artifacts/qa11x.sarif",
        "verdict_sha": "a1b2c3d4e5f6",
        "exports": ".agents/artifacts/gl-sast-report.json",
        "verdict": verdict,
        "exit_code": exit_code,
    }


def create_virgin_repo(root: Path) -> Path:
    """Create a minimal Virgin repository with no SARIF, VEX, CALM, or attestation."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Virgin Repo\n", encoding="utf-8")
    return root


def _write_nominal_sarif(root: Path) -> None:
    line_hash = hashlib.sha256(b"SEC-14|src/audit.py|42").hexdigest()
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "@sinfallas/mcp-qa-11x", "version": "3.20.1"}},
                "results": [
                    {
                        "ruleId": "SEC-14",
                        "level": "warning",
                        "message": {
                            "text": (
                                "Suppressed audit check using Bearer fake-secret-token-12345678 "
                                "and npm_fakeTokenValue9999 at /home/alice/repo/app.py"
                            )
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./src/audit.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": line_hash},
                        "properties": {"severity": "INFO"},
                        "suppressions": [
                            {
                                "kind": "inSource",
                                "status": "accepted",
                                "justification": "Covered by pg_advisory_xact_lock ADR-001",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    write_json(root / ".agents/artifacts/qa11x.sarif", sarif_doc)


def _write_nominal_spec(root: Path) -> None:
    spec_text = (
        "# Feature Spec: Compliance Evidence\n\n"
        "- **Spec-ID:** SPEC-001\n"
        "- **Status:** APPROVED\n\n"
        "## 1. Requirements (EARS)\n\n"
        "- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL enforce SEC-14 WORM "
        "hash-chains and QA-PG17-RLS isolation.\n"
        "- **REQ-002** `[MUST]` (`Event-driven`): WHEN bundling releases THE SYSTEM SHALL "
        "verify QA-GIT-GATE-01 and SEC-CI-ACTION-REF.\n\n"
        "## 4. Conformance Matrix\n\n"
        "| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |\n"
        "| :--- | :---: | :---: | :--- | :--- | :--- |\n"
        "| REQ-001 | MUST | PASS | `src/audit.py:L1` "
        "| `tests/test_audit.unit.py:L10` | Verified |\n"
        "| REQ-002 | MUST | PASS | `src/release.py:L1` "
        "| `tests/test_release.unit.py:L10` | Verified |\n"
    )
    spec_path = root / "docs/specs/features/compliance.spec.md"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(spec_text, encoding="utf-8")


def _write_nominal_calm(root: Path) -> None:
    calm_doc = {
        "$schema": "https://calm.finos.org/release/1.2/meta/calm.json",
        "nodes": [
            {"unique-id": "api-svc", "node-type": "service", "name": "API Service"},
            {"unique-id": "pg17-db", "node-type": "database", "name": "PostgreSQL 17"},
        ],
        "relationships": [
            {
                "unique-id": "rel-api-pg",
                "protocol": "TLS",
                "relationship-type": {
                    "connects": {
                        "source": {"node": "api-svc"},
                        "destination": {"node": "pg17-db"},
                    }
                },
            }
        ],
        "controls": {
            "postgres-rls-isolation": {
                "description": "Forced RLS tenant isolation.",
                "nodes": ["pg17-db"],
                "relationships": ["rel-api-pg"],
                "requirements": [
                    {
                        "config": {
                            "control-id": "QA-PG17-RLS",
                            "name": "PostgreSQL 17 Forced RLS",
                        }
                    }
                ],
            },
            "worm-hmac-audit": {
                "description": "WORM HMAC audit chain.",
                "nodes": ["pg17-db"],
                "relationships": ["rel-api-pg"],
                "requirements": [
                    {
                        "config": {
                            "control-id": "SEC-14",
                            "name": "WORM HMAC Audit Chain",
                        }
                    }
                ],
            },
        },
    }
    write_json(root / "architecture/service.calm.json", calm_doc)


def _write_nominal_supply_chain(root: Path) -> None:
    write_json(
        root / "sbom.cyclonedx.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"name": "compliance-bundle", "version": "0.3.0"}],
            "vulnerabilities": [
                {
                    "id": "CVE-2026-0002",
                    "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable",
                        "detail": "Unused optional parser path.",
                    },
                    "affects": [{"ref": "pkg:pypi/compliance-bundle@0.3.0"}],
                }
            ],
        },
    )
    write_json(
        root / ".openvex.json",
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2026-0001"},
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_present",
                    "products": [{"@id": "pkg:pypi/compliance-bundle@0.3.0"}],
                }
            ],
        },
    )
    write_json(
        root / "fleet.lock.json",
        {
            "schema_version": "1.0",
            "manifest_sha256": "sha256:" + ("a" * 64),
            "certified_at": FIXED_TS,
            "images": [
                {
                    "id": "base-python-uv",
                    "repo": "sinfallas/base-python-uv",
                    "tag": "3.15",
                    "digest": "sha256:" + ("b" * 64),
                    "platforms": ["linux/amd64"],
                    "certified": True,
                }
            ],
        },
    )


def create_nominal_repo(root: Path) -> Path:
    """Create a full Nominal QA-11X repository containing all supported artifacts."""
    root.mkdir(parents=True, exist_ok=True)
    write_json(
        root / ".agents/artifacts/pr_verdict_attestation.json",
        make_attestation_payload(),
    )
    write_json(root / ".agents/artifacts/ci_gate_result.json", make_ci_gate_payload())
    _write_nominal_sarif(root)
    _write_nominal_spec(root)
    _write_nominal_calm(root)
    _write_nominal_supply_chain(root)
    return root
