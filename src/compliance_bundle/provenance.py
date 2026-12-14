# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""in-toto SLSA v1 provenance, SLSA v1.1 VSA, signed bundle manifest, and offline verifier."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from compliance_bundle import __version__
from compliance_bundle._security import (
    canonical_json_bytes,
    deterministic_uuid,
    hmac_sha256_hex,
    sha256_bytes,
)
from compliance_bundle._verify_bundle import (
    IN_TOTO_STATEMENT_TYPE,
    MANIFEST_FILENAME,
    PROVENANCE_FILENAME,
    SLSA_PROVENANCE_TYPE,
    SLSA_VSA_TYPE,
    VerificationResult,
    verify_bundle,
)
from compliance_bundle.collectors import CollectedEvidence

BUILD_TYPE = "https://qa-11x.tecnoconsultores.net/compliance-bundle/v1"
BUILDER_ID = "https://github.com/tecno-consultores/qa-11x-compliance-bundle"
POLICY_URI = "https://qa-11x.tecnoconsultores.net/policy/standard-11x/v1"
SIGNING_KEY_ENV = "COMPLIANCE_SIGNING_KEY"

__all__ = [
    "BUILDER_ID",
    "BUILD_TYPE",
    "IN_TOTO_STATEMENT_TYPE",
    "MANIFEST_FILENAME",
    "POLICY_URI",
    "PROVENANCE_FILENAME",
    "SIGNING_KEY_ENV",
    "SLSA_PROVENANCE_TYPE",
    "SLSA_VSA_TYPE",
    "BundleFileEntry",
    "ManifestContext",
    "VerificationResult",
    "build_bundle_manifest",
    "build_in_toto_statement",
    "build_slsa_vsa_statement",
    "render_in_toto_jsonl",
    "verify_bundle",
]


@dataclass(frozen=True)
class BundleFileEntry:
    """Single deterministic file digest record inside `bundle-manifest.json`."""

    path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry to JSON dictionary."""
        return {"path": self.path, "sha256": self.sha256, "size_bytes": self.size_bytes}


@dataclass(frozen=True)
class ManifestContext:
    """Metadata required to assemble `bundle-manifest.json`."""

    repository: str
    commit_sha: str
    timestamp: str
    verdict: str


def _ordered_subjects_list(subjects: tuple[BundleFileEntry, ...]) -> list[dict[str, Any]]:
    ordered = sorted(subjects, key=lambda item: item.path)
    return [{"name": item.path, "digest": {"sha256": item.sha256}} for item in ordered]


def _resolved_input_deps(evidence: CollectedEvidence) -> list[dict[str, Any]]:
    return [
        {"uri": f"repo://{digest.rel_path}", "digest": {"sha256": digest.sha256}}
        for digest in evidence.all_source_digests()
    ]


def build_in_toto_statement(
    evidence: CollectedEvidence,
    subjects: tuple[BundleFileEntry, ...],
    timestamp: str,
    lang: str,
) -> dict[str, Any]:
    """Build deterministic in-toto Statement v1 with SLSA Provenance v1 predicate."""
    invocation_seed = f"in-toto:{evidence.repo_name}:{evidence.commit_sha}:{timestamp}"
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": _ordered_subjects_list(subjects),
        "predicateType": SLSA_PROVENANCE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "repository": evidence.repo_name,
                    "commitSha": evidence.commit_sha,
                    "lang": lang,
                },
                "resolvedDependencies": _resolved_input_deps(evidence),
            },
            "runDetails": {
                "builder": {
                    "id": BUILDER_ID,
                    "version": {"qa-11x-compliance-bundle": __version__},
                },
                "metadata": {
                    "invocationId": deterministic_uuid(invocation_seed),
                    "startedOn": timestamp,
                    "finishedOn": timestamp,
                },
            },
        },
    }


def build_slsa_vsa_statement(
    evidence: CollectedEvidence,
    subjects: tuple[BundleFileEntry, ...],
    timestamp: str,
    verdict: str,
) -> dict[str, Any]:
    """Build deterministic SLSA v1.1 Verification Summary Attestation (VSA) record."""
    passed = verdict == "PASS"
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": _ordered_subjects_list(subjects),
        "predicateType": SLSA_VSA_TYPE,
        "predicate": {
            "verifier": {
                "id": BUILDER_ID,
                "version": {"qa-11x-compliance-bundle": __version__},
            },
            "timeVerified": timestamp,
            "resourceUri": f"repo://{evidence.repo_name}@{evidence.commit_sha}",
            "policy": {"uri": POLICY_URI},
            "inputAttestations": _resolved_input_deps(evidence),
            "verificationResult": "PASSED" if passed else "FAILED",
            "verifiedLevels": ["QA_11X_VERIFIED"] if passed else [],
            "slsaVersion": "1.1",
        },
    }


def render_in_toto_jsonl(*statements: dict[str, Any]) -> str:
    """Serialize one or more in-toto statements as canonical multi-line JSONL."""
    lines = [
        json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for stmt in statements
    ]
    return "\n".join(lines) + "\n"


def build_bundle_manifest(
    context: ManifestContext,
    files: tuple[BundleFileEntry, ...],
    signing_key: str | None = None,
) -> dict[str, Any]:
    """Build deterministic `bundle-manifest.json` with SHA-256 and optional HMAC-SHA256 seal."""
    ordered = sorted(files, key=lambda item: item.path)
    core: dict[str, Any] = {
        "schema_version": 1,
        "bundle_version": __version__,
        "generated_at_utc": context.timestamp,
        "repository": context.repository,
        "commit_sha": context.commit_sha,
        "verdict": context.verdict,
        "files": [entry.to_dict() for entry in ordered],
    }
    canonical = canonical_json_bytes(core)
    manifest: dict[str, Any] = {
        **core,
        "manifest_sha256": sha256_bytes(canonical),
    }
    if signing_key:
        manifest["hmac_sha256"] = hmac_sha256_hex(signing_key, canonical)
    return manifest
