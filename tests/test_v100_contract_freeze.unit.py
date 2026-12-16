# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Frozen v1.0.0 schema validation and qa-11x-hub metadata bridge tests (REQ-005)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

from bundle_fixtures import FAKE_ATTESTATION_KEY, FAKE_SIGNING_KEY, FIXED_TS, create_nominal_repo
from compliance_bundle import __version__
from compliance_bundle._security import parse_json_strict
from compliance_bundle.cli import main
from compliance_bundle.provenance import verify_bundle
from oscal_validator import validate_oscal_113

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"

_TYPE_CHECKERS: dict[str, Any] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}

_HUB_FORBIDDEN_SOURCE_KEYS = frozenset(
    {"snippet", "contextRegion", "contents", "rendered", "source_code", "raw_source"}
)


def _matches_type(value: Any, expected: str | list[str]) -> bool:
    allowed = [expected] if isinstance(expected, str) else expected
    return any(_TYPE_CHECKERS[kind](value) for kind in allowed)


def _check_string(value: str, schema: dict[str, Any], path: str) -> list[str]:
    errs: list[str] = []
    if "minLength" in schema and len(value) < int(schema["minLength"]):
        errs.append(f"{path}: shorter than minLength {schema['minLength']}")
    if "pattern" in schema and not re.search(str(schema["pattern"]), value):
        errs.append(f"{path}: {value!r} fails pattern {schema['pattern']!r}")
    return errs


def _check_number(value: int | float, schema: dict[str, Any], path: str) -> list[str]:
    if "minimum" in schema and value < schema["minimum"]:
        return [f"{path}: {value} < {schema['minimum']}"]
    return []


def _check_scalar(value: Any, schema: dict[str, Any], path: str) -> list[str]:
    errs: list[str] = []
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: {value!r} not in {schema['enum']!r}")
    if isinstance(value, str):
        errs.extend(_check_string(value, schema, path))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        errs.extend(_check_number(value, schema, path))
    return errs


def _check_object_keys(value: dict[str, Any], schema: dict[str, Any], path: str) -> list[str]:
    missing = [
        f"{path}: missing required {key!r}"
        for key in schema.get("required", ())
        if key not in value
    ]
    if schema.get("additionalProperties") is not False:
        return missing
    extras = sorted(set(value) - set(schema.get("properties", {})))
    return [*missing, f"{path}: unexpected properties {extras!r}"] if extras else missing


def _check_object(value: dict[str, Any], schema: dict[str, Any], path: str) -> list[str]:
    errs = _check_object_keys(value, schema, path)
    props: dict[str, dict[str, Any]] = schema.get("properties", {})
    for key, sub_schema in props.items():
        if key in value:
            errs.extend(validate_schema(value[key], sub_schema, f"{path}.{key}"))
    return errs


def validate_schema(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Pure-stdlib Draft 2020-12 subset validator (zero external dependencies)."""
    expected_type = schema.get("type")
    if expected_type is not None and not _matches_type(value, expected_type):
        return [f"{path}: expected {expected_type!r}, got {type(value).__name__}"]
    errs = _check_scalar(value, schema, path)
    if isinstance(value, dict):
        errs.extend(_check_object(value, schema, path))
    elif isinstance(value, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(value):
            errs.extend(validate_schema(item, schema["items"], f"{path}[{idx}]"))
    return errs


def _load_schema(filename: str) -> dict[str, Any]:
    raw = (SCHEMAS_DIR / filename).read_text(encoding="utf-8")
    data = parse_json_strict(raw, filename)
    assert isinstance(data, dict)
    return data


def _collect_keys_recursive(node: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        found.update(node.keys())
        for val in node.values():
            found.update(_collect_keys_recursive(val))
    elif isinstance(node, list):
        for item in node:
            found.update(_collect_keys_recursive(item))
    return found


def test_v100_frozen_bundle_schemas_and_oscal_113_contract(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """REQ-005: freeze bundle-manifest v1, traceability-matrix v1, OSCAL 1.1.3 & in-toto/SLSA."""
    assert __version__ == "1.0.0"
    repo_dir = create_nominal_repo(tmp_path / "nominal-repo")
    out_dir = tmp_path / "bundle-out"
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    monkeypatch.setenv("COMPLIANCE_SIGNING_KEY", FAKE_SIGNING_KEY)

    rc = main(
        [
            "build",
            "--repo",
            str(repo_dir),
            "--output",
            str(out_dir),
            "--timestamp",
            FIXED_TS,
            "--archive",
        ]
    )
    assert rc == 0
    assert verify_bundle(out_dir, signing_key=FAKE_SIGNING_KEY).valid is True

    manifest = parse_json_strict(
        (out_dir / "bundle-manifest.json").read_text(encoding="utf-8"),
        "bundle-manifest.json",
    )
    assert manifest["bundle_version"] == "1.0.0"
    assert validate_schema(manifest, _load_schema("bundle-manifest.v1.schema.json")) == []

    matrix = parse_json_strict(
        (out_dir / "traceability-matrix.json").read_text(encoding="utf-8"),
        "traceability-matrix.json",
    )
    assert validate_schema(matrix, _load_schema("traceability-matrix.v1.schema.json")) == []

    oscal_doc = parse_json_strict(
        (out_dir / "oscal-assessment-results.json").read_text(encoding="utf-8"),
        "oscal-assessment-results.json",
    )
    assert validate_oscal_113(oscal_doc) == []

    prov_schema = _load_schema("provenance-statement.v1.schema.json")
    prov_lines = [
        ln
        for ln in (out_dir / "provenance.intoto.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(prov_lines) == 2
    for line in prov_lines:
        parsed_line = parse_json_strict(line, "provenance.intoto.jsonl")
        assert validate_schema(parsed_line, prov_schema) == []


def test_v100_hub_compliance_manifest_ingest_compatibility(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """REQ-005: verify direct metadata-only parity with qa-11x-hub compliance-manifest ingest."""
    repo_dir = create_nominal_repo(tmp_path / "hub-compat-repo")
    out_dir = tmp_path / "hub-compat-out"
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", FAKE_ATTESTATION_KEY)
    monkeypatch.setenv("COMPLIANCE_SIGNING_KEY", FAKE_SIGNING_KEY)

    rc = main(["build", "--repo", str(repo_dir), "--output", str(out_dir), "--timestamp", FIXED_TS])
    assert rc == 0
    manifest = parse_json_strict(
        (out_dir / "bundle-manifest.json").read_text(encoding="utf-8"),
        "bundle-manifest.json",
    )

    # Exact canonical byte verification matching qa-11x-hub/domain/governance.py
    core = {k: v for k, v in manifest.items() if k not in {"manifest_sha256", "hmac_sha256"}}
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    expected_sha = hashlib.sha256(canonical).hexdigest()
    expected_hmac = hmac.new(
        FAKE_SIGNING_KEY.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    assert hmac.compare_digest(expected_sha, manifest["manifest_sha256"])
    assert hmac.compare_digest(expected_hmac, manifest["hmac_sha256"])

    # Zero source code or SEC-06 forbidden keys anywhere in manifest payload
    assert _collect_keys_recursive(manifest).isdisjoint(_HUB_FORBIDDEN_SOURCE_KEYS)
    assert all(
        not entry["path"].startswith("/") and ".." not in entry["path"]
        for entry in manifest["files"]
    )


def test_v100_frozen_schemas_reject_breaking_mutations() -> None:
    """REQ-005: verify frozen schemas fail closed on breaking schema_version or extra keys."""
    manifest_schema = _load_schema("bundle-manifest.v1.schema.json")
    bad_manifest = {
        "schema_version": 2,
        "bundle_version": "1.0.0",
        "generated_at_utc": FIXED_TS,
        "repository": "demo",
        "commit_sha": "abc1234",
        "verdict": "PASS",
        "files": [],
        "manifest_sha256": "a" * 64,
        "source_code": "forbidden",
    }
    errs = validate_schema(bad_manifest, manifest_schema)
    assert any("schema_version" in err for err in errs)
    assert any("source_code" in err for err in errs)
