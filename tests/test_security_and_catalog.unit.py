# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `_security.py`, `control_catalog.py`, and enterprise governance (REQ-004/008)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from compliance_bundle._security import (
    ComplianceBundleError,
    DuplicateJsonKeyError,
    PathContainmentError,
    canonical_json_bytes,
    constant_time_equals,
    deterministic_uuid,
    format_json_deterministic,
    hmac_sha256_hex,
    is_sha256_hex,
    load_json_strict,
    normalize_timestamp,
    parse_json_strict,
    redact_text,
    resolve_contained_path,
    sha256_bytes,
    sha256_file,
    write_text_atomic,
)
from compliance_bundle.control_catalog import list_catalog_controls, lookup_control

REPO_ROOT = Path(__file__).resolve().parent.parent
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_resolve_contained_path_rejects_traversal_and_nul(tmp_path: Path) -> None:
    inside = tmp_path / "a" / "file.json"
    inside.parent.mkdir(parents=True)
    inside.write_text("{}", encoding="utf-8")
    assert resolve_contained_path(tmp_path, "a/file.json") == inside.resolve()

    with pytest.raises(PathContainmentError, match="SEC-PATH-01"):
        resolve_contained_path(tmp_path, "../escape.json")

    with pytest.raises(PathContainmentError, match="NUL"):
        resolve_contained_path(tmp_path, "bad\x00path.json")


def test_resolve_contained_path_rejects_symlink_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text('{"secret": true}\n', encoding="utf-8")
    link = workspace / "evil.json"
    link.symlink_to(outside)

    with pytest.raises(PathContainmentError, match="Symlink escapes"):
        resolve_contained_path(workspace, "evil.json")


def test_parse_and_load_json_strict_rejects_duplicate_keys_and_invalid_json(tmp_path: Path) -> None:
    with pytest.raises(DuplicateJsonKeyError, match="Duplicate JSON key"):
        parse_json_strict('{"k": 1, "k": 2}', "dup.json")

    with pytest.raises(ComplianceBundleError, match="Invalid JSON"):
        parse_json_strict("{broken", "broken.json")

    with pytest.raises(ComplianceBundleError, match="Failed to read"):
        load_json_strict(tmp_path, "missing.json")


def test_req_004_redact_text_scrubs_npm_slack_azure_sas_and_mkstemp_atomic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # REQ-004: expanded SEC-06 redaction + mkstemp atomic writes & cleanup on failure
    raw = (
        "Bearer fake-token-1234567890 https://alice:fake-pass-123456@db.local "
        "password=fake-password-9999 /home/alice/project ghp_fake1234567890 "
        "npm_FakeRegistryToken12345 xoxb-1234567890-abcdef123456 "
        "https://acct.blob.core.windows.net/c/b?sv=2024-01-01&sig=FakeAzureSasSig987654321%3D"
    )
    redacted = redact_text(raw)
    for leaked in (
        "fake-token-1234567890",
        "fake-pass-123456",
        "fake-password-9999",
        "ghp_fake1234567890",
        "npm_FakeRegistryToken12345",
        "xoxb-1234567890-abcdef123456",
        "FakeAzureSasSig987654321",
        "/home/alice",
    ):
        assert leaked not in redacted
    assert "<LOCAL_HOME>" in redacted
    assert "[REDACTED_AZURE_SAS]" in redacted
    assert redact_text(redacted) == redacted
    assert redact_text("skipped-gates") == "skipped-gates"
    assert "sk-fake1234567890" not in redact_text("sk-fake1234567890")

    target = tmp_path / "nested" / "atomic.txt"
    write_text_atomic(target, "first\n")
    write_text_atomic(target, "Auditoría\n")
    assert target.read_text(encoding="utf-8") == "Auditoría\n"
    assert (target.stat().st_mode & 0o777) == 0o644
    assert list(target.parent.iterdir()) == [target]

    def _boom(_src: object, _dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="disk full"):
        write_text_atomic(target, "never-committed\n")
    assert list(target.parent.iterdir()) == [target]
    assert target.read_text(encoding="utf-8") == "Auditoría\n"


def test_deterministic_crypto_json_and_timestamps(tmp_path: Path) -> None:
    expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_bytes(b"abc") == expected_abc
    large = tmp_path / "large.bin"
    large_bytes = b"a" * 70000
    large.write_bytes(large_bytes)
    assert sha256_file(large) == sha256_bytes(large_bytes)

    expected_hmac = "5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0"
    assert hmac_sha256_hex("key", b"data") == expected_hmac
    assert constant_time_equals("abc", "abc") is True
    assert constant_time_equals("abc", "abd") is False

    assert canonical_json_bytes({"b": 1, "a": "café"}) == b'{"a":"caf\xc3\xa9","b":1}'
    assert format_json_deterministic({"b": 1, "a": "café"}) == '{\n  "a": "café",\n  "b": 1\n}\n'

    assert normalize_timestamp("2026-12-13T18:00:00Z") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp("2026-12-13T14:00:00-04:00") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp("2026-12-13T20:00:00+02:00") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp("2026-12-13T18:00:00") == "2026-12-13T18:00:00Z"
    assert _ISO_UTC_RE.match(normalize_timestamp(None))
    assert _ISO_UTC_RE.match(normalize_timestamp("   "))
    assert is_sha256_hex("a" * 64) is True
    assert is_sha256_hex("A" * 64) is False
    assert is_sha256_hex("abc") is False
    assert is_sha256_hex(None) is False

    with pytest.raises(ComplianceBundleError, match="Invalid ISO-8601"):
        normalize_timestamp("not-a-date")

    assert deterministic_uuid("seed-1") == deterministic_uuid("seed-1")
    assert deterministic_uuid("seed-1") != deterministic_uuid("seed-2")


def test_control_catalog_covers_qa11x_rules_and_fallbacks() -> None:
    controls = list_catalog_controls()
    ids = {item.rule_id for item in controls}
    required = {
        "SEC-01",
        "SEC-17",
        "SEC-CI-ACTION-REF",
        "SEC-CI-INJECT-01",
        "SEC-RSC-01",
        "SEC-MOB-01",
        "QA-PG17-RLS",
        "QA-DOCKER-LOOP-01",
        "QA-GIT-MODE-01",
        "UI-11X-01",
    }
    assert required.issubset(ids)
    assert lookup_control("sec-14").stig_ids == ("APSC-DV-001350", "APSC-DV-000650")
    assert lookup_control("SEC-CI-CUSTOM").category == "ci-supply-chain"
    assert lookup_control("CVE-2026-9999").category == "vulnerability-management"
    assert lookup_control("UNKNOWN-RULE-X").asvs_ids == ("ASVS-5.0-V15.1.1",)


def test_req_006_and_req_008_enterprise_governance_and_calm() -> None:
    # REQ-006 / REQ-008: enterprise config, valid FINOS CALM, zero stale sinfallas links
    cfg = json.loads((REPO_ROOT / ".qa-11x.json").read_text(encoding="utf-8"))
    assert cfg["schemaVersion"] == 3
    assert cfg["tier"] == "enterprise"
    assert cfg["ruleZeroEphemeralDocker"] is True
    assert cfg["roadmapPolicy"] == "living"
    assert cfg["governanceDocs"]["ROADMAP.md"] == "enabled"

    calm_path = REPO_ROOT / "architecture" / "qa-11x-compliance-bundle.calm.json"
    calm = json.loads(calm_path.read_text(encoding="utf-8"))
    assert calm["$schema"].startswith("https://calm.finos.org/release/1.2/")
    assert len(calm["nodes"]) >= 4
    assert len(calm["controls"]) >= 4

    for doc_name in ("README.md", "README.es.md"):
        doc_text = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
        assert "github.com/sinfallas/qa-11x-" not in doc_text
        assert "ISO 27001" not in doc_text
        assert "SOC 2" not in doc_text
        assert "tecno-consultores/qa-11x-ecosystem" in doc_text
