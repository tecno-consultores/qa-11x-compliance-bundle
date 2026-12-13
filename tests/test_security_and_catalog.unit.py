# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for `_security.py` and `control_catalog.py`."""

from __future__ import annotations

from pathlib import Path

import pytest

from compliance_bundle._security import (
    ComplianceBundleError,
    DuplicateJsonKeyError,
    PathContainmentError,
    deterministic_uuid,
    load_json_strict,
    normalize_timestamp,
    parse_json_strict,
    redact_text,
    resolve_contained_path,
)
from compliance_bundle.control_catalog import list_catalog_controls, lookup_control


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


def test_redact_text_scrubs_tokens_urls_passwords_and_home_paths() -> None:
    raw = (
        "Bearer fake-token-1234567890 https://alice:fake-pass-123456@db.local "
        "password=fake-password-9999 /home/alice/project ghp_fake1234567890"
    )
    redacted = redact_text(raw)
    assert "fake-token-1234567890" not in redacted
    assert "fake-pass-123456" not in redacted
    assert "fake-password-9999" not in redacted
    assert "ghp_fake1234567890" not in redacted
    assert "/home/alice" not in redacted
    assert "<LOCAL_HOME>" in redacted


def test_normalize_timestamp_and_deterministic_uuid() -> None:
    assert normalize_timestamp("2026-12-13T18:00:00Z") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp("2026-12-13T14:00:00-04:00") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp("2026-12-13T18:00:00") == "2026-12-13T18:00:00Z"
    assert normalize_timestamp(None).endswith("Z")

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
