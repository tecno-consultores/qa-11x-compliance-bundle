<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `qa-11x-compliance-bundle` v1.1.0 — Additive Multi-Framework OSCAL Control Mappings (`--frameworks`)

- **Spec-ID:** SPEC-V110-MULTI-FRAMEWORK-OSCAL
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/compliance_bundle/control_catalog.py`, `src/compliance_bundle/cli.py`, `src/compliance_bundle/oscal_builder.py`, `src/compliance_bundle/_oscal_vex.py`, `src/compliance_bundle/traceability.py`, `src/compliance_bundle/report.py`, `scripts/compliance-bundle.sh`, `schemas/traceability-matrix.v1.schema.json`, `pyproject.toml`, `tests/`, `tests/lab/`, `README.md`, `README.es.md`, `TESTING.md`, `TESTING.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `ROADMAP.md`, `ROADMAP.es.md`
- **Updated:** 2026-12-16

> **Cross-References:** Implements **Step 16 (`4.4`)** of `qa-11x-ecosystem/ROADMAP.md` and **REQ-004** of `qa-11x-ecosystem/docs/specs/ecosystem/wave4-v110-adoption-and-compliance.spec.md`, extending [`SPEC-COMPLIANCE-V020-V030`](v020-oscal-113-and-enterprise.spec.md) additively without breaking `v1.0.0` determinism.

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL extend `ControlMapping` and `CONTROL_CATALOG` (plus `_PREFIX_FALLBACKS` and default fallback) in `src/compliance_bundle/control_catalog.py` using pure Python 3.15 stdlib (`dependencies = []`, `CC <= 5`, Radon Grade A, `mypy --strict`) with immutable control tuples `iso27001_ids` (ISO/IEC 27001:2022 Annex A), `soc2_ids` (AICPA SOC 2 TSC), `eu_cra_ids` (EU Cyber Resilience Act Annex I / Art. 13–14), and `dora_ids` (EU DORA Regulation 2022/2554) across all registered QA-11X controls (`100%` non-empty deterministic mappings); IF any external runtime dependency is added to `pyproject.toml` or any catalog control omits a mapped framework ID when queried THEN unit tests and `make qa-all` SHALL fail closed (`rc != 0`).
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN a user invokes `compliance-bundle build` (via Python CLI `src/compliance_bundle/cli.py` or Rule Zero wrapper `scripts/compliance-bundle.sh`) with optional `--frameworks <csv>` accepting canonical tokens `stig`, `asvs`, `iso27001`, `soc2`, `eu-cra`, `dora`, or `all` (case-insensitive, comma-separated, default `stig,asvs`), THE SYSTEM SHALL normalize and deduplicate the requested framework set into deterministic canonical order; IF `--frameworks` contains an empty string or any unsupported framework token THEN the CLI and wrapper SHALL reject the invocation fail-closed (`rc != 0`) before writing any output files.
- **REQ-003** `[MUST]` (`State-driven` + `Unwanted`): WHILE `--frameworks` is omitted or resolves strictly to the default set `stig,asvs`, THE SYSTEM SHALL produce byte-for-byte identical `oscal-assessment-results.json`, `traceability-matrix.json`, `traceability-matrix.csv`, `EXECUTIVE_AUDIT_REPORT.md`, `provenance.intoto.jsonl`, `bundle-manifest.json`, and deterministic `.tar.gz` (`mtime=0`) compared to `v1.0.0` for any fixed `--timestamp` and repository snapshot (zero added JSON keys, zero added OSCAL `props`, zero added CSV columns); IF default `stig,asvs` output diverges by `>= 1` byte from the frozen `v1.0.0` contract THEN backward-compatibility tests SHALL fail closed (`rc != 0`).
- **REQ-004** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `--frameworks` includes one or more extended frameworks (`iso27001`, `soc2`, `eu-cra`, `dora`, or `all`), THE SYSTEM SHALL emit: (a) deterministic OSCAL `1.1.3` `props[]` on `results[0]`, control findings, and observations tagged with framework identifiers (`iso27001-control`, `soc2-control`, `eu-cra-control`, `dora-control`) plus `compliance-frameworks`, (b) additive optional `frameworks[]` at root and `framework_controls` per row in `traceability-matrix.json` validated against updated `schemas/traceability-matrix.v1.schema.json` (`additionalProperties: false`, strictly optional non-required properties), (c) corresponding sanitized columns in `traceability-matrix.csv` preserving anti-CSV-injection neutralization (`'`), and (d) framework coverage summary in `EXECUTIVE_AUDIT_REPORT.md` (EN & ES) while preserving `0` embedded source code and `SEC-06` secret redaction; IF any emitted OSCAL document fails the offline OSCAL `1.1.3` structural validator or any extended traceability JSON violates `traceability-matrix.v1.schema.json` THEN `make qa-all` SHALL fail closed (`rc != 0`).
- **REQ-005** `[MUST]` (`Event-driven` + `Unwanted`): WHEN OpenVEX `v0.2.0` or CycloneDX VEX statements are present in collected evidence (`_collect_vex_ci.py` -> `_oscal_vex.py`) AND `--frameworks` includes `eu-cra` or `iso27001` (or `all`), THE SYSTEM SHALL enrich each emitted OSCAL `results[0].risks[]` entry with deterministic `props[]` linking the VEX statement to EU CRA vulnerability-handling controls (`EU-CRA:Annex-I.2`, `EU-CRA:Art.14`) and/or ISO/IEC 27001:2022 vulnerability management (`ISO27001:A.8.8`), without altering default `stig,asvs` risk entries; IF VEX linkage emits duplicate prop keys, breaks deterministic UUIDv5 seeds, or leaks unredacted text (`SEC-06`) THEN tests and `verify_bundle` SHALL fail closed (`rc != 0`).
- **REQ-006** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL maintain `scripts/compliance-bundle.sh` executable mode `100755`/`+x` (`QA-GIT-MODE-01`), offline non-root Docker execution (`--network none --read-only --cap-drop=ALL`, `0` `/var/run/docker.sock`), `>= 95.0%` Python line & branch coverage, `>= 95.0%` rootless `kcov` Bash coverage, `>= 80.0%` `mutmut` MSI, `0` Bandit/Ruff/Mypy/Shellcheck findings, `make qa-lab` (`< 60s` trimodal + double-build determinism for both default `stig,asvs` and `--frameworks all` + negative mutants), `make build-deb` (`1.1.0` `Architecture: all` + `SHA256SUMS` + offline smoke), bilingual EN/ES docs (`README`, `TESTING`, `CHANGELOG`, `ROADMAP`), and local commit sovereignty (`QA-GIT-GATE-01`); IF any pyramid or lab gate fails THEN certification SHALL block commit (`rc != 0`).

---

## 2. Out of Scope (Anti-YAGNI)

- Adding third-party compliance libraries (`compliance-trestle`, `pydantic`, `jsonschema`) into runtime `dependencies`.
- Re-implementing OpenVEX `v0.2.0` parsing (already implemented in `_collect_vex_ci.py` and `_oscal_vex.py`).
- Offline asymmetric `Cosign` signing (scheduled for Wave 5 Step 19).
- Changing `bundle-manifest.json` `schema_version` (`1` int) or `traceability-matrix.json` `schema_version` (`1` int).
- Cloud GRC uploads, PyPI publication, or automatic `git push` (`QA-GIT-GATE-01`).

---

## 3. Contracts & Behavioral Invariants

- **Canonical Framework Identifiers:** `stig`, `asvs`, `iso27001`, `soc2`, `eu-cra`, `dora` (alias `all` expands to all `6` in canonical sorted order: `("stig", "asvs", "iso27001", "soc2", "eu-cra", "dora")`).
- **Default Bit-for-Bit Determinism (`v1.0.0` Compatibility):**
  - Default `--frameworks stig,asvs` produces the exact byte stream of `v1.0.0` (`traceability-matrix.json` omits `frameworks` and `framework_controls`; `traceability-matrix.csv` keeps exact `7` columns `CSV_HEADERS`; `oscal-assessment-results.json` omits extended framework `props`).
- **Extended Schema (`schemas/traceability-matrix.v1.schema.json`):**
  - Root optional property `"frameworks": { "type": "array", "items": { "enum": ["stig", "asvs", "iso27001", "soc2", "eu-cra", "dora"] } }`.
  - Row optional property `"framework_controls": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string", "minLength": 1 } } }`.
- **OpenVEX Cross-Framework Linkage:**
  - `eu-cra` enabled -> VEX risk `props[]` adds `{"name": "eu-cra-control", "value": "EU-CRA:Annex-I.2"}` and `{"name": "eu-cra-control", "value": "EU-CRA:Art.14"}`.
  - `iso27001` enabled -> VEX risk `props[]` adds `{"name": "iso27001-control", "value": "ISO27001:A.8.8"}`.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `src/compliance_bundle/control_catalog.py:L166` | `tests/test_multi_framework_oscal.unit.py:L51` | Pure Python 3.15 stdlib (`dependencies = []`), `100%` non-empty ISO 27001 / SOC 2 / EU CRA / DORA crosswalks |
| REQ-002 | MUST | PASS | `src/compliance_bundle/control_catalog.py:L138`, `src/compliance_bundle/cli.py:L289`, `scripts/compliance-bundle.sh:L124` | `tests/test_multi_framework_oscal.unit.py:L65`, `tests/bats/test_compliance_bundle.bats:L266` | Canonical `--frameworks` parsing (`all`, dedup) + fail-closed rejection before output writes |
| REQ-003 | MUST | PASS | `src/compliance_bundle/cli.py:L88`, `src/compliance_bundle/traceability.py:L153` | `tests/test_multi_framework_oscal.unit.py:L106` | Default `stig,asvs` produces exact bit-for-bit `v1.0.0` structure (`0` added JSON keys/props/CSV cols) |
| REQ-004 | MUST | PASS | `src/compliance_bundle/oscal_builder.py:L313`, `src/compliance_bundle/traceability.py:L153`, `src/compliance_bundle/report.py:L284` | `tests/test_multi_framework_oscal.unit.py:L187`, `tests/test_multi_framework_oscal.unit.py:L290` | OSCAL `1.1.3` `props[]`, updated `traceability-matrix.v1.schema.json`, CSV anti-injection, EN/ES report coverage |
| REQ-005 | MUST | PASS | `src/compliance_bundle/_oscal_vex.py:L176` | `tests/test_multi_framework_oscal.unit.py:L223`, `tests/lab/verify_lab.py:L194` | OpenVEX/CycloneDX VEX risks linked to `EU-CRA:Annex-I.2`, `EU-CRA:Art.14`, `ISO27001:A.8.8` when enabled |
| REQ-006 | MUST | PASS | `pyproject.toml:L10`, `scripts/compliance-bundle.sh:L124` | `tests/test_multi_framework_oscal.unit.py:L261`, `tests/bats/test_compliance_bundle.bats:L266`, `tests/lab/verify_lab.py:L194` | `59/59` Pytest (`98.34%`), `7/7` BATS (`100%` kcov), `qa-lab` (`0.10s`), `mutmut` `87.44%` MSI, `.deb 1.1.0` smoke OK |
