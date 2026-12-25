<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to **qa-11x-compliance-bundle** are documented in this file (Keep a Changelog / SemVer).

> 📖 Versión en español: [`CHANGELOG.es.md`](CHANGELOG.es.md)

## [Unreleased]

### Changed
- **Shared Graphify AST Builder Sync (`scripts/actualizar-grafos-graphify.sh`):** Synced canonical AST builder with `qa-testing-blueprints` (`*.astro`/`*.razor`/`*.cshtml` freshness tracking and `.astro`/`.react-router`/`.tanstack` cache exclusions).

## [1.2.3] - 2026-12-24

### Fixed
- **CI Lint, BATS Coverage & Governance Sync (`tests/lab/run-lab.py`, `Makefile`, `MANIFEST.json`, `ROADMAP.{md,es.md}`):** Refactored `_run_scenario` into a table-driven dispatcher (`CC <= 5`, `<= 100` chars), invoked `verify_lab.run_lab()` directly (eliminating `S603`), excluded the shared dev AST builder `scripts/actualizar-grafos-graphify.sh` from `qa-bats` `kcov` denominator (`100.00%` coverage on `scripts/compliance-bundle.sh`), updated Launchpad `MANIFEST.json` to `1.2.3-1`, and synchronized `ROADMAP.{md,es.md}`.

## [1.2.2] - 2026-12-22

### Security, Mutation & Laboratory (2026-12-22 Audit Remediation)
- **Streaming Archive Cap & Privacy Scan (`CON-16`):** Enforced streaming 64 KiB chunk extraction cap in `_verify_archive.py` and fail-closed UTF-8 decoding + `SEC-06` privacy scanning on `bundle-manifest.json` and `.cosign.bundle` in `_verify_bundle.py`, plus fail-closed Cosign verification in `tests/lab/verify_lab.py`.
- **L08, Governance & `QA-LAB-11X-STD`:** Expanded `[tool.mutmut]` scope, added `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh`, and 5-scenario `QA-LAB-11X-STD` runner (`tests/lab/run-lab.py --json`, including streaming bomb + tar traversal + SEC-06 leak traps).

### Documentation & Packaging
- **Live Launchpad.net PPA (`ppa:sinfallas/stuff`):** Documented live signed `.deb` installation (`qa-11x-compliance-bundle` for Ubuntu 24.04 LTS `noble` and Ubuntu 26.04 LTS `resolute`) in `README.{md,es.md}` and added `ubuntu-26.04` to `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json`.

## [1.2.1] - 2026-12-18

### Added & Changed
- **Launchpad Symlink Manifest:** Updated `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` to declare `/usr/share/qa-11x-compliance-bundle/scripts/compliance-bundle.sh` + `/usr/bin/qa-11x-compliance-bundle` symlink metadata for `readlink -f` resolution.
- **Wave 5.5 Stabilization (`v1.2.1`, `H-05`, `M-06`, `M-07`):**
  - Migrated Debian distribution to verified Launchpad.net payloads (`packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json`, `26` verified files, `0` `.deb` builders) (`H-05`).
  - Propagated Wave 4–5 telemetry (`_collect_wave45.py`, `100%` coverage) + `4` CALM relationships in `architecture/qa-11x-compliance-bundle.calm.json` (`QA-11X v3.23`) preserving bit-identical `v1.0.0` defaults (`99/99` Pytest `98.71%`, `qa-lab` `0.92s`, Graphify AST `920` nodes / `0` violations).
- **Mandate #5 — Strict AI Token Economy (`QA-AI-TOKEN-ECON-01`, `src/compliance_bundle/cli.py`, `tests/lab/verify_lab.py`, `tests/test_provenance_archive_cli.unit.py`):**
  - Switched CLI `--json` stdout to compact minified, ANSI-free output (`PASS <= 2 KB`) with bounded `errors` truncation (`--limit` default `20`, `--full` opt-in, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`) while keeping on-disk bundle/archive files `100%` bit-identical (`v1.0.0` determinism).
  - Added automated offline `QA-AI-TOKEN-ECON-01` assertions (`PASS <= 2 KB`, massive `FAIL <= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) to `tests/lab/verify_lab.py`.

## [1.2.0] - 2026-12-16

### Added
- **Wave 5 Step 19 (`5.3` / M49) — Offline Asymmetric Cosign v3 Detached Sidecars (`src/compliance_bundle/_cosign.py`, `src/compliance_bundle/{cli,_verify_bundle}.py`, `scripts/compliance-bundle.sh`):**
  - Added pure Python 3.15 stdlib offline `Cosign v3.1.6` detached sidecar signing and verification (`--cosign-key <pem>` on `build`, `--cosign-pub <pem>` + `--require-cosign` on `verify`, zero Fulcio/Rekor network calls via offline empty `signing-config.json` + `--insecure-ignore-tlog=true`).
  - Emits detached `provenance.intoto.jsonl.cosign.bundle` and `bundle-manifest.json.cosign.bundle` sidecars while keeping `bundle-manifest.json`, `provenance.intoto.jsonl`, `manifest_sha256`, and unsigned/HMAC `v1.0.0`/`v1.1.0` outputs `100%` bit-identical (`I1`).
  - Enforced fail-closed guards rejecting private PEM keys inside `--repo`, `--output`, or any Git worktree (`QA-COSIGN-KEY-IN-REPO`), symlinks (`SEC-PATH-01`), partial/tampered sidecars, and wrong public keys; enhanced `--help` with concrete examples and exit codes (`QA-CLI-DUAL-UX-01`), rotated pinned `sinfallas/base-python-uv:3.15@sha256:b7b2fe03...`, and co-evolved Pytest (`61/61`, `98.49%` branch cov), BATS/kcov (`8/8`, `100.00%` `193/193`), and `tests/lab/verify_lab.py` (`0.74s` Zero-Footprint).

## [1.1.0] - 2026-12-16

### Added
- **Wave 4 Step 16 (`4.4`) — Additive Multi-Framework OSCAL Control Mappings (`--frameworks`, `docs/specs/features/v110-multi-framework-oscal.spec.md`):**
  - Extended `src/compliance_bundle/control_catalog.py` (pure Python 3.15 stdlib, `dependencies = []`, `CC <= 5`, Radon Grade A, `mypy --strict`) with deterministic mappings across `iso27001` (ISO/IEC 27001:2022 Annex A), `soc2` (AICPA SOC 2 TSC), `eu-cra` (EU Cyber Resilience Act), and `dora` (EU DORA Regulation 2022/2554) alongside `stig` and `asvs`.
  - Added opt-in `--frameworks <csv>` flag to `compliance-bundle build` (`src/compliance_bundle/cli.py` and `scripts/compliance-bundle.sh`, `100755`) defaulting to `stig,asvs` (preserving `100%` bit-for-bit `v1.0.0` determinism with zero added keys or CSV columns) and supporting `iso27001`, `soc2`, `eu-cra`, `dora`, or `all` with fail-closed validation on unknown tokens.
  - Projected extended framework `props[]` into NIST OSCAL `1.1.3` (`oscal_builder.py`), linked already-shipped OpenVEX `v0.2.0` / CycloneDX VEX risks (`_oscal_vex.py`) to `EU-CRA:Annex-I.2`, `EU-CRA:Art.14`, and `ISO27001:A.8.8` when enabled, extended `schemas/traceability-matrix.v1.schema.json` with optional `frameworks`/`framework_controls`, added sanitized multi-framework CSV columns (`traceability.py`), and rendered EN/ES multi-framework coverage tables (`report.py`).
  - Co-evolved `tests/test_multi_framework_oscal.unit.py`, `tests/schema_validator.py`, `tests/bats/test_compliance_bundle.bats`, and `tests/lab/verify_lab.py` (`59/59` Pytest `98.34%` cov, `7/7` BATS `100.00%` `kcov`, `make qa-lab` `0.10s`, `make qa-mutation` `87.44%` MSI, `qa-11x-compliance-bundle_1.1.0_all.deb` verified offline).

## [1.0.0] - 2026-12-15

### Added
- Frozen Draft 2020-12 JSON Schemas under `schemas/`: `bundle-manifest.v1.schema.json` (`schema_version: 1`, metadata-only), `traceability-matrix.v1.schema.json` (`schema_version: 1`), and `provenance-statement.v1.schema.json` (in-toto Statement v1 / SLSA v1 & v1.1 VSA).
- Offline v1.0.0 contract-freeze & Hub bridge suite (`tests/test_v100_contract_freeze.unit.py`) asserting NIST OSCAL `1.1.3` + frozen schema conformance, exact byte-for-byte `qa-11x-hub` `POST /api/v1/ingest/compliance-manifest` canonical SHA-256 & HMAC parity with zero source code, and fail-closed rejection of breaking mutations.

### Changed
- Graduated Milestone 3 (`v1.0.0`) across `pyproject.toml`, `src/compliance_bundle/__init__.py`, `architecture/qa-11x-compliance-bundle.calm.json`, and local `.deb` packaging (`qa-11x-compliance-bundle_1.0.0_all.deb` + `SHA256SUMS` + offline smoke verified; `51/51` Pytest `98.22%` cov, `6/6` BATS `100.00%` `kcov`, `make qa-lab` `0.08s` Zero-Footprint).

## [0.3.0] - 2026-12-14

### Added
- **Approved EARS Feature Specification & FINOS CALM `1.2` Model:** Added [`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`](docs/specs/features/v020-oscal-113-and-enterprise.spec.md) (`SPEC-COMPLIANCE-V020-V030`, `REQ-001`..`REQ-008`) and [`architecture/qa-11x-compliance-bundle.calm.json`](architecture/qa-11x-compliance-bundle.calm.json).
- **Milestone 1 (`v0.2.0`) & Milestone 2 (`v0.3.0`) Capabilities (pure Python 3.15 stdlib, `dependencies = []`):**
  - Read-only ingestion of `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`) as a structured OSCAL observation and `resolvedDependencies` entry in `provenance.intoto.jsonl` (`_collect_vex_ci.py`).
  - CycloneDX VEX (`vulnerabilities[]`) and OpenVEX v0.2.0 (`.openvex.json`, `sbom/*.openvex.json`) cross-correlation against active SARIF findings emitted as deterministic NIST OSCAL `1.1.3` `risks[]` (`_oscal_vex.py`).
  - Deterministic SLSA v1.1 Verification Summary Attestation (`https://slsa.dev/verification_summary/v1`) emitted as a second JSONL record in `provenance.intoto.jsonl` (`provenance.py`).
  - Offline pure-stdlib NIST OSCAL `1.1.3` structural validator (`tests/oscal_validator.py`).
  - Embedded offline laboratory (`tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}`) wired to `make qa-lab` (`< 60s`, `--network none`, bit-for-bit double-build determinism, zero source-code/secret leak sweep, Zero-Footprint).
  - Offline mutation testing gate (`make qa-mutation`, `mutmut >= 80%` MSI inside `qa-python`).
  - Local Rule Zero Debian/Ubuntu packaging target `make build-deb` (`packaging/deb/control.in`, `dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-compliance-bundle` → `/usr/share/qa-11x-compliance-bundle/`, `dist/SHA256SUMS`, plus offline Docker installation smoke test).
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

### Changed
- **NIST OSCAL `1.1.3` Upgrade (`oscal_builder.py`, `_oscal_vex.py`):** Upgraded from `1.1.2` to `1.1.3` with deterministic UUIDv5 `back-matter.resources[]` and SHA-256 hashes resolving `import-ap.href` and collected evidence artifacts; empty `findings`/`risks` omitted to comply with OSCAL `minItems >= 1`.
- **`R1`/`R5`/`R6` Ecosystem Parity (`collectors.py`, `_collect_calm_supply.py`, `_collect_sarif_specs.py`, `_sarif_validate.py`):**
  - `R1`: `pr_verdict_attestation.json` (`schema_version: 1`) accepts `manifest_sha256: string | null` while rejecting malformed non-null digests fail-closed.
  - `R5`: Discovers both `sbom.cyclonedx.json` and `*.cdx.json` across `.` and `sbom/` plus `architecture/{calm.json,*.calm.json}`.
  - `R6`: Unified 4-level SARIF v2.1.0 severity precedence (`CRITICAL|HIGH|MEDIUM|LOW`, `INFO -> LOW`, guarded finite float CVSS fallback, ignoring `status: "rejected"` suppressions).
- **Scoped CALM Traceability (`traceability.py`):** FINOS CALM controls now link strictly to matching `REQ-NNN` controls/requirements instead of binding every CALM control to every requirement.
- **Dual-Mode CLI Wrapper (`scripts/compliance-bundle.sh`, `100755`):** Adopted `readlink -f` for identical Git-clone and `/usr/share/qa-11x-compliance-bundle/` `.deb` execution and added direct `.tar.gz` `--bundle` support on `verify`.
- **Enterprise Governance & Bilingual Docs (`.qa-11x.json`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`):** Upgraded `.qa-11x.json` to `tier: "enterprise"` (`"ROADMAP.md": "enabled"`), scoped README strictly to DISA ASD STIG V6R5 + OWASP ASVS 5.0, added top standalone-usage callout, fixed `10` stale `github.com/sinfallas/qa-11x-*` links → `tecno-consultores/*`, synchronized the unified `10`-repo Ecosystem table, and graduated Milestones 1 & 2 out of `ROADMAP.{md,es.md}`.

### Security
- **Privacy & Atomic Hardening (`_security.py`, `archive.py`, `_verify_bundle.py`, `_verify_archive.py`):** Migrated temp writes from predictable `.tmp.<pid>` to `tempfile.mkstemp` + `os.replace`; expanded `SEC-06` `redact_text` (`npm_`, Slack `xoxb-`, Azure SAS `sig=`); fail closed on forbidden SARIF source keys (`snippet`, `contextRegion`, `contents`, `rendered`) and path-traversal SARIF URIs (`SEC-PATH-01`); extended `verify_bundle` to verify `.tar.gz` archives directly (rejecting traversal/symlinks/hardlinks/duplicates without `tar.extractall`), validate multi-line JSONL provenance, enforce complete subject coverage against `bundle-manifest.json`, and reject unredacted `SEC-06` leaks fail-closed.

## [0.1.0] - 2026-12-13

### Added
- **Pure Python 3.15 stdlib compliance engine (`src/compliance_bundle/`):**
  - Read-only evidence collectors (`collectors.py`, `_collect_sarif_specs.py`, `_collect_calm_supply.py`, `_models.py`) with `SEC-PATH-01` path/symlink containment, duplicate JSON key rejection, and `SEC-06` secret redaction (zero source code embedded).
  - Canonical verification of `pr_verdict_attestation.json` (`attestation_sha256` and optional `hmac_sha256` via `QA11X_ATTESTATION_KEY` with `hmac.compare_digest`).
  - Deterministic QA-11X → DISA ASD STIG V6R5 / OWASP ASVS 5.0 control catalog (`control_catalog.py`).
  - Deterministic NIST OSCAL v1.1.2 `assessment-results` builder (`oscal_builder.py`) with UUIDv5 reproducibility under `--timestamp`.
  - EARS requirement traceability matrix builder (`traceability.py`) emitting `traceability-matrix.json` and formula-injection-hardened `traceability-matrix.csv`.
  - in-toto Statement v1 (`https://slsa.dev/provenance/v1`) provenance emitter, `bundle-manifest.json` with optional `COMPLIANCE_SIGNING_KEY` HMAC seal, and fail-closed offline verifier (`provenance.py`).
  - Deterministic `.tar.gz` packager (`archive.py`: `mtime=0`, `uid=0`, `gid=0`).
  - Bilingual (`--lang en|es`) executive audit report (`report.py`) and CLI (`cli.py`: `build`, `verify`, `inspect`, `--archive`, `--json`, `--version`).
- **Rule Zero Bash wrapper (`scripts/compliance-bundle.sh`, mode `100755`):** blocks host `root` execution, mounts `--repo :ro` and `--output :rw`, enforces `--network none --cap-drop=ALL --read-only`, and propagates secret keys strictly via environment variable names.
- **QA-11X infrastructure & verification suites:** `pyproject.toml`, digest-pinned offline `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, verification-only `.github/workflows/ci.yml`, trimodal Python unit tests (`97.13%` line+branch coverage), BATS + rootless `kcov` (`100.00%` coverage), and bilingual governance documentation.
