<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to **qa-11x-compliance-bundle** are documented in this file (Keep a Changelog / SemVer).

> 📖 Versión en español: [`CHANGELOG.es.md`](CHANGELOG.es.md)

## [Unreleased]

### Added
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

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
