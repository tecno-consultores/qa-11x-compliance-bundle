<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Master Living Roadmap (`ROADMAP.md`) — `qa-11x-compliance-bundle`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** `qa-11x-compliance-bundle` (`tecno-consultores/qa-11x-compliance-bundle`)  
**Ecosystem Control Plane:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Architecture:** Pure Python 3.15 stdlib compliance bundler (`dependencies = []`) + offline Rule Zero Docker wrapper (`0` source-code packaging, `100%` local sovereignty under `QA-GIT-GATE-01`)

> **LIVING ROADMAP POLICY (Pattern A — Standard QA-11X):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and mirror in `CHANGELOG.es.md`) and graduate it out of `ROADMAP.{md,es.md}`.
> 3. **Delivered History (`v0.1.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope, Target Release, Wave & Dependencies | Priority & Verifiable Exit Criteria | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 1** | `v0.2.0` (**Wave 2**, deps: `qa-testing-blueprints` M43 + `qa-11x-fleet-sync` `v0.2.0`) — `R5`/`R6` Parity, OSCAL `1.1.3` `back-matter`, Hardened Verify & Embedded Lab | **High** · `make qa-all`, `make qa-lab` (`< 60s` offline), `sbom.cyclonedx.json` (`R5`), OSCAL `1.1.3` `back-matter`, bit-for-bit `.tar.gz` verify | ⏳ Pending | `0%` |
| **Milestone 2** | `v0.3.0` (**Wave 2–3**, deps: Milestone 1 + `qa-11x-ci-adapters` `v0.2.0`) — `ci_gate_result.json`, CycloneDX/OpenVEX Risk Correlation, SLSA v1.1 VSA & Mutation Gate | **High** · Ingests `ci_gate_result.json` `1.0.0`, emits OSCAL `risks[]` + SLSA v1.1 VSA, offline OSCAL validator, `make qa-mutation` (`>= 80%` MSI) | ⏳ Pending | `0%` |
| **Milestone 3** | `v1.0.0` (**Wave 3**, deps: Milestone 2 + `qa-11x-hub` + `qa-11x-lab` E2E) — Frozen `v1` Contracts, Hub Metadata Bridge & Ecosystem Certification | **Medium** · `bundle-manifest.json` metadata-only accepted by `qa-11x-hub`, certified in `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cov, `0` source code | ⏳ Pending | `0%` |

---

## ⏳ Milestone 1: `v0.2.0` — `R5`/`R6` Parity, OSCAL `1.1.3` `back-matter`, Hardened Verify & Embedded Lab

- [ ] Expand read-only supply-chain and architecture collectors (`_collect_calm_supply.py`) to ingest both `sbom.cyclonedx.json` and `*.cdx.json` across repository root and `sbom/` (fixing `R5` silent SBOM miss) as well as `architecture/{calm.json,*.calm.json}`.
- [ ] Upgrade `oscal_builder.py` to NIST OSCAL `1.1.3` emitting valid `back-matter.resources[]` (deterministic UUIDv5 resources with SHA-256 `hashes` resolving `import-ap.href` and referencing collected evidence artifacts cleanly in pure stdlib).
- [ ] Align SARIF v2.1.0 ingestion (`_collect_sarif_specs.py`) to the unified 4-level ecosystem profile (`R6`: `CRITICAL|HIGH|MEDIUM|LOW`, precedence `result.properties.severity > security-severity > rule.properties > level`, ignoring `status: "rejected"` suppressions) and scope `traceability.py` so CALM controls link only to matched controls/requirements instead of binding every CALM control to every `REQ-NNN`.
- [ ] Harden offline privacy and verification: migrate temp-file writes in `_security.py` and `archive.py` from predictable `.tmp.<pid>` to `tempfile.mkstemp`, expand `SEC-06` `redact_text` (`npm_`, Slack `xoxb-`, Azure SAS tokens), and extend `verify_bundle` to verify `.tar.gz` archives directly, multi-line JSONL in `provenance.intoto.jsonl`, and complete subject coverage against `bundle-manifest.json`.
- [ ] Author `APPROVED` EARS feature specification (`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`), upgrade `.qa-11x.json` to `tier: "enterprise"` (`"ROADMAP.md": "enabled"`), align `README.{md,es.md}` scope strictly to DISA ASD STIG V6R5 + OWASP ASVS 5.0, fix `10` stale `github.com/sinfallas/qa-11x-*` links → `tecno-consultores/*`, synchronize the unified `10`-repo Ecosystem block, add a prominent top callout clarifying standalone usage (cloned separately or installed via `.deb`, never vendored into user repos, zero PyPI / zero new Docker image, offline `--repo :ro`), and use `readlink -f` in `scripts/compliance-bundle.sh` for dual-mode Git-clone / `/usr/share/qa-11x-compliance-bundle/` execution.
- [ ] Build the embedded offline laboratory under `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, adversarial tampering/snippet-leak mutants, `verify_lab.py`) and wire `make qa-lab` (`< 60s`, `--network none`, bit-for-bit double-build determinism + zero source-code assertion + `R5`/`R6`).

---

## ⏳ Milestone 2: `v0.3.0` — `ci_gate_result.json`, CycloneDX/OpenVEX Risk Correlation, SLSA v1.1 VSA & Mutation Gate

- [ ] Ingest `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"` from `qa-11x-ci-adapters`) read-only under `SEC-PATH-01` as a structured OSCAL observation and `resolvedDependencies` entry in `provenance.intoto.jsonl`.
- [ ] Add CycloneDX VEX (`vulnerabilities[]` in `sbom.cyclonedx.json` / `*.vex.cdx.json`) alongside OpenVEX v0.2.0 (`sbom/*.openvex.json` and `.openvex.json`), cross-correlating `not_affected` vs `affected` statements against SARIF findings and emitting structured OSCAL `risks[]` entries.
- [ ] Emit a deterministic SLSA v1.1 Verification Summary Attestation (`https://slsa.dev/verification_summary/v1`) as a second JSONL record in `provenance.intoto.jsonl` and add a pure-stdlib offline NIST OSCAL `1.1.3` structural validator in `tests/`.
- [ ] Add Python mutation testing target (`make qa-mutation`, `mutmut >= 80%` MSI) on `src/compliance_bundle/` inside `qa-python`, and add local Rule Zero Debian/Ubuntu packaging target `make build-deb` (`dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-compliance-bundle` → `/usr/share/qa-11x-compliance-bundle/`, plus `SHA256SUMS`) as an optional Linux distribution channel alongside Git cloning, verified via an offline `.deb` installation smoke test in Docker.

---

## ⏳ Milestone 3: `v1.0.0` — Frozen `v1` Contracts, Hub Metadata Bridge & Ecosystem Certification

- [ ] Freeze versioned bundle contracts (`bundle-manifest.json` `schema_version: 1`, `traceability-matrix.json` `schema_version: 1`, NIST OSCAL `1.1.3`, in-toto Statement v1 / SLSA v1.1) with backward-compatibility unit and BATS tests.
- [ ] Verify direct metadata-only compatibility of `bundle-manifest.json` (`verdict`, `manifest_sha256`, summary counts — strictly zero source code) with `qa-11x-hub` (`POST /api/v1/ingest/compliance-manifest`).
- [ ] Certify `v1.0.0` end-to-end inside `qa-11x-lab` `E2E-01`/`E2E-02` with `>= 95%` Python line+branch coverage, `>= 95%` rootless `kcov` Bash coverage, `>= 80%` MSI, `0` STIG/OWASP findings, and `QA-GIT-MODE-01` (`100755`) parity on `scripts/compliance-bundle.sh`.

---

## 🧪 Laboratory Design

### Embedded Offline Laboratory (`tests/lab/`)
- **Location & Zero-Repo Policy:** Embedded directly in `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` (zero separate `-lab` repository).
- **Trimodal Fixtures:**
  - *Virgin:* Minimal repository containing only `README.md` (produces deterministic `CONDITIONAL` bundle with `0` source code embedded).
  - *Nominal:* Complete QA-11X repository fixture with HMAC-signed `pr_verdict_attestation.json`, SARIF v2.1.0 (accepted + `rejected` suppressions, `R6`), `APPROVED` EARS `docs/specs/features/*.spec.md`, `architecture/service.calm.json`, `sbom.cyclonedx.json` (`R5`), `.openvex.json`, `ci_gate_result.json` (`1.0.0`), and `fleet.lock.json` (`1.0`).
  - *Degraded:* Tampered `attestation_sha256`, SARIF containing `region.snippet` and `Bearer` / `npm_` tokens (`SEC-06`), external escaping symlink (`SEC-PATH-01`), and duplicate JSON keys.
- **Adversarial Negative Mutants:** Single-byte bit-flip inside `oscal-assessment-results.json`, forged `hmac_sha256` seal, missing provenance subject, non-determinism probe across two `build --timestamp` runs, source-code snippet leak grep across the entire bundle, and `.tar.gz` path traversal member.
- **Offline Execution Command & Budget:** `make qa-lab` runs `docker compose -f docker-compose.qa.yml run --rm -T qa-python python3 tests/lab/verify_lab.py` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`), mounting fixtures `:ro` into `/tmp`, verifying bit-for-bit determinism, zero source-code leakage, Zero-Footprint, and completing in `< 60s`.

### Cross-Repo E2E Participation (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** Step 4 executes `build --repo :ro --timestamp <fixed> --archive` + `verify` over Step 1 (`23-ecosystem-e2e-golden`), Step 2 (`bus/fleet.lock.json`), and Step 3 (`bus/ci_gate_result.json`), emitting verified `oscal-assessment-results.json` (`1.1.3`), `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl`, and `bundle-manifest.json` (`0` source code) for `qa-11x-hub` metadata ingestion.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Injects a tampered `bundle-manifest.json` and a SARIF snippet/secret mutant into the bus to confirm fail-closed rejection and Zero-Footprint on `qa-11x-compliance-bundle` mounted `:ro`.

---

## 🔗 Integration Contracts & Non-Regression

| Artifact / Schema | Role | Counterparties | `schema_version` | Compatibility & Non-Regression Policy |
| :--- | :---: | :--- | :---: | :--- |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumer | `qa-testing-blueprints` (owner) | `1` (int) | Canonical SHA-256 + optional `QA11X_ATTESTATION_KEY` HMAC; accepts `manifest_sha256: str\|null`. |
| `.agents/{artifacts,.cache/sarif}/*.sarif` | Consumer | `qa-testing-blueprints` (owner) | `"2.1.0"` | Unified 4-level profile (`R6`), ignore `rejected`, zero `snippet` embedding, `SEC-06` redaction. |
| `docs/specs/features/*.spec.md`, `architecture/*.calm.json`, `{sbom.cyclonedx.json,*.cdx.json}`, `.openvex.json` | Consumer | `qa-testing-blueprints` (owner) | EARS / CALM / CDX / OpenVEX | Strictly read-only under `SEC-PATH-01`; `R5` supports `sbom.cyclonedx.json` + `calm.json`. |
| `dist/fleet.lock.json` / `ci_gate_result.json` | Consumer | `qa-11x-fleet-sync`, `qa-11x-ci-adapters` | `"1.0"` / `"1.0.0"` | Read-only supply-chain and CI gate anchoring. |
| `oscal-assessment-results.json`, `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl`, `bundle-manifest.json` | **Owner** | `qa-11x-hub` (`bundle-manifest.json` only), external auditors | OSCAL `1.1.3` / `1` / in-toto v1 | Bit-for-bit deterministic (`--timestamp`, `.tar.gz` `mtime=0`), anti-CSV-injection, `0` source code. |

- **Non-Regression Invariants:** Zero source-code packaging (ever); strict `SEC-PATH-01` containment and duplicate-key JSON rejection; pure Python 3.15 stdlib (`dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` Python & `kcov` Bash coverage); `scripts/compliance-bundle.sh` kept `100755` (`QA-GIT-MODE-01`) running offline (`--network none --read-only --cap-drop=ALL`); zero cloud upload or auto-push (`QA-GIT-GATE-01`).

---

## 🚫 Out of Scope / Non-Goals

- **`compliance-trestle` SDK, external PKI/Ed25519/Sigstore online signing & OSCAL POA&M generation:** Rejected to preserve pure Python 3.15 stdlib (`dependencies = []`), `100%` offline execution (`--network none`), and zero external PKI/transparency-log operational bloat.
- **Full ISO 27001:2022, SOC 2 TSC & NIST SP 800-53 crosswalk catalogs:** Rejected as enterprise scope creep in `v0.2.0–v1.0.0`; `control_catalog.py` focuses exclusively on verified DISA ASD STIG V6R5 and OWASP ASVS 5.0 mappings.
- **Bundling, uploading, or embedding source code or raw code snippets:** Permanently vetoed by QA-11X privacy invariants (`SEC-06`) and verified by adversarial mutants in `tests/lab/`.
- **Cloud GRC uploads, PyPI packaging, remote CI publishing, or auto-`git push`:** Permanently vetoed by `QA-GIT-GATE-01`; all bundles and optional `Architecture: all` `.deb` packages remain locally built artifacts under operator control.
- **Separate `qa-11x-compliance-bundle-lab` repository:** Permanently rejected; all domain fixtures and negative mutants live inside `tests/lab/`.
