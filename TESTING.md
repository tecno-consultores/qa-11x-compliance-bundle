<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing Strategy & Scoreboard (`TESTING.md`) — `qa-11x-compliance-bundle` (`v1.2.0`)

- **QA-11X Tier:** `enterprise` (`tierConfirmedByUser: true` in `.qa-11x.json`)
- **Stacks:** `python` (Python 3.15 pure stdlib, `dependencies = []`) + `bash-scripts`
- **Active Feature Specs:** [`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`](docs/specs/features/v020-oscal-113-and-enterprise.spec.md) (`REQ-001`..`REQ-008`) · [`docs/specs/features/v110-multi-framework-oscal.spec.md`](docs/specs/features/v110-multi-framework-oscal.spec.md) (`REQ-001`..`REQ-006`)
- **Rule Zero:** 100% of linters, typecheckers, unit suites, BATS/kcov, embedded lab, mutation gates, and Launchpad.net payload manifest checks run inside digest-pinned, non-root, offline (`network_mode: none`) ephemeral Docker containers serialized one container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`).

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

---

## Verification Commands (100% Docker, Offline)

| Command / Tool | Scope | Gate Threshold |
| :--- | :--- | :--- |
| `make qa-lint` | `ruff check`, `ruff format --check`, `mypy --strict`, `radon cc/mi`, `bandit`, `test -x`, `shellcheck -x`, `shfmt -i 2 -ci -d` | `0` errors, `CC <= 5`, Radon Grade `A` (`MI >= 20.0`), `0` Bandit findings |
| `make qa-unit` | `pytest --import-mode=importlib --cov=src/compliance_bundle --cov-branch --ignore=tests/lab` + `make qa-bats` | `>= 95.0%` Python line & branch coverage + `>= 95.0%` Bash coverage |
| `make qa-bats` | `BATS-core` + rootless `kcov` (`cap_drop: [ALL]`, `no-new-privileges:true`) | `>= 95.0%` Bash line coverage (`readlink -f`, directory & `.tar.gz` verify) |
| `make qa-lab` | Embedded offline lab `tests/lab/verify_lab.py` (trimodal + adversarial mutants) | `< 60s`, `--network none`, double-build determinism, `0` leaks, Zero-Footprint |
| `make qa-mutation` | Offline `mutmut` mutation testing on `src/compliance_bundle/` inside `qa-python` | `>= 80.0%` Mutation Score Indicator (MSI) |
| `make verify-deb-payload` | Pure Python 3.15 stdlib verification of `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` (`manual-launchpad-ppa-only`, zero `.deb` built) | Every declared file exists, `0755`/`0644` disk & git modes match, `0` legacy `packaging/deb/` or `.deb` artifacts |
| `make qa-all` | Full local verification (`qa-lint` + `qa-unit`) | `0` failures |
| `make qa-clean` | Purges Level-1 technical caches while preserving reports and Docker images | Clean worktree |

---

## Trimodal Matrix, Structural Validators & Adversarial Mutants

1. **Virgin Fixture (`tests/lab/fixtures/virgin/`):** Minimal workspace with only `README.md` — verifies `CONDITIONAL` verdict, valid NIST OSCAL `1.1.3` (`back-matter.resources[]` resolving `import-ap.href`, empty `findings`/`risks` omitted), and `0` source code.
2. **Nominal Fixture (`tests/lab/fixtures/nominal/`):** Complete QA-11X workspace covering `R1` (`manifest_sha256: null`), `R5` (`sbom.cyclonedx.json` + `architecture/{calm.json,service.calm.json}`), `R6` (4-level SARIF precedence + `INFO -> LOW` + ignored `status: "rejected"`), `ci_gate_result.json` (`1.0.0`), `dist/fleet.lock.json` (`1.0`), CycloneDX VEX + OpenVEX v0.2.0 `risks[]`, and 2-record SLSA v1 + SLSA v1.1 VSA `provenance.intoto.jsonl`.
3. **Degraded Fixture (`tests/lab/fixtures/degraded/`):** Tampered `attestation_sha256`, SARIF containing forbidden `region.snippet` (`SEC-06`), duplicate JSON keys (`*.badjson`), unsupported `ci_gate_result.json` `schema_version`, and escaping symlink (`SEC-PATH-01`) — asserts fail-closed rejection (`rc != 0`).
4. **Adversarial Mutants (`tests/lab/mutants/` + `tests/lab/verify_lab.py`):** Single-byte OSCAL bit-flip, forged `hmac_sha256`, missing provenance subject, `.tar.gz` path-traversal member (`../escape.txt`), double-build fixed-`--timestamp` determinism check, and whole-bundle `SEC-06` leak sweep (`Bearer`, `npm_`, `xoxb-`, Azure SAS `sig=`).
5. **Offline NIST OSCAL `1.1.3` Structural Validator (`tests/oscal_validator.py`):** Pure Python 3.15 stdlib validator enforcing `oscal-version == "1.1.3"`, RFC 4122 UUIDs, ISO-8601 UTC timestamps, SHA-256 `back-matter.resources[]`, `#<uuid>` fragment resolution, `risk.status` enums, and `0` forbidden source keys.

---

## Verified Release Scoreboard (`v1.2.0`)

| Suite | Gate Target | Coverage / Metric |
| :--- | :---: | :--- |
| Python Static (`ruff`, `mypy --strict`, `radon CC/MI`, `bandit`) | **PASS** | `0` issues, `CC <= 5`, Radon MI Grade `A` across every module |
| Bash Static (`shellcheck -x`, `shfmt -i 2 -ci -d`, `QA-GIT-MODE-01`) | **PASS** | `0` warnings, `scripts/compliance-bundle.sh` mode `100755` |
| Python Unit (`pytest --cov-branch`) | **PASS** | `61/61` passed (incl. M49 offline Cosign v3 detached sidecars, `--frameworks` & `v1.0.0` bit-for-bit default parity), `98.49%` line & branch coverage (`>= 95.0%`) |
| Bash Unit (`BATS-core` + rootless `kcov`) | **PASS** | `8/8` passed, `100.00%` line coverage (`193/193`, `readlink -f`, `--frameworks`, `--cosign-key`/`--cosign-pub`, dir + `.tar.gz` verify) |
| Embedded Offline Lab (`make qa-lab`) | **PASS** | `0.74s` (`< 60s`), Zero-Footprint, bit-for-bit determinism + offline Cosign roundtrip/tamper mutant, `0` leaks |
| Offline Mutation Gate (`make qa-mutation`) | **PASS** | `87.44%` MSI (`>= 80.0%`, offline `--network none`) |
| Debian Payload Readiness (`make verify-deb-payload`, Launchpad.net manual PPA) | **PASS** | `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` verified (`25` files, `0755`/`0644`, `0` `.deb` built) |
| Governance, CALM & Security | **PASS** | `tier: enterprise` (`0` blockers), FINOS CALM `1.2` (`1.2.0`, `5` nodes / `4` relationships / `4` controls), `0` STIG/OWASP findings |
