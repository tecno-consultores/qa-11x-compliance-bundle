<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing Strategy & Scoreboard (`TESTING.md`) — `qa-11x-compliance-bundle` (`v0.1.0`)

- **QA-11X Tier:** `standard` (`tierConfirmedByUser: true` in `.qa-11x.json`)
- **Stacks:** `python` (Python 3.15 pure stdlib) + `bash-scripts`
- **Rule Zero:** 100% of linters, typecheckers, unit suites, and BATS/kcov suites run inside digest-pinned, non-root, offline (`network_mode: none`) ephemeral Docker containers serialized one container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`).

> 📖 Versión en español: [`TESTING.es.md`](TESTING.es.md)

---

## Verification Commands (100% Docker, Offline)

| Command / Tool | Scope | Gate Threshold |
| :--- | :--- | :--- |
| `make qa-lint` / `run_ephemeral_qa(stage="lint")` | `ruff check`, `ruff format --check`, `mypy --strict`, `radon cc/mi`, `bandit`, `test -x`, `shellcheck -x`, `shfmt -i 2 -ci -d` | `0` errors, `CC <= 5`, Radon Grade `A`, `0` Bandit findings |
| `make qa-unit` / `run_ephemeral_qa(stage="unit")` | `pytest --import-mode=importlib --cov=src/compliance_bundle --cov-branch` + `make qa-bats` | `>= 95.0%` line & branch coverage (`python.xml` + `bash.xml`) |
| `make qa-bats` | `BATS-core` + rootless `kcov` (`cap_drop: [ALL]`, `no-new-privileges:true`) | `>= 95.0%` Bash line coverage (`0` skipped assertions) |
| `make qa-all` | Full local verification (`qa-lint` + `qa-unit`) | `0` failures |
| `make qa-clean` / `clean_workspace_11x` | Purges Level-1 technical caches while preserving reports and Docker images | Clean worktree |

---

## Trimodal Test Matrix & Reproducibility

1. **Virgin Fixture:** Minimal workspace with no SARIF, VEX, CALM, SBOM, specs, or attestation — verifies clean `CONDITIONAL` bundle output and valid OSCAL 1.1.2 baseline.
2. **Nominal Fixture:** Complete QA-11X workspace with valid HMAC-signed `pr_verdict_attestation.json`, SARIF v2.1.0 (incl. suppressions and `SEC-06` secret redaction), EARS specs (`REQ-NNN`), FINOS CALM, CycloneDX SBOM, OpenVEX, and certified `fleet.lock.json` — verifies `PASS` verdict and zero source-code leakage.
3. **Degraded Fixture:** Tampered HMAC/SHA-256 attestation, duplicate JSON keys, symlinks escaping workspace root (`SEC-PATH-01`), CSV formula injection (`=cmd|'/C calc'!A0`, `+`, `-`, `@`, `\t`, `\r`), missing/unexpected bundle files, and 1-byte tampered artifacts — verifies fail-closed rejection (`exit 1`).
4. **Binary Reproducibility:** Two independent `build` runs with identical `--timestamp` produce bit-for-bit identical SHA-256 digests for `oscal-assessment-results.json`, `bundle-manifest.json`, `provenance.intoto.jsonl`, and `.tar.gz`.
5. **Real Read-Only Smoke:** `./scripts/compliance-bundle.sh build --repo ../qa-testing-blueprints --output /tmp/qa11x-bundle-smoke` + `verify` against a real sibling QA-11X repository mounted `:ro`.

---

## Verified `v0.1.0` Scoreboard

| Suite | Result | Coverage / Metric |
| :--- | :---: | :--- |
| Python Static (`ruff`, `mypy --strict`, `radon`, `bandit`) | **PASS** | `0` issues, `CC <= 5`, all modules Radon MI Grade `A` |
| Bash Static (`shellcheck -x`, `shfmt -i 2 -ci -d`, `+x`) | **PASS** | `0` warnings, `QA-GIT-MODE-01` (`100755`) |
| Python Unit (`pytest --cov-branch`) | **PASS** | `21/21` passed, **`97.13%`** line + branch coverage |
| Bash Unit (`BATS-core` + rootless `kcov`) | **PASS** | `6/6` passed, **`100.00%`** (`145/145` lines) |
| Sibling Repo Read-Only Smoke (`qa-testing-blueprints`) | **PASS** | `6` artifacts built & verified (`valid: true`, `24` EARS REQs, `7` CALM controls) |
