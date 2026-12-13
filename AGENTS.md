# SPDX-License-Identifier: MIT
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — qa-11x-compliance-bundle

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `qa-11x-compliance-bundle` enforces **Standard QA-11X** (stacks: `python, bash-scripts`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in user's prompt language; commits & human docs match README.md/CHANGELOG.md (keep AGENTS.md & .agents/** concise English).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; default `standard`; ask once if `!tierConfirmedByUser`/missing gov docs; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/migrations in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), BATS & Karate; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Repository Architecture & Domain Rules

- **Pure Python 3.15 stdlib runtime:** Zero external runtime packages (`dependencies = []`). Keep Ruff `C901 <= 5`, Radon Grade A (`CC <= 5`, `MI >= A`), `mypy --strict`, Bandit clean, and `>= 95%` line+branch coverage.
- **Zero Source-Code Packaging:** Collectors read QA-11X evidence artifacts read-only under strict `SEC-PATH-01` containment, reject duplicate JSON keys, never embed source snippets, and apply `SEC-06` secret redaction.
- **Deterministic Outputs & Local Sovereignty (`QA-GIT-GATE-01`):** `oscal-assessment-results.json`, `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl`, `bundle-manifest.json`, and optional `.tar.gz` must be bit-for-bit reproducible for a given `--timestamp`. CI runs tests and linters only; never auto-push.
- **Executable Wrapper (`QA-GIT-MODE-01`):** `scripts/compliance-bundle.sh` must remain `100755` in Git and `+x` on disk, running offline (`--network none`) inside pinned non-root Docker.
