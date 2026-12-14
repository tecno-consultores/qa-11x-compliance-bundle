<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contributing to `qa-11x-compliance-bundle`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRIBUTING.es.md)

Thank you for contributing to **`qa-11x-compliance-bundle`** (`tecno-consultores/qa-11x-compliance-bundle`), the local-first, deterministic NIST OSCAL 1.1.2 & in-toto/SLSA Release Evidence Bundler for the QA-11X ecosystem.

---

## 1. Repository Invariants & AI Agent Directives

- **Pure Python 3.15 Stdlib Runtime:** Keep zero external runtime packages (`dependencies = []`), Ruff `C901 <= 5`, Radon Grade A (`CC <= 5`, `MI >= A`), `mypy --strict`, Bandit clean, and `>= 95%` line & branch coverage.
- **Zero Source-Code Packaging & Deterministic Outputs:** Collectors must remain read-only under `SEC-PATH-01` containment, reject duplicate JSON keys, never embed source snippets, apply `SEC-06` secret redaction, and generate bit-for-bit reproducible bundles for a given `--timestamp`.
- **Executable Script Mode (`QA-GIT-MODE-01`):** Keep `scripts/compliance-bundle.sh` executable (`+x` on disk and `100755` in Git).
- **AI Coding Agents:** Autonomous agents must follow [AGENTS.md](AGENTS.md) and coordinate shared evidence contracts with `tecno-consultores/qa-11x-ecosystem`.

## 2. How to Propose Changes

1. **Spec Before Code (SDD / EARS):** Non-trivial features require an approved EARS specification (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) before implementation; cross-repo changes coordinate with `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-Evolve Tests (`QA-TEST-SYNC-01`):** Update Python unit tests (`>= 95%` line & branch coverage) and BATS + rootless `kcov` suites alongside every engine or CLI change.
3. **Bilingual Documentation Parity:** Keep [README.md](README.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [TESTING.md](TESTING.md) synchronized with their 1:1 Spanish mirrors (`*.es.md`), with zero broken links and zero hardcoded host paths (`SEC-06`).
4. **Local Sovereignty (`QA-GIT-GATE-01`):** Use Conventional Commits in English (`feat(oscal): ...`, `fix(collectors): ...`, `docs(compliance): ...`). CI must remain strictly verification-only; never add auto-push or publish workflows.

## 3. Mandatory Offline Validation (Rule Zero)

Run all linters, unit tests, and BATS suites inside non-root ephemeral Docker (`--rm --restart=no --network none --cap-drop=ALL`, serialized `QA_MAX_CONCURRENT_CONTAINERS=1`), as documented in [TESTING.md](TESTING.md):

```bash
make qa-all
make qa-bats
make clean
```

## 4. Code of Conduct & Security

- All participants must abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately following [SECURITY.md](SECURITY.md) rather than opening public issues.
