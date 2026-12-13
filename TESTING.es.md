<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `qa-11x-compliance-bundle` (`v0.1.0`)

- **Tier QA-11X:** `standard` (`tierConfirmedByUser: true` en `.qa-11x.json`)
- **Stacks:** `python` (Python 3.15 stdlib puro) + `bash-scripts`
- **Rule Zero:** El 100% de linters, verificadores de tipos, pruebas unitarias y BATS/kcov se ejecuta dentro de contenedores Docker efímeros no-root, fijados por `@sha256:`, sin red (`network_mode: none`) y serializados de uno en uno (`QA_MAX_CONCURRENT_CONTAINERS=1`).

> 📖 English canonical version: [`TESTING.md`](TESTING.md)

---

## Comandos de Verificación (100% Docker, Sin Red)

| Comando / Herramienta | Alcance | Umbral Obligatorio |
| :--- | :--- | :--- |
| `make qa-lint` / `run_ephemeral_qa(stage="lint")` | `ruff check`, `ruff format --check`, `mypy --strict`, `radon cc/mi`, `bandit`, `test -x`, `shellcheck -x`, `shfmt -i 2 -ci -d` | `0` errores, `CC <= 5`, Radon Grado `A`, `0` hallazgos Bandit |
| `make qa-unit` / `run_ephemeral_qa(stage="unit")` | `pytest --import-mode=importlib --cov=src/compliance_bundle --cov-branch` + `make qa-bats` | `>= 95.0%` cobertura líneas y ramas (`python.xml` + `bash.xml`) |
| `make qa-bats` | `BATS-core` + `kcov` rootless (`cap_drop: [ALL]`, `no-new-privileges:true`) | `>= 95.0%` cobertura de líneas Bash |
| `make qa-all` | Verificación local completa (`qa-lint` + `qa-unit`) | `0` fallos |
| `make qa-clean` / `clean_workspace_11x` | Purga cachés técnicas Nivel-1 preservando reportes e imágenes Docker | Árbol limpio |

---

## Matriz de Pruebas Trimodales y Reproducibilidad

1. **Fixture Virgen:** Repositorio mínimo sin SARIF, VEX, CALM, SBOM, specs ni atestación — verifica emisión limpia con veredicto `CONDITIONAL` y documento OSCAL 1.1.2 válido.
2. **Fixture Nominal:** Repositorio QA-11X completo con `pr_verdict_attestation.json` firmado con HMAC válido, SARIF v2.1.0 (incl. supresiones y redacción `SEC-06`), specs EARS (`REQ-NNN`), FINOS CALM, CycloneDX SBOM, OpenVEX y `fleet.lock.json` certificado — verifica veredicto `PASS` y cero fuga de código fuente.
3. **Fixture Degradado:** HMAC/SHA-256 manipulado, claves JSON duplicadas, symlinks fuera de la raíz (`SEC-PATH-01`), inyección CSV (`=cmd|'/C calc'!A0`, `+`, `-`, `@`, `\t`, `\r`), archivos faltantes o inesperados y alteración de 1 byte — verifica rechazo fail-closed (`exit 1`).
4. **Reproducibilidad Binaria:** Dos corridas independientes con igual `--timestamp` producen exactamente el mismo SHA-256 en `oscal-assessment-results.json`, `bundle-manifest.json`, `provenance.intoto.jsonl` y `.tar.gz`.
5. **Smoke Real en Solo-Lectura:** `./scripts/compliance-bundle.sh build --repo ../qa-testing-blueprints --output /tmp/qa11x-bundle-smoke` + `verify` sobre el repositorio hermano montado `:ro`.

---

## Tablero Verificado `v0.1.0`

| Suite | Resultado | Cobertura / Métrica |
| :--- | :---: | :--- |
| Análisis Estático Python (`ruff`, `mypy --strict`, `radon`, `bandit`) | **PASS** | `0` hallazgos, `CC <= 5`, todos los módulos Radon MI Grado `A` |
| Análisis Estático Bash (`shellcheck -x`, `shfmt -i 2 -ci -d`, `+x`) | **PASS** | `0` advertencias, `QA-GIT-MODE-01` (`100755`) |
| Pruebas Unitarias Python (`pytest --cov-branch`) | **PASS** | `21/21` aprobadas, **`97.13%`** cobertura líneas + ramas |
| Pruebas Unitarias Bash (`BATS-core` + `kcov` rootless) | **PASS** | `6/6` aprobadas, **`100.00%`** (`145/145` líneas) |
| Smoke Real Solo-Lectura (`qa-testing-blueprints`) | **PASS** | `6` artefactos construidos y verificados (`valid: true`, `24` REQs EARS, `7` controles CALM) |
