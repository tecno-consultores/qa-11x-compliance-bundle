<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `qa-11x-compliance-bundle` (`v1.2.0`)

- **Tier QA-11X:** `enterprise` (`tierConfirmedByUser: true` en `.qa-11x.json`)
- **Stacks:** `python` (Python 3.15 stdlib puro, `dependencies = []`) + `bash-scripts`
- **Especificaciones EARS Activas:** [`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`](docs/specs/features/v020-oscal-113-and-enterprise.spec.md) (`REQ-001`..`REQ-008`) · [`docs/specs/features/v110-multi-framework-oscal.spec.md`](docs/specs/features/v110-multi-framework-oscal.spec.md) (`REQ-001`..`REQ-006`)
- **Rule Zero:** El 100% de linters, verificadores de tipos, pruebas unitarias, BATS/kcov, laboratorio embebido, compuerta de mutación y verificación de manifiesto de payload Launchpad.net se ejecuta dentro de contenedores Docker efímeros no-root, fijados por `@sha256:`, sin red (`network_mode: none`) y serializados de uno en uno (`QA_MAX_CONCURRENT_CONTAINERS=1`).

> 🌐 **Idioma:** [🇬🇧 Read in English](TESTING.md) · **Español (Espejo 1:1)**

---

## Comandos de Verificación (100% Docker, Sin Red)

| Comando / Herramienta | Alcance | Umbral Obligatorio |
| :--- | :--- | :--- |
| `make qa-lint` | `ruff check`, `ruff format --check`, `mypy --strict`, `radon cc/mi`, `bandit`, `test -x`, `shellcheck -x`, `shfmt -i 2 -ci -d` | `0` errores, `CC <= 5`, Radon Grado `A` (`MI >= 20.0`), `0` hallazgos Bandit |
| `make qa-unit` | `pytest --import-mode=importlib --cov=src/compliance_bundle --cov-branch --ignore=tests/lab` + `make qa-bats` | `>= 95.0%` cobertura Python líneas/ramas + `>= 95.0%` Bash |
| `make qa-bats` | `BATS-core` + `kcov` rootless (`cap_drop: [ALL]`, `no-new-privileges:true`) | `>= 95.0%` cobertura de líneas Bash (`readlink -f`, verify dir y `.tar.gz`) |
| `make qa-lab` | Laboratorio embebido offline `tests/lab/verify_lab.py` (trimodal + mutantes) | `< 60s`, `--network none`, determinismo doble build, `0` fugas, Zero-Footprint |
| `make qa-mutation` | Pruebas de mutación `mutmut` offline sobre `src/compliance_bundle/` en `qa-python` | `>= 80.0%` Índice de Mutación (MSI) |
| `make verify-deb-payload` | Verificación stdlib puro Python 3.15 de `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` (`manual-launchpad-ppa-only`, cero `.deb` construidos) | Todos los archivos declarados existen, modos `0755`/`0644` disco/git coinciden, `0` `packaging/deb/` o `.deb` |
| `make qa-all` | Verificación local completa (`qa-lint` + `qa-unit`) | `0` fallos |
| `make qa-clean` | Purga cachés técnicas Nivel-1 preservando reportes e imágenes Docker | Árbol limpio |

---

## Matriz Trimodal, Validadores Estructurales y Mutantes Adversarios

1. **Fixture Virgen (`tests/lab/fixtures/virgin/`):** Repositorio mínimo con solo `README.md` — verifica veredicto `CONDITIONAL`, documento NIST OSCAL `1.1.3` válido (`back-matter.resources[]` resolviendo `import-ap.href`, omitiendo `findings`/`risks` vacíos) y `0` código fuente.
2. **Fixture Nominal (`tests/lab/fixtures/nominal/`):** Repositorio QA-11X completo cubriendo `R1` (`manifest_sha256: null`), `R5` (`sbom.cyclonedx.json` + `architecture/{calm.json,service.calm.json}`), `R6` (precedencia SARIF de 4 niveles + `INFO -> LOW` + supresión `status: "rejected"` ignorada), `ci_gate_result.json` (`1.0.0`), `dist/fleet.lock.json` (`1.0`), `risks[]` CycloneDX VEX + OpenVEX v0.2.0 y `provenance.intoto.jsonl` de 2 registros SLSA v1 + SLSA v1.1 VSA.
3. **Fixture Degradado (`tests/lab/fixtures/degraded/`):** `attestation_sha256` alterado, SARIF con campo prohibido `region.snippet` (`SEC-06`), claves JSON duplicadas (`*.badjson`), `schema_version` inválido en `ci_gate_result.json` y symlink con escape (`SEC-PATH-01`) — confirma rechazo fail-closed (`rc != 0`).
4. **Mutantes Adversarios (`tests/lab/mutants/` + `tests/lab/verify_lab.py`):** Alteración de 1 byte en OSCAL, `hmac_sha256` falsificado, sujeto omitido en provenance, miembro `.tar.gz` con path traversal (`../escape.txt`), determinismo bit a bit entre dos corridas con `--timestamp` fijo y barrido `SEC-06` de cero fugas (`Bearer`, `npm_`, `xoxb-`, Azure SAS `sig=`).
5. **Validador Estructural NIST OSCAL `1.1.3` Offline (`tests/oscal_validator.py`):** Validador en stdlib puro Python 3.15 verificando `oscal-version == "1.1.3"`, UUIDs RFC 4122, marcas ISO-8601 UTC, hashes SHA-256 en `back-matter.resources[]`, resolución de fragmentos `#<uuid>`, enumeraciones `risk.status` y `0` claves de código fuente prohibidas.

---

## Tablero Verificado de Liberación (`v1.2.0`)

| Suite | Objetivo | Cobertura / Métrica |
| :--- | :---: | :--- |
| Análisis Estático Python (`ruff`, `mypy --strict`, `radon CC/MI`, `bandit`) | **PASS** | `0` hallazgos, `CC <= 5`, Radon MI Grado `A` en cada módulo |
| Análisis Estático Bash (`shellcheck -x`, `shfmt -i 2 -ci -d`, `QA-GIT-MODE-01`) | **PASS** | `0` advertencias, `scripts/compliance-bundle.sh` en modo `100755` |
| Pruebas Unitarias Python (`pytest --cov-branch`) | **PASS** | `61/61` aprobadas (incl. sidecars Cosign v3 offline M49, `--frameworks` y paridad bit a bit `v1.0.0`), `98.49%` cobertura líneas y ramas (`>= 95.0%`) |
| Pruebas Unitarias Bash (`BATS-core` + `kcov` rootless) | **PASS** | `8/8` aprobadas, `100.00%` cobertura de líneas (`193/193`, `readlink -f`, `--frameworks`, `--cosign-key`/`--cosign-pub`, verify dir y `.tar.gz`) |
| Laboratorio Embebido Offline (`make qa-lab`) | **PASS** | `0.74s` (`< 60s`), Zero-Footprint, determinismo bit a bit + mutante Cosign offline, `0` fugas |
| Compuerta de Mutación Offline (`make qa-mutation`) | **PASS** | `87.44%` MSI (`>= 80.0%`, sin red `--network none`) |
| Payload Debian Listo (`make verify-deb-payload`, PPA manual Launchpad.net) | **PASS** | `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` verificado (`25` archivos, `0755`/`0644`, `0` `.deb` construidos) |
| Gobernanza, CALM y Seguridad | **PASS** | `tier: enterprise` (`0` bloqueos), FINOS CALM `1.2` (`1.2.0`, `5` nodos / `4` relaciones / `4` controles), `0` hallazgos STIG/OWASP |
