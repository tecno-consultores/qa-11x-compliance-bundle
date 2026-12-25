<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios (Changelog)

Todos los cambios notables en **qa-11x-compliance-bundle** se documentan en este archivo (Keep a Changelog / SemVer).

> 📖 English canonical version: [`CHANGELOG.md`](CHANGELOG.md)

## [Unreleased]

### Cambiado
- **Sincronización del Constructor AST Graphify (`scripts/actualizar-grafos-graphify.sh`):** Sincronizado el constructor AST canónico con `qa-testing-blueprints` (detección de cambios en `*.astro`/`*.razor`/`*.cshtml` y exclusión de cachés `.astro`/`.react-router`/`.tanstack`).

## [1.2.3] - 2026-12-24

### Corregido
- **Lint CI, Cobertura BATS y Sincronización de Gobernanza (`tests/lab/run-lab.py`, `Makefile`, `MANIFEST.json`, `ROADMAP.{md,es.md}`):** Refactorizado `_run_scenario` a despacho dirigido por tabla (`CC <= 5`, `<= 100` caracteres), invocado `verify_lab.run_lab()` directamente (eliminando `S603`), excluido el helper auxiliar compartido `scripts/actualizar-grafos-graphify.sh` del denominador `kcov` en `qa-bats` (`100.00%` de cobertura en `scripts/compliance-bundle.sh`), actualizado `MANIFEST.json` de Launchpad a `1.2.3-1` y sincronizado `ROADMAP.{md,es.md}`.

## [1.2.2] - 2026-12-22

### Seguridad, Mutación y Laboratorio (Remediación Auditoría 2026-12-22)
- **Tope de Extracción en Streaming y Escaneo de Privacidad (`CON-16`):** Aplicada extracción en chunks de 64 KiB con tope estricto en `_verify_archive.py` y decodificación UTF-8 fail-closed + escaneo `SEC-06` sobre `bundle-manifest.json` y `.cosign.bundle` en `_verify_bundle.py`, más verificación Cosign fail-closed en `tests/lab/verify_lab.py`.
- **L08, Gobernanza y `QA-LAB-11X-STD`:** Ampliado `[tool.mutmut]`, añadidos `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh` y laboratorio `QA-LAB-11X-STD` de 5 escenarios (`tests/lab/run-lab.py --json`, incluyendo bomba streaming, tar traversal y fugas SEC-06).

### Documentación y Empaquetado
- **PPA Oficial en Vivo (`ppa:sinfallas/stuff`):** Documentada la instalación del paquete `.deb` firmado en vivo (`qa-11x-compliance-bundle` para Ubuntu 24.04 LTS `noble` y Ubuntu 26.04 LTS `resolute`) en `README.{md,es.md}` y añadido `ubuntu-26.04` en `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json`.

## [1.2.1] - 2026-12-18

### Añadido y Cambiado
- **Manifiesto Symlink Launchpad:** Actualizado `packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json` declarando `/usr/share/qa-11x-compliance-bundle/scripts/compliance-bundle.sh` + symlink `/usr/bin/qa-11x-compliance-bundle` para resolución vía `readlink -f`.
- **Estabilización Ola 5.5 (`v1.2.1`, `H-05`, `M-06`, `M-07`):**
  - Migrada la distribución Debian a payloads verificados para Launchpad.net (`packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json`, `26` archivos verificados, `0` constructores `.deb`) (`H-05`).
  - Propagada telemetría de Olas 4–5 (`_collect_wave45.py`, `100%` cobertura) + `4` relaciones CALM en `architecture/qa-11x-compliance-bundle.calm.json` (`QA-11X v3.23`) preservando determinismo bit a bit `v1.0.0` (`99/99` Pytest `98.71%`, `qa-lab` `0.92s`, Graphify AST `920` nodos / `0` violaciones).
- **Mandato #5 — Economía Estricta de Tokens para Agentes IA (`QA-AI-TOKEN-ECON-01`, `src/compliance_bundle/cli.py`, `tests/lab/verify_lab.py`, `tests/test_provenance_archive_cli.unit.py`):**
  - Migrada la salida CLI `--json` a JSON compacto minificado libre de ANSI (`PASS <= 2 KB`) con truncamiento acotado de `errors` (`--limit` por defecto `20`, opt-in `--full`, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`) preservando `100%` idénticos bit a bit los archivos/tarballs en disco (`v1.0.0`).
  - Añadidas aserciones offline `QA-AI-TOKEN-ECON-01` (`PASS <= 2 KB`, `FAIL` masivo `<= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) en `tests/lab/verify_lab.py`.

## [1.2.0] - 2026-12-16

### Añadido
- **Ola 5 Paso 19 (`5.3` / M49) — Sidecars Separados Asimétricos Offline con Cosign v3 (`src/compliance_bundle/_cosign.py`, `src/compliance_bundle/{cli,_verify_bundle}.py`, `scripts/compliance-bundle.sh`):**
  - Añadida firma y verificación asimétrica offline en Python 3.15 stdlib puro sobre `Cosign v3.1.6` (`--cosign-key <pem>` en `build`, `--cosign-pub <pem>` + `--require-cosign` en `verify`, cero llamadas a Fulcio/Rekor vía `signing-config.json` offline vacío + `--insecure-ignore-tlog=true`).
  - Emite sidecars separados `provenance.intoto.jsonl.cosign.bundle` y `bundle-manifest.json.cosign.bundle` preservando `bundle-manifest.json`, `provenance.intoto.jsonl`, `manifest_sha256` y salidas sin firma/HMAC `v1.0.0`/`v1.1.0` `100%` idénticos bit a bit (`I1`).
  - Aplicadas guardias fail-closed rechazando claves privadas PEM dentro de `--repo`, `--output` o cualquier worktree Git (`QA-COSIGN-KEY-IN-REPO`), symlinks (`SEC-PATH-01`), sidecars parciales/alterados y claves públicas incorrectas; mejorado `--help` con ejemplos y códigos de salida (`QA-CLI-DUAL-UX-01`), rotado `sinfallas/base-python-uv:3.15@sha256:b7b2fe03...`, y co-evolucionadas Pytest (`61/61`, `98.49%` ramas), BATS/kcov (`8/8`, `100.00%` `193/193`) y `tests/lab/verify_lab.py` (`0.74s` Zero-Footprint).

## [1.1.0] - 2026-12-16

### Añadido
- **Ola 4 Paso 16 (`4.4`) — Mapeos OSCAL Multi-Framework Aditivos (`--frameworks`, `docs/specs/features/v110-multi-framework-oscal.spec.md`):**
  - Extendido `src/compliance_bundle/control_catalog.py` (stdlib puro Python 3.15, `dependencies = []`, `CC <= 5`, Radon Grado A, `mypy --strict`) con mapeos deterministas para `iso27001` (ISO/IEC 27001:2022 Anexo A), `soc2` (AICPA SOC 2 TSC), `eu-cra` (EU Cyber Resilience Act) y `dora` (Reglamento UE DORA 2022/2554) junto a `stig` y `asvs`.
  - Añadido flag opt-in `--frameworks <csv>` en `compliance-bundle build` (`src/compliance_bundle/cli.py` y `scripts/compliance-bundle.sh`, `100755`) con valor por defecto `stig,asvs` (preservando determinismo `100%` bit a bit `v1.0.0` sin claves ni columnas CSV nuevas) y soporte para `iso27001`, `soc2`, `eu-cra`, `dora` o `all` con rechazo fail-closed ante tokens desconocidos.
  - Proyectadas propiedades `props[]` multi-framework en NIST OSCAL `1.1.3` (`oscal_builder.py`), enlazados los riesgos OpenVEX `v0.2.0` / CycloneDX VEX existentes (`_oscal_vex.py`) con `EU-CRA:Annex-I.2`, `EU-CRA:Art.14` e `ISO27001:A.8.8` al habilitar dichos marcos, extendido `schemas/traceability-matrix.v1.schema.json` con `frameworks`/`framework_controls` opcionales, añadidas columnas CSV sanitizadas (`traceability.py`) y tabla de cobertura EN/ES (`report.py`).
  - Co-evolucionadas `tests/test_multi_framework_oscal.unit.py`, `tests/schema_validator.py`, `tests/bats/test_compliance_bundle.bats` y `tests/lab/verify_lab.py` (`59/59` Pytest `98.34%` cob., `7/7` BATS `100.00%` `kcov`, `make qa-lab` `0.10s`, `make qa-mutation` `87.44%` MSI, `qa-11x-compliance-bundle_1.1.0_all.deb` verificado offline).

## [1.0.0] - 2026-12-15

### Añadido
- Esquemas JSON Draft 2020-12 congelados bajo `schemas/`: `bundle-manifest.v1.schema.json` (`schema_version: 1`, solo-metadatos), `traceability-matrix.v1.schema.json` (`schema_version: 1`) y `provenance-statement.v1.schema.json` (in-toto Statement v1 / SLSA v1 y v1.1 VSA).
- Suite offline de congelación `v1.0.0` y puente con Hub (`tests/test_v100_contract_freeze.unit.py`) validando conformidad NIST OSCAL `1.1.3` + esquemas congelados, paridad canónica byte a byte SHA-256/HMAC con `qa-11x-hub` (`POST /api/v1/ingest/compliance-manifest`) sin código fuente y rechazo fail-closed de mutaciones con ruptura.

### Cambiado
- Graduado el Hito 3 (`v1.0.0`) en `pyproject.toml`, `src/compliance_bundle/__init__.py`, `architecture/qa-11x-compliance-bundle.calm.json` y empaquetado local `.deb` (`qa-11x-compliance-bundle_1.0.0_all.deb` + `SHA256SUMS` + smoke offline verificado; `51/51` Pytest `98.22%` cob., `6/6` BATS `100.00%` `kcov`, `make qa-lab` `0.08s` Zero-Footprint).

## [0.3.0] - 2026-12-14

### Añadido
- **Especificación EARS Aprobada y Modelo FINOS CALM `1.2`:** Añadidos [`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`](docs/specs/features/v020-oscal-113-and-enterprise.spec.md) (`SPEC-COMPLIANCE-V020-V030`, `REQ-001`..`REQ-008`) y [`architecture/qa-11x-compliance-bundle.calm.json`](architecture/qa-11x-compliance-bundle.calm.json).
- **Capacidades de Hito 1 (`v0.2.0`) y Hito 2 (`v0.3.0`) (stdlib puro Python 3.15, `dependencies = []`):**
  - Ingesta solo-lectura de `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`) como observación estructurada OSCAL y entrada `resolvedDependencies` en `provenance.intoto.jsonl` (`_collect_vex_ci.py`).
  - Correlación cruzada de CycloneDX VEX (`vulnerabilities[]`) y OpenVEX v0.2.0 (`.openvex.json`, `sbom/*.openvex.json`) contra hallazgos SARIF activos emitidos como `risks[]` deterministas NIST OSCAL `1.1.3` (`_oscal_vex.py`).
  - Atestación de Resumen de Verificación SLSA v1.1 (`https://slsa.dev/verification_summary/v1`) emitida deterministamente como segundo registro JSONL en `provenance.intoto.jsonl` (`provenance.py`).
  - Validador estructural NIST OSCAL `1.1.3` offline en stdlib puro (`tests/oscal_validator.py`).
  - Laboratorio embebido offline (`tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}`) conectado a `make qa-lab` (`< 60s`, `--network none`, determinismo bit a bit en doble build, barrido cero fugas de código/secretos, Zero-Footprint).
  - Compuerta de pruebas de mutación offline (`make qa-mutation`, `mutmut >= 80%` MSI dentro de `qa-python`).
  - Target local Rule Zero de empaquetado Debian/Ubuntu `make build-deb` (`packaging/deb/control.in`, `dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-compliance-bundle` → `/usr/share/qa-11x-compliance-bundle/`, `dist/SHA256SUMS` y prueba smoke de instalación offline en Docker).
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

### Cambiado
- **Actualización a NIST OSCAL `1.1.3` (`oscal_builder.py`, `_oscal_vex.py`):** Actualizado de `1.1.2` a `1.1.3` emitiendo `back-matter.resources[]` UUIDv5 deterministas con hashes SHA-256 que resuelven `import-ap.href` y los artefactos recolectados; omite arreglos vacíos `findings`/`risks` para cumplir `minItems >= 1`.
- **Paridad Ecosistémica `R1`/`R5`/`R6` (`collectors.py`, `_collect_calm_supply.py`, `_collect_sarif_specs.py`, `_sarif_validate.py`):**
  - `R1`: `pr_verdict_attestation.json` (`schema_version: 1`) acepta `manifest_sha256: string | null` y rechaza fail-closed hashes no nulos inválidos.
  - `R5`: Descubre `sbom.cyclonedx.json` y `*.cdx.json` en `.` y `sbom/` junto con `architecture/{calm.json,*.calm.json}`.
  - `R6`: Precedencia SARIF v2.1.0 unificada de 4 niveles (`CRITICAL|HIGH|MEDIUM|LOW`, `INFO -> LOW`, float finito protegido para CVSS, ignorando supresiones `status: "rejected"`).
- **Trazabilidad CALM Acotada (`traceability.py`):** Los controles FINOS CALM se vinculan estrictamente a requisitos `REQ-NNN` coincidentes en lugar de asociarse globalmente a todos los requisitos.
- **Wrapper CLI Dual-Mode (`scripts/compliance-bundle.sh`, `100755`):** Adopta `readlink -f` para ejecución idéntica desde clone Git o `.deb` en `/usr/share/qa-11x-compliance-bundle/` y añade verificación directa de archivos `.tar.gz` en `verify`.
- **Gobernanza Enterprise y Documentación Bilingüe (`.qa-11x.json`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`):** Subido `.qa-11x.json` a `tier: "enterprise"` (`"ROADMAP.md": "enabled"`), acotado el alcance del README estrictamente a DISA ASD STIG V6R5 + OWASP ASVS 5.0, añadida nota superior de uso independiente, corregidos `10` enlaces obsoletos `github.com/sinfallas/qa-11x-*` → `tecno-consultores/*`, sincronizado el bloque unificado de `10` repositorios y graduados los Hitos 1 y 2 fuera de `ROADMAP.{md,es.md}`.

### Seguridad
- **Endurecimiento de Privacidad y Atomicidad (`_security.py`, `archive.py`, `_verify_bundle.py`, `_verify_archive.py`):** Migración de temporales `.tmp.<pid>` a `tempfile.mkstemp` + `os.replace`; ampliación de `redact_text` (`SEC-06`) para `npm_`, Slack `xoxb-` y Azure SAS `sig=`; rechazo fail-closed de campos fuente prohibidos en SARIF (`snippet`, `contextRegion`, `contents`, `rendered`) y URIs con path traversal (`SEC-PATH-01`); extensión de `verify_bundle` para verificar `.tar.gz` directamente (rechazando traversal/symlinks/hardlinks/duplicados sin `tar.extractall`), validar JSONL multilínea, exigir cobertura completa de sujetos contra `bundle-manifest.json` y rechazar fugas `SEC-06` fail-closed.

## [0.1.0] - 2026-12-13

### Añadido
- **Motor de cumplimiento en Python 3.15 stdlib puro (`src/compliance_bundle/`):**
  - Recolectores de evidencia en solo-lectura (`collectors.py`, `_collect_sarif_specs.py`, `_collect_calm_supply.py`, `_models.py`) con contención de rutas/symlinks `SEC-PATH-01`, rechazo de claves JSON duplicadas y redacción de secretos `SEC-06` (cero código fuente incrustado).
  - Verificación canónica de `pr_verdict_attestation.json` (`attestation_sha256` y `hmac_sha256` opcional vía `QA11X_ATTESTATION_KEY` con `hmac.compare_digest`).
  - Catálogo determinista de reglas QA-11X hacia DISA ASD STIG V6R5 y OWASP ASVS 5.0 (`control_catalog.py`).
  - Constructor determinista **NIST OSCAL v1.1.2 `assessment-results`** (`oscal_builder.py`) con UUIDv5 reproducible bajo `--timestamp`.
  - Matriz de trazabilidad EARS (`traceability.py`) emitiendo `traceability-matrix.json` y `traceability-matrix.csv` neutralizado contra inyección CSV (`=`, `+`, `-`, `@`, `\t`, `\r`).
  - Emisor de proveniencia in-toto Statement v1 (`https://slsa.dev/provenance/v1`), `bundle-manifest.json` con sello HMAC opcional vía `COMPLIANCE_SIGNING_KEY` y verificador offline fail-closed (`provenance.py`).
  - Empaquetador `.tar.gz` determinista (`archive.py`: `mtime=0`, `uid=0`, `gid=0`).
  - Informe ejecutivo bilingüe (`report.py`, `--lang en|es`) y CLI (`cli.py`: `build`, `verify`, `inspect`, `--archive`, `--json`, `--version`).
- **Wrapper Bash Rule Zero (`scripts/compliance-bundle.sh`, modo `100755`):** bloquea `root` en host, monta `--repo :ro` y `--output :rw`, exige `--network none --cap-drop=ALL --read-only` y propaga llaves únicamente por nombre de variable de entorno.
- **Infraestructura y pruebas QA-11X:** `pyproject.toml`, `docker-compose.qa.yml` offline con digests `@sha256:`, `Makefile`, `lefthook.yml`, `.github/workflows/ci.yml` de solo verificación, pruebas unitarias trimodales Python (`97.13%` líneas y ramas), BATS + `kcov` rootless (`100.00%`) y documentación bilingüe.
