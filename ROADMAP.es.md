<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Hoja de Ruta Viva (`ROADMAP.es.md`) — `qa-11x-compliance-bundle`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** `qa-11x-compliance-bundle` (`tecno-consultores/qa-11x-compliance-bundle`)  
**Plano de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Arquitectura:** Empaquetador de cumplimiento en stdlib puro Python 3.15 (`dependencies = []`) + wrapper Docker Rule Zero offline (`0` empaquetado de código fuente, soberanía `100%` local bajo `QA-GIT-GATE-01`)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A — Standard QA-11X):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que mantenedores y agentes IA vean prioridades vigentes sin ruido histórico.
> 2. Cuando un hito alcanza `100%`, sus entregables se resumen bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (con espejo en `CHANGELOG.md`) y se gradúa fuera de `ROADMAP.{md,es.md}`.
> 3. **Historial Entregado (`v0.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 1** | `v0.2.0` (**Ola 2**, deps: `qa-testing-blueprints` Hito 43 + `qa-11x-fleet-sync` `v0.2.0`) — Paridad `R5`/`R6`, OSCAL `1.1.3` `back-matter`, Verificación Endurecida y Lab Embebido | **Alta** · `make qa-all`, `make qa-lab` (`< 60s` offline), `sbom.cyclonedx.json` (`R5`), OSCAL `1.1.3` `back-matter`, `verify` `.tar.gz` bit a bit | ⏳ Pendiente | `0%` |
| **Hito 2** | `v0.3.0` (**Ola 2–3**, deps: Hito 1 + `qa-11x-ci-adapters` `v0.2.0`) — `ci_gate_result.json`, Correlación CycloneDX/OpenVEX, SLSA v1.1 VSA y Compuerta de Mutación | **Alta** · Ingesta `ci_gate_result.json` `1.0.0`, emite OSCAL `risks[]` + SLSA v1.1 VSA, validador OSCAL offline, `make qa-mutation` (`>= 80%` MSI) | ⏳ Pendiente | `0%` |
| **Hito 3** | `v1.0.0` (**Ola 3**, deps: Hito 2 + `qa-11x-hub` + `qa-11x-lab` E2E) — Contratos `v1` Congelados, Puente Metadata Hub y Certificación Ecosistémica | **Media** · `bundle-manifest.json` solo-metadatos aceptado por `qa-11x-hub`, certificado en `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cob., `0` código fuente | ⏳ Pendiente | `0%` |

---

## ⏳ Hito 1: `v0.2.0` — Paridad `R5`/`R6`, OSCAL `1.1.3` `back-matter`, Verificación Endurecida y Lab Embebido

- [ ] Ampliar los recolectores solo-lectura de cadena de suministro y arquitectura (`_collect_calm_supply.py`) para ingerir tanto `sbom.cyclonedx.json` como `*.cdx.json` en la raíz del repositorio y en `sbom/` (corrigiendo la omisión silenciosa de SBOM `R5`) así como `architecture/{calm.json,*.calm.json}`.
- [ ] Actualizar `oscal_builder.py` a NIST OSCAL `1.1.3` emitiendo `back-matter.resources[]` válidos (recursos UUIDv5 deterministas con `hashes` SHA-256 que resuelven `import-ap.href` y referencian los artefactos de evidencia en stdlib puro).
- [ ] Alinear la ingesta SARIF v2.1.0 (`_collect_sarif_specs.py`) con el perfil unificado de 4 niveles del ecosistema (`R6`: `CRITICAL|HIGH|MEDIUM|LOW`, precedencia `result.properties.severity > security-severity > rule.properties > level`, ignorando supresiones `status: "rejected"`) y acotar `traceability.py` para que los controles CALM se vinculen solo a los requisitos/controles coincidentes en vez de asociar todos los controles CALM a cada `REQ-NNN`.
- [ ] Endurecer privacidad y verificación offline: migrar los archivos temporales en `_security.py` y `archive.py` de `.tmp.<pid>` predecible a `tempfile.mkstemp`, ampliar `redact_text` (`SEC-06`) para tokens `npm_`, Slack `xoxb-` y Azure SAS, y extender `verify_bundle` para verificar archivos `.tar.gz` directamente, JSONL multilínea en `provenance.intoto.jsonl` y completitud total de sujetos respecto a `bundle-manifest.json`.
- [ ] Redactar especificación EARS `APPROVED` (`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`), subir `.qa-11x.json` a `tier: "enterprise"` (`"ROADMAP.md": "enabled"`), alinear el alcance de `README.{md,es.md}` estrictamente a DISA ASD STIG V6R5 + OWASP ASVS 5.0, corregir `10` enlaces obsoletos `github.com/sinfallas/qa-11x-*` → `tecno-consultores/*`, sincronizar el bloque unificado de `10` repositorios, añadir una nota destacada al inicio aclarando el uso independiente (clonado aparte o instalado por `.deb`, nunca incrustado en repos de usuario, sin PyPI ni imagen Docker nueva, `--repo :ro` offline) y usar `readlink -f` en `scripts/compliance-bundle.sh` para ejecución dual desde clone Git o `/usr/share/qa-11x-compliance-bundle/`.
- [ ] Construir el laboratorio embebido offline en `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, mutantes adversarios de alteración/fuga de snippets, `verify_lab.py`) y conectar `make qa-lab` (`< 60s`, `--network none`, determinismo bit a bit en doble build + aserción cero código fuente + `R5`/`R6`).

---

## ⏳ Hito 2: `v0.3.0` — `ci_gate_result.json`, Correlación CycloneDX/OpenVEX, SLSA v1.1 VSA y Compuerta de Mutación

- [ ] Ingerir `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"` de `qa-11x-ci-adapters`) en modo solo-lectura bajo `SEC-PATH-01` como observación OSCAL estructurada y entrada de `resolvedDependencies` en `provenance.intoto.jsonl`.
- [ ] Soportar CycloneDX VEX (`vulnerabilities[]` en `sbom.cyclonedx.json` / `*.vex.cdx.json`) junto con OpenVEX v0.2.0 (`sbom/*.openvex.json` y `.openvex.json`), correlacionando declaraciones `not_affected` frente a `affected` contra los hallazgos SARIF y emitiendo entradas estructuradas `risks[]` en OSCAL.
- [ ] Emitir una Atestación de Resumen de Verificación SLSA v1.1 (`https://slsa.dev/verification_summary/v1`) determinista como segundo registro JSONL en `provenance.intoto.jsonl` e incluir un validador estructural NIST OSCAL `1.1.3` offline en stdlib puro dentro de `tests/`.
- [ ] Añadir target de pruebas de mutación Python (`make qa-mutation`, `mutmut >= 80%` MSI) sobre `src/compliance_bundle/` dentro de `qa-python`, y añadir target local Rule Zero de empaquetado Debian/Ubuntu `make build-deb` (`dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-compliance-bundle` → `/usr/share/qa-11x-compliance-bundle/` y `SHA256SUMS`) como canal alternativo Linux junto al clone Git, validado con una prueba smoke de instalación `.deb` offline en Docker.

---

## ⏳ Hito 3: `v1.0.0` — Contratos `v1` Congelados, Puente Metadata Hub y Certificación Ecosistémica

- [ ] Congelar los contratos versionados del paquete (`bundle-manifest.json` `schema_version: 1`, `traceability-matrix.json` `schema_version: 1`, NIST OSCAL `1.1.3`, in-toto Statement v1 / SLSA v1.1) con pruebas unitarias y BATS de retrocompatibilidad.
- [ ] Verificar compatibilidad directa solo-metadatos de `bundle-manifest.json` (`verdict`, `manifest_sha256`, contadores resumen — estrictamente cero código fuente) con `qa-11x-hub` (`POST /api/v1/ingest/compliance-manifest`).
- [ ] Certificar `v1.0.0` extremo a extremo dentro de `qa-11x-lab` `E2E-01`/`E2E-02` con `>= 95%` de cobertura Python en líneas/ramas, `>= 95%` en `kcov` rootless Bash, `>= 80%` MSI, `0` hallazgos STIG/OWASP y paridad `QA-GIT-MODE-01` (`100755`) en `scripts/compliance-bundle.sh`.

---

## 🧪 Diseño del Laboratorio

### Laboratorio Embebido Offline (`tests/lab/`)
- **Ubicación y Política Cero Repos `-lab`:** Embebido directamente en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` (sin crear un repositorio `-lab` separado).
- **Fixtures Trimodales:**
  - *Virgen:* Repositorio mínimo con solo `README.md` (produce un paquete determinista `CONDITIONAL` con `0` código fuente embebido).
  - *Nominal:* Fixture completo QA-11X con `pr_verdict_attestation.json` firmado con HMAC, SARIF v2.1.0 (supresiones aceptadas y `rejected`, `R6`), especificaciones EARS `APPROVED` en `docs/specs/features/*.spec.md`, `architecture/service.calm.json`, `sbom.cyclonedx.json` (`R5`), `.openvex.json`, `ci_gate_result.json` (`1.0.0`) y `fleet.lock.json` (`1.0`).
  - *Degradado:* `attestation_sha256` alterado, SARIF con `region.snippet` y tokens `Bearer` / `npm_` (`SEC-06`), symlink externo con escape (`SEC-PATH-01`) y JSON con claves duplicadas.
- **Mutantes Adversarios Negativos:** Alteración de 1 byte en `oscal-assessment-results.json`, sello `hmac_sha256` falsificado, sujeto omitido en provenance, prueba de no-determinismo entre dos corridas `build --timestamp`, búsqueda grep de fuga de código fuente en todo el paquete y miembro con traversal en `.tar.gz`.
- **Comando Offline y Presupuesto:** `make qa-lab` ejecuta `docker compose -f docker-compose.qa.yml run --rm -T qa-python python3 tests/lab/verify_lab.py` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`), montando fixtures `:ro` hacia `/tmp`, verificando determinismo bit a bit, cero fuga de código fuente, Zero-Footprint y completando en `< 60s`.

### Participación E2E Cross-Repo (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** El paso 4 ejecuta `build --repo :ro --timestamp <fijo> --archive` + `verify` sobre el paso 1 (`23-ecosystem-e2e-golden`), paso 2 (`bus/fleet.lock.json`) y paso 3 (`bus/ci_gate_result.json`), emitiendo `oscal-assessment-results.json` (`1.1.3`), `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl` y `bundle-manifest.json` verificados (`0` código fuente) para ingesta de metadatos en `qa-11x-hub`.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Inyecta un `bundle-manifest.json` alterado y un mutante SARIF con snippet/secreto en el bus para confirmar rechazo fail-closed y Zero-Footprint en `qa-11x-compliance-bundle` montado `:ro`.

---

## 🔗 Contratos de Integración y No-Regresión

| Artefacto / Esquema | Rol | Contrapartes | `schema_version` | Política de Compatibilidad y No-Regresión |
| :--- | :---: | :--- | :---: | :--- |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumidor | `qa-testing-blueprints` (dueño) | `1` (int) | SHA-256 canónico + HMAC opcional `QA11X_ATTESTATION_KEY`; acepta `manifest_sha256: str\|null`. |
| `.agents/{artifacts,.cache/sarif}/*.sarif` | Consumidor | `qa-testing-blueprints` (dueño) | `"2.1.0"` | Perfil único de 4 niveles (`R6`), ignorar `rejected`, cero embebido de `snippet`, redacción `SEC-06`. |
| `docs/specs/features/*.spec.md`, `architecture/*.calm.json`, `{sbom.cyclonedx.json,*.cdx.json}`, `.openvex.json` | Consumidor | `qa-testing-blueprints` (dueño) | EARS / CALM / CDX / OpenVEX | Estrictamente solo-lectura bajo `SEC-PATH-01`; `R5` soporta `sbom.cyclonedx.json` + `calm.json`. |
| `dist/fleet.lock.json` / `ci_gate_result.json` | Consumidor | `qa-11x-fleet-sync`, `qa-11x-ci-adapters` | `"1.0"` / `"1.0.0"` | Anclaje solo-lectura de cadena de suministro y compuerta CI. |
| `oscal-assessment-results.json`, `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl`, `bundle-manifest.json` | **Dueño** | `qa-11x-hub` (solo `bundle-manifest.json`), auditores externos | OSCAL `1.1.3` / `1` / in-toto v1 | Determinismo bit a bit (`--timestamp`, `.tar.gz` `mtime=0`), anti-inyección CSV, `0` código fuente. |

- **Invariantes de No-Regresión:** Cero empaquetado de código fuente (nunca); contención estricta `SEC-PATH-01` y rechazo de claves JSON duplicadas; stdlib puro Python 3.15 (`dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` cobertura Python y `kcov` Bash); `scripts/compliance-bundle.sh` conserva modo `100755` (`QA-GIT-MODE-01`) corriendo offline (`--network none --read-only --cap-drop=ALL`); cero subida a la nube ni auto-push (`QA-GIT-GATE-01`).

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **SDK `compliance-trestle`, firma PKI/Ed25519/Sigstore online y generación de POA&M OSCAL:** Descartado para preservar stdlib puro Python 3.15 (`dependencies = []`), ejecución `100%` offline (`--network none`) y cero sobrecarga operativa de PKI o logs públicos.
- **Catálogos completos de mapeo cruzado ISO 27001:2022, SOC 2 TSC y NIST SP 800-53:** Descartado por sobrecarga de alcance enterprise en `v0.2.0–v1.0.0`; `control_catalog.py` se enfoca exclusivamente en mapeos verificados DISA ASD STIG V6R5 y OWASP ASVS 5.0.
- **Empaquetar, subir o incrustar código fuente o fragmentos crudos de código:** Vetado permanentemente por los invariantes de privacidad QA-11X (`SEC-06`) y verificado por mutantes adversarios en `tests/lab/`.
- **Subidas a plataformas GRC en la nube, empaquetado PyPI, publicación remota en CI o `git push` automático:** Vetado permanentemente por `QA-GIT-GATE-01`; todos los paquetes de evidencia y `.deb` opcionales `Architecture: all` permanecen como artefactos construidos localmente bajo control del operador.
- **Repositorio separado `qa-11x-compliance-bundle-lab`:** Descartado permanentemente; todos los fixtures de dominio y mutantes negativos viven en `tests/lab/`.
