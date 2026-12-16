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
> 3. **Historial Entregado (`v0.1.0–v1.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Ola 5 (`v1.2.0`)** | Firma Asimétrica Offline `Cosign` (`Paso 19 / 5.3`, aditiva junto a HMAC-SHA256 `v1`) | **P1** · `--key` local + `--tlog-upload=false --offline=true`, `0` SaaS/Rekor, `0` código fuente | ⏳ Pendiente | `0%` |

---

## ⏳ Ola 5 (`v1.2.0`) — Firma Asimétrica Offline `Cosign`

- [ ] Añadir firma y verificación asimétrica offline opt-in con `Cosign` (`--key` local, `--tlog-upload=false --offline=true`) para `provenance.intoto.jsonl` y `bundle-manifest.json` junto a HMAC-SHA256 `v1` retrocompatible (Ola 5 Paso 19).
- [ ] Seguir futuras versiones menores de NIST OSCAL `1.x` y CycloneDX `1.7+` de forma aditiva sin romper `bundle-manifest.json` (`schema_version: 1`) ni `traceability-matrix.json` (`schema_version: 1`).

---

## 🧪 Diseño del Laboratorio

### Laboratorio Embebido Offline (`tests/lab/`)
- **Ubicación y Política Cero Repos `-lab`:** Embebido directamente en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` (sin crear un repositorio `-lab` separado).
- **Fixtures Trimodales:**
  - *Virgen:* Repositorio mínimo con solo `README.md` (produce un paquete determinista `CONDITIONAL` con `0` código fuente embebido).
  - *Nominal:* Fixture completo QA-11X con `pr_verdict_attestation.json` firmado con HMAC (`R1` `manifest_sha256: null`), SARIF v2.1.0 (supresiones aceptadas y `rejected`, `R6`), especificaciones EARS `APPROVED` en `docs/specs/features/*.spec.md`, `architecture/{calm.json,service.calm.json}`, `sbom.cyclonedx.json` (`R5`), `.openvex.json`, `ci_gate_result.json` (`1.0.0`) y `dist/fleet.lock.json` (`1.0`).
  - *Degradado:* `attestation_sha256` alterado, SARIF con `region.snippet` y tokens `Bearer` / `npm_` (`SEC-06`), symlink externo con escape (`SEC-PATH-01`), `schema_version` inválido en `ci_gate_result.json` y JSON con claves duplicadas (`*.badjson`).
- **Mutantes Adversarios Negativos:** Alteración de 1 byte en `oscal-assessment-results.json`, sello `hmac_sha256` falsificado, sujeto omitido en provenance, prueba de no-determinismo entre dos corridas `build --timestamp`, búsqueda grep de fuga de código fuente/secretos en todo el paquete y miembro con traversal en `.tar.gz`.
- **Comando Offline y Presupuesto:** `make qa-lab` ejecuta `docker compose -f docker-compose.qa.yml run --rm -T qa-python python3 tests/lab/verify_lab.py` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`), montando fixtures `:ro` hacia `/tmp`, verificando determinismo bit a bit, cero fuga de código fuente, Zero-Footprint y completando en `< 60s`.

### Participación E2E Cross-Repo (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** El paso 4 ejecuta `build --repo :ro --timestamp <fijo> --archive` + `verify` sobre el paso 1 (`23-ecosystem-e2e-golden`), paso 2 (`bus/fleet.lock.json`) y paso 3 (`bus/ci_gate_result.json`), emitiendo `oscal-assessment-results.json` (`1.1.3`), `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl` y `bundle-manifest.json` verificados (`0` código fuente) para ingesta de metadatos en `qa-11x-hub`.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Inyecta un `bundle-manifest.json` alterado y un mutante SARIF con snippet/secreto en el bus para confirmar rechazo fail-closed y Zero-Footprint en `qa-11x-compliance-bundle` montado `:ro`.

---

## 🔗 Contratos de Integración y No-Regresión

| Artefacto / Esquema | Rol | Contrapartes | `schema_version` | Política de Compatibilidad y No-Regresión |
| :--- | :---: | :--- | :---: | :--- |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumidor | `qa-testing-blueprints` (dueño) | `1` (int) | SHA-256 canónico + HMAC opcional `QA11X_ATTESTATION_KEY`; acepta `manifest_sha256: str\|null` (`R1`). |
| `.agents/{artifacts,.cache/sarif}/*.sarif` | Consumidor | `qa-testing-blueprints` (dueño) | `"2.1.0"` | Perfil único de 4 niveles (`R6`), ignorar `rejected`, rechazar `snippet`/`contextRegion`/`contents`/`rendered`, redacción `SEC-06`. |
| `docs/specs/features/*.spec.md`, `architecture/{calm.json,*.calm.json}`, `{sbom.cyclonedx.json,*.cdx.json}`, `{.openvex.json,sbom/*.openvex.json}` | Consumidor | `qa-testing-blueprints` (dueño) | EARS / CALM / CDX / OpenVEX | Estrictamente solo-lectura bajo `SEC-PATH-01`; `R5` soporta `sbom.cyclonedx.json` + `calm.json`. |
| `dist/fleet.lock.json` / `ci_gate_result.json` | Consumidor | `qa-11x-fleet-sync`, `qa-11x-ci-adapters` | `"1.0"` / `"1.0.0"` | Anclaje solo-lectura de cadena de suministro y compuerta CI. |
| `oscal-assessment-results.json`, `traceability-matrix.{json,csv}`, `provenance.intoto.jsonl`, `bundle-manifest.json` | **Dueño** | `qa-11x-hub` (solo `bundle-manifest.json`), auditores externos | OSCAL `1.1.3` / `1` / in-toto v1 / SLSA v1.1 | Determinismo bit a bit (`--timestamp`, `.tar.gz` `mtime=0`), anti-inyección CSV, `0` código fuente. |

- **Invariantes de No-Regresión:** Cero empaquetado de código fuente (nunca); contención estricta `SEC-PATH-01` y rechazo de claves JSON duplicadas; stdlib puro Python 3.15 (`dependencies = []`, `CC <= 5`, `mypy --strict`, `>= 95%` cobertura Python y `kcov` Bash, `>= 80%` MSI); `scripts/compliance-bundle.sh` conserva modo `100755` (`QA-GIT-MODE-01`) corriendo offline (`--network none --read-only --cap-drop=ALL`); cero subida a la nube ni auto-push (`QA-GIT-GATE-01`).

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **SDK `compliance-trestle`, logs públicos online Sigstore/Rekor y generación de POA&M OSCAL:** Descartado para preservar stdlib puro Python 3.15 (`dependencies = []`), ejecución `100%` offline (`--network none`) y cero sobrecarga operativa de SaaS o logs públicos.
- **Formatos propietarios GRC no estandarizados:** Descartado; `control_catalog.py` emite mapeos deterministas en stdlib puro estrictamente para controles verificados DISA ASD STIG V6R5, OWASP ASVS 5.0, ISO/IEC 27001:2022, AICPA SOC 2 TSC, EU CRA y EU DORA.
- **Empaquetar, subir o incrustar código fuente o fragmentos crudos de código:** Vetado permanentemente por los invariantes de privacidad QA-11X (`SEC-06`) y verificado por mutantes adversarios en `tests/lab/`.
- **Subidas a plataformas GRC en la nube, empaquetado PyPI, publicación remota en CI o `git push` automático:** Vetado permanentemente por `QA-GIT-GATE-01`; todos los paquetes de evidencia y `.deb` opcionales `Architecture: all` permanecen como artefactos construidos localmente bajo control del operador.
- **Repositorio separado `qa-11x-compliance-bundle-lab`:** Descartado permanentemente; todos los fixtures de dominio y mutantes negativos viven en `tests/lab/`.
