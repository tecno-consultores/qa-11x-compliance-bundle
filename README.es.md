<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-compliance-bundle`

> 🌐 **Idioma:** [🇬🇧 Read in English](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/qa-11x/repos/qa-11x-compliance-bundle/)**

[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-46b074.svg)](LICENSE)
[![Tier: Enterprise](https://img.shields.io/badge/QA--11X-Enterprise-22d3ee.svg)](.qa-11x.json)
[![NIST OSCAL 1.1.3](https://img.shields.io/badge/Est%C3%A1ndar-NIST_OSCAL_1.1.3-22d3ee.svg)](#salidas-del-paquete)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-0ea5e9.svg)](pyproject.toml)
[![Ecosistema QA-11X](https://img.shields.io/badge/Ecosistema-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x-ecosystem)

**Empaquetador local-first y criptográficamente verificable de Evidencia de Liberación para el ecosistema DevSecOps [QA-11X](https://github.com/tecno-consultores/qa-11x).**

> **Modelo de Uso Independiente (Importante):**
> - **Instalar vía PPA Oficial de Ubuntu o Clonar Aparte:** Instala el paquete `.deb` firmado en vivo en Ubuntu 24.04 LTS (`noble`) / 26.04 LTS (`resolute`) desde [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) (`sudo add-apt-repository ppa:sinfallas/stuff && sudo apt update && sudo apt install qa-11x-compliance-bundle`, instalando `/usr/bin/qa-11x-compliance-bundle` → `/usr/share/qa-11x-compliance-bundle/`), o clona `qa-11x-compliance-bundle` fuera de tus repositorios de aplicación (`packaging/deb-payloads/qa-11x-compliance-bundle/MANIFEST.json`). **Nunca incrustes ni copies esta herramienta dentro de repositorios de usuario.**
> - **Cero PyPI y Cero Imagen Docker Nueva:** Biblioteca estándar pura de Python 3.15 (`dependencies = []`, sin paquete PyPI). Reutiliza sin modificaciones la imagen fijada `sinfallas/base-python-uv:3.15` bajo Rule Zero offline (`--network none --read-only --cap-drop=ALL`).
> - **Ejecución Solo-Lectura sobre Objetivos:** Invoca desde tu copia independiente (o `/usr/bin/qa-11x-compliance-bundle` resuelto vía `readlink -f`) montando cualquier repositorio QA-11X en modo estrictamente solo-lectura (`--repo :ro`):
>   `./scripts/compliance-bundle.sh build --repo ../mi-servicio --output ./out/release --archive`

`qa-11x-compliance-bundle` consume los artefactos estructurados de seguridad, arquitectura y verificación ya generados por QA-11X — con estrictamente cero empaquetado de código fuente (`SEC-06`) — y ensambla un **Paquete de Evidencia de Liberación (Release Evidence Bundle)** determinista bit a bit y a prueba de manipulación, mapeado por defecto a controles **DISA ASD STIG V6R5** y **OWASP ASVS 5.0**, con mapeos multi-framework opt-in mediante `--frameworks` (`iso27001`, `soc2`, `eu-cra`, `dora` o `all`).

---

## Entradas Consumidas (Solo-Lectura, Cero Código Fuente)

| Artefacto QA-11X | Rol en el Paquete de Evidencia |
| :--- | :--- |
| `.agents/artifacts/pr_verdict_attestation.json` | Verifica `schema_version: 1`, SHA-256 canónico y HMAC opcional (`QA11X_ATTESTATION_KEY`), aceptando `manifest_sha256: string \| null` (`R1`). |
| `.agents/{artifacts,.cache/sarif}/*.sarif` | Ingiere SARIF v2.1.0 bajo el perfil unificado de 4 niveles `R6` (`CRITICAL\|HIGH\|MEDIUM\|LOW`, `INFO -> LOW`, ignora `status: "rejected"`), rechazando fail-closed cualquier fragmento de código fuente (`snippet`, `contextRegion`, `contents`, `rendered`) y mapeando a DISA ASD STIG V6R5 / OWASP ASVS 5.0. |
| `.agents/artifacts/ci_gate_result.json` *(opcional)* | Ingiere `schema_version: "1.0.0"` (`qa-11x-ci-adapters`) como observación estructurada OSCAL y ancla `resolvedDependencies` de proveniencia. |
| `docs/specs/features/*.spec.md` | Extrae requisitos EARS (`REQ-NNN`), estado de aprobación y referencias a pruebas para trazabilidad acotada. |
| `architecture/{calm.json,*.calm.json}` | Captura nodos, relaciones y controles FINOS CALM `1.2` vinculados estrictamente a requisitos `REQ-NNN` coincidentes. |
| `{sbom.cyclonedx.json,*.cdx.json}` (`.` y `sbom/`) | Descubre SBOMs CycloneDX (`R5`) y extrae declaraciones CycloneDX VEX (`vulnerabilities[]`). |
| `.openvex.json` y `sbom/*.openvex.json` | Analiza declaraciones OpenVEX v0.2.0 correlacionadas contra hallazgos SARIF hacia `risks[]` en OSCAL. |
| `fleet.lock.json` / `dist/fleet.lock.json` *(opcional)* | Ancla digests multi-arquitectura certificados (`schema_version: "1.0"`) exportados por `qa-11x-fleet-sync`. |

---

## Salidas del Paquete

Ejecutar `./scripts/compliance-bundle.sh build` genera un directorio determinista (y `.tar.gz` opcional con `mtime=0`) con `0` líneas de código fuente:

1. **`oscal-assessment-results.json`** — **NIST OSCAL v1.1.3 `assessment-results`** con `back-matter.resources[]` UUIDv5 deterministas (hashes SHA-256 resolviendo `import-ap.href` y los artefactos de evidencia), `reviewed-controls`, `observations[]` (incluyendo `ci_gate_result.json`), `findings[]` (`stig,asvs` por defecto o `--frameworks iso27001,soc2,eu-cra,dora|all` opt-in) y `risks[]` correlacionados de CycloneDX/OpenVEX (enlazados a `EU-CRA` / `ISO27001:A.8.8` cuando se habilitan).
2. **`traceability-matrix.json` y `traceability-matrix.csv`** — Matriz acotada `REQ-NNN ↔ Control ↔ Evidencia ↔ Commit SHA` (`schema_version: 1`, determinista bit a bit `v1.0.0` bajo `stig,asvs`, con `frameworks`/`framework_controls` opcionales al activar marcos adicionales, neutralizada contra inyección de fórmulas `=`, `+`, `-`, `@`, `\t`, `\r`).
3. **`provenance.intoto.jsonl`** — JSONL determinista de 2 líneas in-toto Statement v1: (1) **SLSA Provenance v1** (`https://slsa.dev/provenance/v1`) con `resolvedDependencies` cubriendo todas las entradas incluido `ci_gate_result.json`, y (2) **SLSA v1.1 Verification Summary Attestation** (`https://slsa.dev/verification_summary/v1`).
4. **`EXECUTIVE_AUDIT_REPORT.md`** — Resumen ejecutivo listo para auditoría (`PASS` / `CONDITIONAL` / `BLOCKED`) en inglés o español (`--lang en|es`).
5. **`bundle-manifest.json`** — Manifiesto determinista `schema_version: 1` SHA-256 + sello HMAC-SHA256 opcional (`COMPLIANCE_SIGNING_KEY` vía env), verificable offline directamente sobre directorios o archivos `.tar.gz` con `./scripts/compliance-bundle.sh verify`.

---

## Rule Zero y Soberanía Local

- **100% Local y Sin Red (`QA-GIT-GATE-01`):** Cero cargas a plataformas GRC en la nube, cero workflows remotos de publicación/despliegue en GitHub Actions y cero `git push` automático. CI ejecuta exclusivamente verificación en solo-lectura (`permissions: contents: read`, `persist-credentials: false`, acciones fijadas por SHA-40).
- **Cero Dependencias en el Host (`Rule Zero`):** Stdlib puro Python 3.15 (`dependencies = []`) en Docker efímero no-root fijado por digest (`sinfallas/base-python-uv:3.15`, `--network none --read-only --cap-drop=ALL`, `0` `/var/run/docker.sock`).
- **Privacidad e Integridad Atómica (`SEC-06` / `SEC-PATH-01`):** Escrituras atómicas vía `tempfile.mkstemp` + `os.replace`, redacción de secretos (`Bearer`, `npm_`, `xoxb-`, Azure SAS `sig=`, PEM, JWT, tokens cloud y rutas de usuario local), rechazo de claves JSON duplicadas y defensa fail-closed ante traversal en `.tar.gz`.

---

## Inicio Rápido (100% Docker, Sin Red)

```bash
# 0. Opcional: instalar a nivel de sistema en Ubuntu 24.04 LTS (noble) / 26.04 LTS (resolute) vía Launchpad PPA
sudo add-apt-repository ppa:sinfallas/stuff
sudo apt update && sudo apt install qa-11x-compliance-bundle
# Luego invoca `qa-11x-compliance-bundle` en lugar de `./scripts/compliance-bundle.sh`

# 1. Construir un Paquete de Evidencia firmado + .tar.gz reproducible desde cualquier repo QA-11X
./scripts/compliance-bundle.sh build \
  --repo ../mi-servicio \
  --output ./out/release-v1.1.0 \
  --timestamp 2026-12-16T12:00:00Z \
  --frameworks all \
  --archive \
  --lang es

# 2. Verificar integridad criptográfica offline sobre directorio o .tar.gz directo (detecta 1 byte)
./scripts/compliance-bundle.sh verify --bundle ./out/release-v1.0.0.tar.gz --json

# 3. Inspeccionar metadatos del paquete (OSCAL 1.1.3, risks, back-matter, SLSA v1/v1.1 VSA)
./scripts/compliance-bundle.sh inspect --bundle ./out/release-v1.0.0 --json

# 4. Ejecutar suites QA, laboratorio embebido offline, mutación y verificación de payload Launchpad.net
make qa-all              # ruff CC<=5, mypy --strict, radon Grado A, bandit, pytest >=95%, BATS+kcov >=95%
make qa-lab              # laboratorio embebido offline (trimodal + mutantes, <60s, Zero-Footprint)
make qa-mutation         # pruebas de mutación mutmut offline (MSI >= 80%)
make verify-deb-payload  # verifica MANIFEST.json del payload manual Launchpad.net (cero .deb generados)
```

---

## Arquitectura y Compuerta de Calidad (Standard QA-11X Enterprise)

- **Modelo de Arquitectura FINOS CALM:** [`architecture/qa-11x-compliance-bundle.calm.json`](architecture/qa-11x-compliance-bundle.calm.json)
- **Especificaciones EARS Activas:** [`docs/specs/features/v020-oscal-113-and-enterprise.spec.md`](docs/specs/features/v020-oscal-113-and-enterprise.spec.md) · [`docs/specs/features/v110-multi-framework-oscal.spec.md`](docs/specs/features/v110-multi-framework-oscal.spec.md)

---

## Ecosistema Oficial QA-11X (10 Repositorios)

| Rol | Repositorio | Propósito | Canal(es) de Distribución |
| :--- | :--- | :--- | :--- |
| **Plano de Control** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Orden global de olas (`ROADMAP`), contratos compartidos (`CONTRACTS`), changelog y specs cross-repo | Git (`DOCS_ONLY` gobernanza) |
| **Motor Core** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) *(local: `qa-testing-blueprints`)* | Blueprints Standard QA-11X (`15` stacks), `13` skills modulares, `20` tools MCP canónicas, `14` comandos CLI | `npmjs` (`@sinfallas/mcp-qa-11x`) + MCP Registry |
| **Portal Público** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Portal oficial unificado de la suite QA-11X (SSG bilingüe, `/ecosystem/`, `/benchmarks/`, `llms.txt`) | Cloudflare Pages (`https://qa-11x.tecnoconsultores.net/`) |
| **Lab Ground-Truth** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Banco de pruebas polyrepo multi-stack, runner A/B (`benchmarks/agentic/`) y E2E encadenado (`E2E-01`/`E2E-02`) | Clone Git local + Docker Rule Zero |
| **Operaciones Fleet** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Verificador local de digests OCI, certificador de contratos runtime y rotador atómico `@sha256:` (`45` imágenes) | Launchpad PPA (`ppa:sinfallas/stuff`) + clone Git independiente |
| **Adaptadores CI** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Plantillas CI de solo-verificación para GitLab CI Components, Azure DevOps, Bitbucket y Forgejo/Gitea | Git ref/SHA-40 (GitHub directo + espejo GitLab) |
| **Cumplimiento** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Empaquetador determinista sin código fuente NIST OSCAL 1.1.3, trazabilidad e in-toto/SLSA v1.1 | Launchpad PPA (`ppa:sinfallas/stuff`) + clone Git independiente |
| **Hub Gobernanza** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Portal self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 (cero subida de código fuente) | Docker Compose + Docker Hub (`sinfallas/qa-11x-hub-{api,web}`) |
| **Estudio Visual** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | MCP App `SEP-1865` estrictamente solo-lectura (`< 2 MiB`, `1` herramienta visible al modelo) | `npmjs` (`@sinfallas/qa-11x-ui`) + MCP Registry |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | Validador estadístico `$0` offline (`pass^k`, IC bootstrap), registro versionado y `dist/leaderboard.json` | Clone Git local + alimenta `qa-11x-website` |

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md), [`TESTING.es.md`](TESTING.es.md), [`ROADMAP.es.md`](ROADMAP.es.md) y [`CHANGELOG.es.md`](CHANGELOG.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Ver [`LICENSE`](LICENSE) para más detalles.
