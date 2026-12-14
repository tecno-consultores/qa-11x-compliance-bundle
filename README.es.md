<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-compliance-bundle`

[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-46b074.svg)](LICENSE)
[![NIST OSCAL 1.1.2](https://img.shields.io/badge/Est%C3%A1ndar-NIST_OSCAL_1.1.2-22d3ee.svg)](#salidas-del-paquete)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-0ea5e9.svg)](pyproject.toml)
[![Ecosistema QA-11X](https://img.shields.io/badge/Ecosistema-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x)

**Empaquetador local-first y criptográficamente verificable de Evidencia de Liberación para el ecosistema DevSecOps [QA-11X](https://github.com/tecno-consultores/qa-11x).**

`qa-11x-compliance-bundle` consume los artefactos estructurados de seguridad, arquitectura y verificación ya generados por QA-11X — sin subir ni incrustar código fuente — y ensambla un **Paquete de Evidencia de Liberación (Release Evidence Bundle)** determinista y a prueba de manipulación, listo para auditorías **ISO 27001, SOC 2, banca/fintech y DISA STIG V6R5 / OWASP ASVS 5.0**.

> 📖 English canonical version: [`README.md`](README.md)

---

## Entradas Consumidas (Cero Empaquetado de Código Fuente)

| Artefacto QA-11X | Rol en el Paquete de Evidencia |
| :--- | :--- |
| `.agents/artifacts/pr_verdict_attestation.json` | Verifica el SHA-256 canónico y la firma HMAC opcional (`generate_pr_verdict.py`), commit/tree SHA, cobertura diferencial y salud `BREAKER-42`. |
| `.agents/artifacts/*.sarif` y `.agents/.cache/sarif/*.sarif` | Mapea hallazgos SARIF v2.1.0 y supresiones `qa-11x-ignore` hacia controles DISA STIG V6R5 / OWASP ASVS 5.0 (con redacción `SEC-06`, sin fragmentos de código). |
| `docs/specs/features/*.spec.md` | Extrae requisitos EARS aprobados (`REQ-NNN`), estado y referencias a pruebas para trazabilidad de extremo a extremo. |
| `architecture/*.calm.json` | Captura nodos, relaciones y controles arquitectónicos activos FINOS CALM. |
| `sbom/*.cdx.json` y `.openvex.json` | Vincula la Lista de Materiales de Software (CycloneDX SBOM) y declaraciones de explotabilidad OpenVEX. |
| `fleet.lock.json` *(opcional)* | Ancla los digests multi-arquitectura de Docker certificados por `qa-11x-fleet-sync`. |

---

## Salidas del Paquete

Ejecutar `./scripts/compliance-bundle.sh build` genera un directorio determinista (y `.tar.gz` opcional con `mtime=0`, `uid=0`, `gid=0`) que contiene:

1. **`oscal-assessment-results.json`** — Documento **NIST OSCAL v1.1.2 `assessment-results`** (`uuid` determinista UUIDv5 con `--timestamp`, `metadata`, `reviewed-controls`, `observations[]`, `findings[]` con mapeo STIG V6R5 / ASVS 5.0).
2. **`traceability-matrix.json` y `traceability-matrix.csv`** — Matriz `REQ-NNN ↔ Control ↔ Evidencia ↔ Commit SHA` (CSV neutralizado contra inyección de fórmulas `=`, `+`, `-`, `@`, `\t`, `\r`).
3. **`provenance.intoto.jsonl`** — Declaración in-toto v1 (`https://slsa.dev/provenance/v1`) con hashes SHA-256 de cada artefacto generado y sus entradas.
4. **`EXECUTIVE_AUDIT_REPORT.md`** — Resumen ejecutivo listo para auditoría (`PASS` / `CONDITIONAL` / `BLOCKED`) en inglés o español (`--lang en|es`).
5. **`bundle-manifest.json`** — Manifiesto SHA-256 ordenado + sello HMAC-SHA256 opcional (`COMPLIANCE_SIGNING_KEY` vía variable de entorno, nunca en argv), verificable sin red con `./scripts/compliance-bundle.sh verify`.

---

## Rule Zero y Soberanía Local

- **100% Local y Sin Red (`QA-GIT-GATE-01`):** Cero cargas a la nube, cero workflows de despliegue o publicación automática en GitHub Actions y nunca `git push` automático. CI ejecuta únicamente pruebas y linters.
- **Cero Dependencias en el Host (`Rule Zero`):** Biblioteca estándar pura de Python 3.15 ejecutándose en Docker efímero no-root fijado por digest (`sinfallas/base-python-uv:3.15`, `--network none --cap-drop=ALL --read-only`).

---

## Inicio Rápido (100% Docker)

```bash
# 1. Construir un Paquete de Evidencia de Liberación desde cualquier repo QA-11X local
./scripts/compliance-bundle.sh build \
  --repo ../mi-servicio \
  --output ./out/release-v1.0.0 \
  --lang es

# 2. Verificar integridad criptográfica sin red (detecta alteraciones de 1 byte)
./scripts/compliance-bundle.sh verify --bundle ./out/release-v1.0.0

# 3. Inspeccionar metadatos resumidos del paquete
./scripts/compliance-bundle.sh inspect --bundle ./out/release-v1.0.0 --json

# 4. Ejecutar suite completa de QA local (ruff CC<=5, mypy --strict, pytest >=95%, BATS + kcov)
make qa-all
```

---

## Ecosistema

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Blueprints, skills y servidor `@sinfallas/mcp-qa-11x` del Estándar QA-11X.
- **[`sinfallas/qa-11x-fleet-sync`](https://github.com/sinfallas/qa-11x-fleet-sync)** — Verificador local de digests OCI y rotador atómico `@sha256:`.
- **[`sinfallas/qa-11x-hub`](https://github.com/sinfallas/qa-11x-hub)** — Portal self-hosted de gobernanza multi-repositorio y atestaciones.
- **[`sinfallas/qa-11x-ci-adapters`](https://github.com/sinfallas/qa-11x-ci-adapters)** — Adaptadores CI de solo-verificación para GitLab, Azure, Bitbucket y Forgejo.
- **[`sinfallas/qa-11x-ui`](https://github.com/sinfallas/qa-11x-ui)** — Estudio visual MCP App (`SEP-1865`) en solo-lectura.
- **[`sinfallas/qa-11x-bench`](https://github.com/sinfallas/qa-11x-bench)** — Observatorio reproducible de benchmarks agénticos A/B.

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Ver [`LICENSE`](LICENSE) para más detalles.
