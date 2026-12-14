<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios (Changelog)

Todos los cambios notables en **qa-11x-compliance-bundle** se documentan en este archivo (Keep a Changelog / SemVer).

> 📖 English canonical version: [`CHANGELOG.md`](CHANGELOG.md)

## [Unreleased]

### Añadido
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).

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
