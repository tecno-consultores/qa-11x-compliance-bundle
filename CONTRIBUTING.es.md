<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contribuir a `qa-11x-compliance-bundle`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](CONTRIBUTING.md) · **Español (Espejo 1:1)**

Gracias por contribuir a **`qa-11x-compliance-bundle`** (`tecno-consultores/qa-11x-compliance-bundle`), el empaquetador local-first y determinista de Evidencia de Lanzamiento NIST OSCAL 1.1.2 e in-toto/SLSA para el ecosistema QA-11X.

---

## 1. Invariantes del Repositorio y Directivas para Agentes IA

- **Runtime Puro en Biblioteca Estándar Python 3.15:** Mantén cero dependencias runtime externas (`dependencies = []`), Ruff `C901 <= 5`, Radon Grado A (`CC <= 5`, `MI >= A`), `mypy --strict`, Bandit limpio y `>= 95%` cobertura en líneas y ramas.
- **Cero Empaquetado de Código Fuente y Salidas Deterministas:** Los recolectores deben permanecer en solo-lectura bajo contención `SEC-PATH-01`, rechazar claves JSON duplicadas, nunca incrustar fragmentos de código fuente, aplicar redacción de secretos `SEC-06` y generar paquetes reproducibles bit a bit para un `--timestamp` dado.
- **Modo Ejecutable de Scripts (`QA-GIT-MODE-01`):** Mantén `scripts/compliance-bundle.sh` ejecutable (`+x` en disco y `100755` en Git).
- **Agentes IA de Programación:** Los agentes autónomos deben seguir [AGENTS.md](AGENTS.md) y coordinar contratos compartidos de evidencia con `tecno-consultores/qa-11x-ecosystem`.

## 2. Cómo Proponer Cambios

1. **Especificación Antes del Código (SDD / EARS):** Las funcionalidades no triviales requieren una especificación EARS aprobada (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) antes de implementarse; los cambios cross-repo se coordinan con `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-evolución de Pruebas (`QA-TEST-SYNC-01`):** Actualiza las pruebas unitarias en Python (`>= 95%` cobertura en líneas y ramas) y las suites BATS + `kcov` rootless junto con cada cambio de motor o CLI.
3. **Paridad de Documentación Bilingüe:** Mantén sincronizados [README.es.md](README.es.md), [CHANGELOG.es.md](CHANGELOG.es.md), [ROADMAP.es.md](ROADMAP.es.md) y [TESTING.es.md](TESTING.es.md) con sus originales canónicos en inglés (`*.md`), sin enlaces rotos ni rutas absolutas de host (`SEC-06`).
4. **Soberanía Local (`QA-GIT-GATE-01`):** Usa Conventional Commits en inglés (`feat(oscal): ...`, `fix(collectors): ...`, `docs(compliance): ...`). La CI debe permanecer estrictamente solo-verificación; nunca añadas flujos de auto-push ni publicación.

## 3. Validación Offline Obligatoria (Rule Zero)

Ejecuta todos los linters, pruebas unitarias y suites BATS dentro de Docker efímero no-root (`--rm --restart=no --network none --cap-drop=ALL`, serializado `QA_MAX_CONCURRENT_CONTAINERS=1`), tal como se documenta en [TESTING.es.md](TESTING.es.md):

```bash
make qa-all
make qa-bats
make clean
```

## 4. Código de Conducta y Seguridad

- Todas las personas participantes deben cumplir nuestro [Código de Conducta](CODE_OF_CONDUCT.es.md).
- Reporta vulnerabilidades de forma privada siguiendo [SECURITY.es.md](SECURITY.es.md) en lugar de abrir issues públicos.
