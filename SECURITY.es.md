<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Política de Seguridad — `qa-11x-compliance-bundle`

> 📖 English canonical version: [`SECURITY.md`](SECURITY.md)

## Versiones Soportadas

| Versión | Soportada |
| :--- | :---: |
| `0.1.x` | ✅ Sí |

## Arquitectura de Seguridad y Controles Activos (DISA ASD STIG V6R5 / OWASP ASVS 5.0)

1. **Cero Empaquetado de Código Fuente y Redacción `SEC-06`:** Los recolectores leen únicamente metadatos estructurados QA-11X, omiten fragmentos de código en SARIF y redactan tokens, JWTs, credenciales en URLs, claves privadas y rutas locales de usuario.
2. **Contención Estricta de Rutas (`SEC-PATH-01`):** Cada archivo recolectado o verificado se valida contra la raíz del workspace, rechazando traversal (`..`), bytes NUL y enlaces simbólicos que apunten fuera de la raíz.
3. **Parseo JSON Estricto:** Todas las entradas JSON rechazan claves duplicadas (`object_pairs_hook`), bloqueando ataques de sobreescritura silenciosa.
4. **Verificación Criptográfica en Tiempo Constante:** Los sellos SHA-256 y HMAC de `pr_verdict_attestation.json` (`QA11X_ATTESTATION_KEY`) y `bundle-manifest.json` (`COMPLIANCE_SIGNING_KEY`) se verifican exclusivamente con `hmac.compare_digest`. Los secretos se propagan solo por nombre de variable de entorno, nunca en `argv`.
5. **Defensa Anti-Inyección CSV:** Las celdas que inicien con `=`, `+`, `-`, `@`, `\t` o `\r` se neutralizan con prefijo `'` en `traceability-matrix.csv`.
6. **Aislamiento Offline Rule Zero (`QA-DOCKER-LOOP-01`, `QA-GIT-GATE-01`):** El wrapper y la suite QA corren en contenedores Docker no-root fijados por `@sha256:` con `--network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`. CI ejecuta exclusivamente pruebas y linters (`permissions: contents: read`, `persist-credentials: false`, Actions fijadas por SHA-40).

## Reporte de Vulnerabilidades

Por favor reporta vulnerabilidades de seguridad de forma privada a **Tecno Consultores** (`soporte@tecnoconsultores.net`) antes de abrir incidencias públicas.
