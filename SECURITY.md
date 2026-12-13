<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Security Policy — `qa-11x-compliance-bundle`

> 📖 Versión en español: [`SECURITY.es.md`](SECURITY.es.md)

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | ✅ Yes |

## Security Architecture & Active Controls (DISA ASD STIG V6R5 / OWASP ASVS 5.0)

1. **Zero Source-Code Packaging & `SEC-06` Redaction:** Collectors read structured QA-11X metadata only, strip SARIF source snippets, and redact tokens, JWTs, URL credentials, private keys, and local home paths.
2. **Strict Path Containment (`SEC-PATH-01`):** Every collected file and verified bundle entry is validated against workspace root containment, rejecting `..` traversal, NUL bytes, and symlinks resolving outside root.
3. **Strict JSON Parsing:** All JSON inputs reject duplicate object keys (`object_pairs_hook`), blocking key-shadowing attacks.
4. **Constant-Time Cryptographic Verification:** `pr_verdict_attestation.json` SHA-256/HMAC (`QA11X_ATTESTATION_KEY`) and `bundle-manifest.json` SHA-256/HMAC (`COMPLIANCE_SIGNING_KEY`) are compared exclusively with `hmac.compare_digest`. Secrets are passed strictly by environment variable name, never in CLI arguments.
5. **Anti-CSV-Injection Hardening:** Cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` are neutralized with a leading `'` in `traceability-matrix.csv`.
6. **Rule Zero Offline Isolation (`QA-DOCKER-LOOP-01`, `QA-GIT-GATE-01`):** Wrapper and QA suites execute inside non-root, digest-pinned Docker containers with `--network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`. CI runs tests and linters exclusively (`permissions: contents: read`, `persist-credentials: false`, SHA-40 pinned actions).

## Reporting a Vulnerability

Please report security vulnerabilities privately to **Tecno Consultores** (`soporte@tecnoconsultores.net`) before filing public issues.
