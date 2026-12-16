# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Deterministic QA-11X mappings for STIG, ASVS, ISO 27001, SOC 2, EU CRA, and DORA."""

from __future__ import annotations

from dataclasses import dataclass

from compliance_bundle._security import ComplianceBundleError

DEFAULT_FRAMEWORKS: tuple[str, ...] = ("stig", "asvs")
EXTENDED_FRAMEWORKS: tuple[str, ...] = ("iso27001", "soc2", "eu-cra", "dora")
ALL_FRAMEWORKS: tuple[str, ...] = ("stig", "asvs", "iso27001", "soc2", "eu-cra", "dora")
VALID_FRAMEWORKS: frozenset[str] = frozenset(ALL_FRAMEWORKS)

FRAMEWORK_PROP_NAMES: dict[str, str] = {
    "stig": "stig-v6r5",
    "asvs": "owasp-asvs-5.0",
    "iso27001": "iso27001-control",
    "soc2": "soc2-control",
    "eu-cra": "eu-cra-control",
    "dora": "dora-control",
}

FRAMEWORK_LABELS: dict[str, str] = {
    "stig": "DISA STIG V6R5",
    "asvs": "OWASP ASVS 5.0",
    "iso27001": "ISO/IEC 27001:2022",
    "soc2": "AICPA SOC 2 TSC",
    "eu-cra": "EU CRA",
    "dora": "EU DORA",
}

_CrosswalkTuple = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]

_PROFILE_ACCESS: _CrosswalkTuple = (
    ("ISO27001:A.8.3", "ISO27001:A.8.5"),
    ("SOC2:CC6.1", "SOC2:CC6.3"),
    ("EU-CRA:Annex-I.1",),
    ("DORA:Art.9",),
)
_PROFILE_APPSEC: _CrosswalkTuple = (
    ("ISO27001:A.8.25", "ISO27001:A.8.28"),
    ("SOC2:CC8.1", "SOC2:CC6.1"),
    ("EU-CRA:Annex-I.1",),
    ("DORA:Art.9",),
)
_PROFILE_CRYPTO: _CrosswalkTuple = (
    ("ISO27001:A.8.24",),
    ("SOC2:CC6.1", "SOC2:CC6.7"),
    ("EU-CRA:Annex-I.1",),
    ("DORA:Art.9",),
)
_PROFILE_AUDIT: _CrosswalkTuple = (
    ("ISO27001:A.8.15", "ISO27001:A.8.16"),
    ("SOC2:CC7.2", "SOC2:CC7.3"),
    ("EU-CRA:Annex-I.1", "EU-CRA:Art.13"),
    ("DORA:Art.10",),
)
_PROFILE_SUPPLY_CHAIN: _CrosswalkTuple = (
    ("ISO27001:A.8.8", "ISO27001:A.5.21"),
    ("SOC2:CC7.1", "SOC2:CC9.2"),
    ("EU-CRA:Annex-I.2", "EU-CRA:Art.14"),
    ("DORA:Art.28", "DORA:Art.9"),
)
_PROFILE_HARDENING: _CrosswalkTuple = (
    ("ISO27001:A.8.9", "ISO27001:A.8.28"),
    ("SOC2:CC6.6", "SOC2:CC7.1"),
    ("EU-CRA:Annex-I.1",),
    ("DORA:Art.9", "DORA:Art.11"),
)
_PROFILE_GOVERNANCE: _CrosswalkTuple = (
    ("ISO27001:A.8.25", "ISO27001:A.8.29"),
    ("SOC2:CC8.1",),
    ("EU-CRA:Art.13", "EU-CRA:Annex-I.1"),
    ("DORA:Art.24", "DORA:Art.25"),
)

_RULE_PROFILES: dict[str, _CrosswalkTuple] = {
    "SEC-02": _PROFILE_ACCESS,
    "SEC-07": _PROFILE_HARDENING,
    "SEC-08": _PROFILE_HARDENING,
    "SEC-09": _PROFILE_SUPPLY_CHAIN,
    "SEC-10": _PROFILE_CRYPTO,
    "SEC-11": _PROFILE_AUDIT,
    "SEC-12": _PROFILE_ACCESS,
    "SEC-13": _PROFILE_ACCESS,
    "SEC-14": _PROFILE_AUDIT,
    "SEC-15": _PROFILE_CRYPTO,
    "SEC-16": _PROFILE_ACCESS,
    "SEC-RSC-01": _PROFILE_ACCESS,
    "SEC-MOB-01": _PROFILE_CRYPTO,
    "SEC-WS-PUBSUB-01": _PROFILE_ACCESS,
    "SEC-PATH-01": _PROFILE_ACCESS,
    "QA-PG17-RLS": _PROFILE_ACCESS,
    "QA-DOCKER-LOCK-01": _PROFILE_SUPPLY_CHAIN,
    "QA-PLAYWRIGHT-PIN-01": _PROFILE_SUPPLY_CHAIN,
    "QA-VAULT-FIPS-SSRF": _PROFILE_CRYPTO,
    "QA-HEALTH-01": _PROFILE_AUDIT,
    "QA-SMOKE-01": _PROFILE_HARDENING,
    "QA-SSR-HYDRATION-01": _PROFILE_HARDENING,
    "QA-KARATE-IDEMP": _PROFILE_HARDENING,
    "QA-PROMPT-GUARD": _PROFILE_APPSEC,
}

_CATEGORY_PROFILES: dict[str, _CrosswalkTuple] = {
    "ci-supply-chain": _PROFILE_SUPPLY_CHAIN,
    "vulnerability-management": _PROFILE_SUPPLY_CHAIN,
    "application-security": _PROFILE_APPSEC,
    "frontend-security": _PROFILE_HARDENING,
    "architecture-governance": _PROFILE_GOVERNANCE,
    "prototype-hardening": _PROFILE_APPSEC,
    "test-governance": _PROFILE_GOVERNANCE,
    "devsecops-governance": _PROFILE_GOVERNANCE,
    "general-governance": _PROFILE_GOVERNANCE,
}


def _split_framework_tokens(raw: str) -> set[str]:
    tokens = [part.strip().lower() for part in raw.split(",")]
    if not tokens or "" in tokens:
        raise ComplianceBundleError("Invalid --frameworks value: empty framework token.")
    return set(tokens)


def _validate_framework_tokens(selected: set[str]) -> None:
    unknown = sorted(selected - VALID_FRAMEWORKS - {"all"})
    if unknown:
        supported = ", ".join((*ALL_FRAMEWORKS, "all"))
        raise ComplianceBundleError(
            f"Unsupported compliance framework(s): {', '.join(unknown)}. Supported: {supported}."
        )


def parse_frameworks(raw: str | None) -> tuple[str, ...]:
    """Parse and validate `--frameworks` CSV into deterministic canonical order."""
    if raw is None:
        return DEFAULT_FRAMEWORKS
    selected = _split_framework_tokens(raw)
    _validate_framework_tokens(selected)
    if "all" in selected:
        return ALL_FRAMEWORKS
    return tuple(fw for fw in ALL_FRAMEWORKS if fw in selected)


def is_default_frameworks(frameworks: tuple[str, ...]) -> bool:
    """Return True when frameworks match the bit-for-bit v1.0.0 default (`stig,asvs`)."""
    return frameworks == DEFAULT_FRAMEWORKS


def _resolve_extended_ids(rule_id: str, category: str) -> _CrosswalkTuple:
    if rule_id in _RULE_PROFILES:
        return _RULE_PROFILES[rule_id]
    return _CATEGORY_PROFILES.get(category, _PROFILE_GOVERNANCE)


@dataclass(frozen=True)
class ControlMapping:
    """Immutable compliance mapping entry for a QA-11X rule identifier."""

    rule_id: str
    title: str
    stig_ids: tuple[str, ...]
    asvs_ids: tuple[str, ...]
    category: str
    default_severity: str
    iso27001_ids: tuple[str, ...] = ()
    soc2_ids: tuple[str, ...] = ()
    eu_cra_ids: tuple[str, ...] = ()
    dora_ids: tuple[str, ...] = ()

    def ids_for_framework(self, framework: str) -> tuple[str, ...]:
        """Return canonical control IDs mapped to the requested framework key."""
        table: dict[str, tuple[str, ...]] = {
            "stig": self.stig_ids,
            "asvs": self.asvs_ids,
            "iso27001": self.iso27001_ids,
            "soc2": self.soc2_ids,
            "eu-cra": self.eu_cra_ids,
            "dora": self.dora_ids,
        }
        return table.get(framework, ())


def _entry(
    rule_id: str,
    title: str,
    stigs: tuple[str, ...],
    asvs: tuple[str, ...],
) -> ControlMapping:
    category = _infer_category(rule_id)
    iso_ids, soc2_ids, cra_ids, dora_ids = _resolve_extended_ids(rule_id, category)
    return ControlMapping(
        rule_id=rule_id,
        title=title,
        stig_ids=stigs,
        asvs_ids=asvs,
        category=category,
        default_severity=_infer_default_severity(rule_id),
        iso27001_ids=iso_ids,
        soc2_ids=soc2_ids,
        eu_cra_ids=cra_ids,
        dora_ids=dora_ids,
    )


def _infer_category(rule_id: str) -> str:
    if rule_id.startswith("SEC-CI-"):
        return "ci-supply-chain"
    if rule_id.startswith("SEC-"):
        return "application-security"
    if rule_id.startswith("UI-"):
        return "frontend-security"
    return "devsecops-governance"


def _infer_default_severity(rule_id: str) -> str:
    critical_ids = frozenset(
        {
            "SEC-03",
            "SEC-04",
            "SEC-10",
            "SEC-17",
            "SEC-CI-INJECT-01",
            "SEC-CI-PR-TARGET-01",
            "SEC-PATH-01",
        }
    )
    if rule_id in critical_ids:
        return "CRITICAL"
    medium_ids = frozenset(
        {
            "SEC-05",
            "SEC-08",
            "SEC-09",
            "SEC-11",
            "SEC-CI-ARTIPACKED-01",
            "SEC-RSC-01",
            "QA-IGNORE-EXPIRED",
            "QA-IGNORE-NO-TRIGGER",
            "UI-11X-01",
            "UI-11X-02",
            "UI-11X-03",
        }
    )
    if rule_id in medium_ids:
        return "MEDIUM"
    return "HIGH"


_CATALOG_ITEMS: tuple[ControlMapping, ...] = (
    _entry("SEC-01", "Mass Assignment Prevention", ("APSC-DV-002520",), ("ASVS-5.0-V2.2.1",)),
    _entry(
        "SEC-02",
        "Anti-CSWSH WebSocket Origin Validation",
        ("APSC-DV-000460", "APSC-DV-002560"),
        ("ASVS-5.0-V12.3.1",),
    ),
    _entry(
        "SEC-03",
        "Command Injection & Unsafe Deserialization Defense",
        ("APSC-DV-002510",),
        ("ASVS-5.0-V1.2.5",),
    ),
    _entry(
        "SEC-04",
        "Anti-XXE & XML Parser Hardening",
        ("APSC-DV-002390", "APSC-DV-002550"),
        ("ASVS-5.0-V1.2.8",),
    ),
    _entry(
        "SEC-05",
        "Unicode NFKC & Control-Character Sanitization",
        ("APSC-DV-002520",),
        ("ASVS-5.0-V2.1.1",),
    ),
    _entry(
        "SEC-06",
        "XSS, Prototype Pollution & Secret Redaction",
        ("APSC-DV-002530",),
        ("ASVS-5.0-V1.2.4",),
    ),
    _entry(
        "SEC-07",
        "Production Surface & Slowloris Hardening",
        ("APSC-DV-002430",),
        ("ASVS-5.0-V13.4.1",),
    ),
    _entry(
        "SEC-08",
        "OWASP Secure Headers & Fail-Secure Edge",
        ("APSC-DV-002310", "APSC-DV-002770"),
        ("ASVS-5.0-V3.4.1",),
    ),
    _entry(
        "SEC-09",
        "Supply-Chain Package & Lockfile Hardening",
        ("APSC-DV-001430",),
        ("ASVS-5.0-V15.1.2",),
    ),
    _entry(
        "SEC-10",
        "Hardcoded Secrets & Credential Leakage Prevention",
        ("APSC-DV-000650", "V-222444"),
        ("ASVS-5.0-V13.3.1",),
    ),
    _entry(
        "SEC-11",
        "Audit Log Semantic Integrity & Human Identities",
        ("APSC-DV-001350",),
        ("ASVS-5.0-V16.2.1",),
    ),
    _entry(
        "SEC-12",
        "Service-Layer RBAC & MCP Approval Gate",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V8.2.1",),
    ),
    _entry(
        "SEC-13",
        "Multi-Transaction RLS Session Persistence",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V8.4.1",),
    ),
    _entry(
        "SEC-14",
        "WORM HMAC-SHA256 Audit Hash-Chain",
        ("APSC-DV-001350", "APSC-DV-000650"),
        ("ASVS-5.0-V16.4.1",),
    ),
    _entry(
        "SEC-15",
        "Ephemeral Production Secrets & Environment Parity",
        ("APSC-DV-002010",),
        ("ASVS-5.0-V13.3.2",),
    ),
    _entry(
        "SEC-16",
        "Multi-Step Pre-Auth Challenge Continuity",
        ("APSC-DV-000530",),
        ("ASVS-5.0-V6.3.3",),
    ),
    _entry(
        "SEC-17",
        "Unicode BiDi/Tag Smuggling & MCP Anti-Poisoning",
        ("APSC-DV-002520",),
        ("ASVS-5.0-V1.1.1",),
    ),
    _entry(
        "SEC-CI-ACTION-REF",
        "GitHub Actions Full SHA-40 Pinning",
        ("V-222513", "APSC-DV-001430"),
        ("ASVS-5.0-V15.1.3",),
    ),
    _entry(
        "SEC-CI-INJECT-01",
        "CI Expression Injection Defense",
        ("APSC-DV-002510",),
        ("ASVS-5.0-V1.2.5",),
    ),
    _entry(
        "SEC-CI-PR-TARGET-01",
        "Untrusted pull_request_target Checkout Guard",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V15.1.3",),
    ),
    _entry(
        "SEC-CI-ARTIPACKED-01",
        "CI Checkout persist-credentials Hygiene",
        ("APSC-DV-000650",),
        ("ASVS-5.0-V13.3.1",),
    ),
    _entry(
        "SEC-RSC-01",
        "React Server Actions Schema & DAL Authorization",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V8.2.2",),
    ),
    _entry(
        "SEC-MOB-01",
        "Mobile Transport, WebView & Secure Storage (MASVS v2.1)",
        ("APSC-DV-002010",),
        ("ASVS-5.0-V12.1.1", "MASVS-v2.1-NETWORK-1"),
    ),
    _entry(
        "SEC-WS-PUBSUB-01",
        "Multi-Tenant WebSocket Pub/Sub Isolation",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V8.4.1",),
    ),
    _entry(
        "SEC-PATH-01",
        "Strict Workspace Path Containment & Symlink Guard",
        ("APSC-DV-002485",),
        ("ASVS-5.0-V5.3.2",),
    ),
    _entry(
        "QA-PG17-RLS",
        "PostgreSQL 17 Forced RLS & security_invoker Views",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V8.4.1",),
    ),
    _entry(
        "QA-DOCKER-LOOP-01",
        "Ephemeral Container CrashLoop & Resource Containment",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V13.1.1",),
    ),
    _entry(
        "QA-DOCKER-TTY-01",
        "Non-Interactive CI Compose & Read-Only Container Contract",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V13.1.1",),
    ),
    _entry(
        "QA-DOCKER-LOCK-01",
        "Lockfile-Pinned Container Builds & Image Smoke Parity",
        ("APSC-DV-001430",),
        ("ASVS-5.0-V15.1.2",),
    ),
    _entry(
        "QA-GIT-MODE-01",
        "Executable Script Bit Parity (100755)",
        ("APSC-DV-002960",),
        ("ASVS-5.0-V15.2.1",),
    ),
    _entry(
        "QA-GIT-GATE-01",
        "Human-Confirmed Local-First Release Gate",
        ("APSC-DV-000460",),
        ("ASVS-5.0-V15.1.1",),
    ),
    _entry(
        "QA-RULE-ZERO",
        "Rule Zero Non-Root Ephemeral Docker Execution",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V13.1.1",),
    ),
    _entry(
        "QA-PROMPT-GUARD",
        "Prompt Injection, NFKC & PII Redaction Guard",
        ("APSC-DV-002520",),
        ("ASVS-5.0-V1.2.1",),
    ),
    _entry(
        "QA-VAULT-FIPS-SSRF",
        "FIPS 140-3 AES-256-GCM Vault & Anti-SSRF Guard",
        ("APSC-DV-002010", "APSC-DV-002520"),
        ("ASVS-5.0-V11.3.1",),
    ),
    _entry(
        "QA-HEALTH-01",
        "Unmocked Container Healthcheck & Supervisor Contract",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V16.1.1",),
    ),
    _entry(
        "QA-CLI-TTY-01",
        "Dual CLI/MCP Interactive TTY Anti-Hang Guard",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V13.1.1",),
    ),
    _entry(
        "QA-CI-ESCAPE-01",
        "GitHub Actions Shell Expansion Safety",
        ("APSC-DV-002510",),
        ("ASVS-5.0-V1.2.5",),
    ),
    _entry(
        "QA-MAKE-CURDIR-01",
        "Sub-Makefile CURDIR Volume Boundary Guard",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V15.2.1",),
    ),
    _entry(
        "QA-COV-01",
        "Non-Root Coverage & Test Suite Parity",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.1.1",),
    ),
    _entry(
        "QA-MYPY-01",
        "Strict Static Type Checking Chain",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.2.1",),
    ),
    _entry(
        "QA-SMOKE-01",
        "Post-Import Production Settings Synchronization",
        ("APSC-DV-002430",),
        ("ASVS-5.0-V13.4.1",),
    ),
    _entry(
        "QA-CONTRACT-SDK-01",
        "Real-Runtime Protocol SDK Transport Contract",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.2.1",),
    ),
    _entry(
        "QA-PLAYWRIGHT-PIN-01",
        "Pinned E2E Browser Image Version Parity",
        ("APSC-DV-001430",),
        ("ASVS-5.0-V15.1.2",),
    ),
    _entry(
        "QA-SSR-HYDRATION-01",
        "SSR Dual-ColorScheme Hydration Integrity",
        ("APSC-DV-002530",),
        ("ASVS-5.0-V3.2.1",),
    ),
    _entry(
        "QA-STRYKER-CFG-01",
        "Incremental Mutation Container Stability Contract",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.2.1",),
    ),
    _entry(
        "QA-KARATE-IDEMP",
        "Dynamic Idempotency-Key Enforcement",
        ("APSC-DV-002560",),
        ("ASVS-5.0-V4.2.1",),
    ),
    _entry(
        "QA-IGNORE-EXPIRED",
        "Expired Security Suppression Governance",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.1.1",),
    ),
    _entry(
        "QA-IGNORE-NO-TRIGGER",
        "Untracked Security Suppression Governance",
        ("APSC-DV-003230",),
        ("ASVS-5.0-V15.1.1",),
    ),
    _entry(
        "UI-11X-01",
        "WCAG Viewport & Fixed-Footer Geometry Guard",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V3.4.1",),
    ),
    _entry(
        "UI-11X-02",
        "Dual Auto/Manual Refresh & Semantic Audit Badges",
        ("APSC-DV-001350",),
        ("ASVS-5.0-V16.2.1",),
    ),
    _entry(
        "UI-11X-03",
        "PWA Manifest & Edge Security Headers",
        ("APSC-DV-002310",),
        ("ASVS-5.0-V3.4.1",),
    ),
)

CONTROL_CATALOG: dict[str, ControlMapping] = {item.rule_id: item for item in _CATALOG_ITEMS}

_PREFIX_FALLBACKS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], str], ...] = (
    ("SEC-CI-", ("V-222513", "APSC-DV-001430"), ("ASVS-5.0-V15.1.3",), "ci-supply-chain"),
    ("CALM-", ("APSC-DV-003230",), ("ASVS-5.0-V15.1.1",), "architecture-governance"),
    ("VIBE-", ("APSC-DV-002520",), ("ASVS-5.0-V15.2.1",), "prototype-hardening"),
    ("PYRAMID-", ("APSC-DV-003230",), ("ASVS-5.0-V15.1.1",), "test-governance"),
    ("CVE-", ("APSC-DV-001430",), ("ASVS-5.0-V15.1.2",), "vulnerability-management"),
)


def _lookup_prefix_fallback(normalized: str) -> ControlMapping | None:
    for prefix, stigs, asvs, category in _PREFIX_FALLBACKS:
        if normalized.startswith(prefix):
            iso_ids, soc2_ids, cra_ids, dora_ids = _resolve_extended_ids(normalized, category)
            return ControlMapping(
                rule_id=normalized,
                title=f"Mapped External Control ({normalized})",
                stig_ids=stigs,
                asvs_ids=asvs,
                category=category,
                default_severity="MEDIUM",
                iso27001_ids=iso_ids,
                soc2_ids=soc2_ids,
                eu_cra_ids=cra_ids,
                dora_ids=dora_ids,
            )
    return None


def lookup_control(rule_id: str) -> ControlMapping:
    """Resolve a QA-11X rule or scanner finding ID to supported compliance frameworks."""
    normalized = rule_id.strip().upper() or "UNKNOWN"
    if normalized in CONTROL_CATALOG:
        return CONTROL_CATALOG[normalized]
    matched = _lookup_prefix_fallback(normalized)
    if matched is not None:
        return matched
    iso_ids, soc2_ids, cra_ids, dora_ids = _resolve_extended_ids(normalized, "general-governance")
    return ControlMapping(
        rule_id=normalized,
        title=f"Unclassified Control ({normalized})",
        stig_ids=("APSC-DV-003230",),
        asvs_ids=("ASVS-5.0-V15.1.1",),
        category="general-governance",
        default_severity="MEDIUM",
        iso27001_ids=iso_ids,
        soc2_ids=soc2_ids,
        eu_cra_ids=cra_ids,
        dora_ids=dora_ids,
    )


def list_catalog_controls() -> tuple[ControlMapping, ...]:
    """Return all registered controls in deterministic sorted order."""
    return tuple(sorted(_CATALOG_ITEMS, key=lambda item: item.rule_id))
