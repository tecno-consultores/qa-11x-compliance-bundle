# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Command-line interface (`build`, `verify`, `inspect`) for qa-11x-compliance-bundle."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from compliance_bundle import __version__
from compliance_bundle._cosign import CosignVerifyOptions, sign_bundle_artifacts
from compliance_bundle._security import (
    ComplianceBundleError,
    format_json_deterministic,
    load_json_strict,
    normalize_timestamp,
    parse_json_strict,
    resolve_contained_path,
    sha256_file,
    write_text_atomic,
)
from compliance_bundle.archive import create_deterministic_archive
from compliance_bundle.collectors import ATTESTATION_KEY_ENV, collect_all_evidence
from compliance_bundle.control_catalog import (
    DEFAULT_FRAMEWORKS,
    is_default_frameworks,
    parse_frameworks,
)
from compliance_bundle.oscal_builder import build_oscal_assessment_results
from compliance_bundle.provenance import (
    MANIFEST_FILENAME,
    PROVENANCE_FILENAME,
    SIGNING_KEY_ENV,
    BundleFileEntry,
    ManifestContext,
    build_bundle_manifest,
    build_in_toto_statement,
    build_slsa_vsa_statement,
    render_in_toto_jsonl,
    verify_bundle,
)
from compliance_bundle.report import (
    ReportContext,
    compute_overall_verdict,
    render_executive_report,
)
from compliance_bundle.traceability import (
    build_traceability_json,
    build_traceability_rows,
    render_traceability_csv,
)

OSCAL_FILENAME = "oscal-assessment-results.json"
TRACE_JSON_FILENAME = "traceability-matrix.json"
TRACE_CSV_FILENAME = "traceability-matrix.csv"
REPORT_FILENAME = "EXECUTIVE_AUDIT_REPORT.md"


@dataclass(frozen=True)
class BuildOptions:
    """Immutable options for constructing a release evidence bundle."""

    repo: Path
    output: Path
    lang: str = "en"
    timestamp: str | None = None
    archive_path: Path | None = None
    attestation_key: str | None = None
    signing_key: str | None = None
    repo_name: str | None = None
    frameworks: tuple[str, ...] = DEFAULT_FRAMEWORKS
    cosign_key: Path | None = None


def _write_artifact(bundle_dir: Path, name: str, content: str) -> BundleFileEntry:
    target = bundle_dir / name
    write_text_atomic(target, content)
    return BundleFileEntry(
        path=name,
        sha256=sha256_file(target),
        size_bytes=target.stat().st_size,
    )


def build_bundle(options: BuildOptions) -> dict[str, Any]:
    """Build all deterministic compliance bundle artifacts and optional `.tar.gz`."""
    timestamp = normalize_timestamp(options.timestamp)
    evidence = collect_all_evidence(
        options.repo,
        attestation_key=options.attestation_key,
        repo_name=options.repo_name,
        reference_timestamp=timestamp,
    )
    verdict = compute_overall_verdict(evidence)
    rows = build_traceability_rows(evidence)
    oscal_doc = build_oscal_assessment_results(evidence, timestamp, options.frameworks)
    trace_doc = build_traceability_json(evidence, rows, options.frameworks)
    report_md = render_executive_report(
        ReportContext(
            evidence=evidence,
            rows=rows,
            verdict=verdict,
            timestamp=timestamp,
            lang=options.lang,
            frameworks=options.frameworks,
        )
    )
    options.output.mkdir(parents=True, exist_ok=True)
    subjects = (
        _write_artifact(options.output, OSCAL_FILENAME, format_json_deterministic(oscal_doc)),
        _write_artifact(options.output, TRACE_JSON_FILENAME, format_json_deterministic(trace_doc)),
        _write_artifact(
            options.output,
            TRACE_CSV_FILENAME,
            render_traceability_csv(rows, options.frameworks),
        ),
        _write_artifact(options.output, REPORT_FILENAME, report_md),
    )
    statement = build_in_toto_statement(evidence, subjects, timestamp, options.lang)
    vsa_statement = build_slsa_vsa_statement(evidence, subjects, timestamp, verdict)
    prov_entry = _write_artifact(
        options.output, PROVENANCE_FILENAME, render_in_toto_jsonl(statement, vsa_statement)
    )
    manifest = build_bundle_manifest(
        ManifestContext(evidence.repo_name, evidence.commit_sha, timestamp, verdict),
        (*subjects, prov_entry),
        signing_key=options.signing_key,
    )
    manifest_entry = _write_artifact(
        options.output, MANIFEST_FILENAME, format_json_deterministic(manifest)
    )
    if options.cosign_key is not None:
        sign_bundle_artifacts(options.output, options.cosign_key, options.repo)
    return _finalize_build_summary(options, manifest, manifest_entry.sha256, len(subjects) + 2)


def _finalize_build_summary(
    options: BuildOptions,
    manifest: dict[str, Any],
    manifest_file_sha: str,
    file_count: int,
) -> dict[str, Any]:
    archive_sha: str | None = None
    if options.archive_path is not None:
        archive_sha = create_deterministic_archive(options.output, options.archive_path)
    summary: dict[str, Any] = {
        "status": "OK",
        "bundle_dir": str(options.output),
        "repository": manifest["repository"],
        "commit_sha": manifest["commit_sha"],
        "generated_at_utc": manifest["generated_at_utc"],
        "verdict": manifest["verdict"],
        "signed": "hmac_sha256" in manifest,
        "file_count": file_count,
        "manifest_sha256": manifest["manifest_sha256"],
        "manifest_file_sha256": manifest_file_sha,
        "archive_path": str(options.archive_path) if options.archive_path is not None else None,
        "archive_sha256": archive_sha,
    }
    if not is_default_frameworks(options.frameworks):
        summary["frameworks"] = list(options.frameworks)
    if options.cosign_key is not None:
        summary["cosign_signed"] = True
        summary["cosign_sidecars"] = [
            f"{PROVENANCE_FILENAME}.cosign.bundle",
            f"{MANIFEST_FILENAME}.cosign.bundle",
        ]
    return summary


def _load_bundle_dict(bundle_dir: Path, filename: str) -> dict[str, Any]:
    doc = load_json_strict(bundle_dir, filename)
    if not isinstance(doc, dict):
        raise ComplianceBundleError(f"Malformed JSON artifact inside bundle directory: {filename}")
    return doc


def _load_provenance_types(bundle_dir: Path) -> list[str]:
    safe = resolve_contained_path(bundle_dir, PROVENANCE_FILENAME)
    raw = safe.read_text(encoding="utf-8")
    types: list[str] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        doc = parse_json_strict(line, f"{PROVENANCE_FILENAME}:L{idx}")
        if not isinstance(doc, dict):
            raise ComplianceBundleError(f"Malformed JSONL record in {PROVENANCE_FILENAME}:L{idx}")
        types.append(str(doc.get("predicateType", "")))
    return types


def _first_oscal_result(ar: dict[str, Any]) -> dict[str, Any]:
    results = ar.get("results")
    if isinstance(results, list) and results and isinstance(results[0], dict):
        return results[0]
    return {}


def inspect_bundle(bundle_dir: Path) -> dict[str, Any]:
    """Read and summarize an existing compliance bundle directory."""
    if not bundle_dir.is_dir():
        raise ComplianceBundleError(f"Bundle directory not found: {bundle_dir}")
    manifest = _load_bundle_dict(bundle_dir, MANIFEST_FILENAME)
    oscal = _load_bundle_dict(bundle_dir, OSCAL_FILENAME)
    trace = _load_bundle_dict(bundle_dir, TRACE_JSON_FILENAME)
    prov_types = _load_provenance_types(bundle_dir)
    ar = oscal.get("assessment-results", {})
    first_result = _first_oscal_result(ar)
    return {
        "repository": manifest.get("repository", "UNKNOWN"),
        "commit_sha": manifest.get("commit_sha", "UNKNOWN"),
        "generated_at_utc": manifest.get("generated_at_utc", ""),
        "verdict": manifest.get("verdict", "UNKNOWN"),
        "signed": "hmac_sha256" in manifest,
        "oscal_version": ar.get("metadata", {}).get("oscal-version"),
        "findings_count": len(first_result.get("findings", [])),
        "observations_count": len(first_result.get("observations", [])),
        "risks_count": len(first_result.get("risks", [])),
        "back_matter_resources_count": len(ar.get("back-matter", {}).get("resources", [])),
        "requirements_count": trace.get("total_requirements", 0),
        "provenance_type": prov_types[0] if prov_types else "",
        "provenance_types": prov_types,
        "files_count": len(manifest.get("files", [])),
    }


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DEFAULT_JSON_LIMIT = 20


def _strip_ansi_obj(value: Any) -> Any:
    if isinstance(value, str):
        return _ANSI_RE.sub("", value)
    if isinstance(value, dict):
        return dict(zip(value.keys(), map(_strip_ansi_obj, value.values()), strict=True))
    if isinstance(value, (list, tuple)):
        return list(map(_strip_ansi_obj, value))
    return value


def _bound_json_payload(payload: dict[str, Any], *, limit: int, full: bool) -> dict[str, Any]:
    out = dict(payload)
    errs = out.get("errors")
    if not full and limit > 0 and isinstance(errs, list) and len(errs) > limit:
        out["errors"] = errs[:limit]
        out["truncated"] = True
        out["remaining"] = len(errs) - limit
    return out


def _emit_output(
    payload: dict[str, Any],
    as_json: bool,
    *,
    limit: int = DEFAULT_JSON_LIMIT,
    full: bool = False,
) -> None:
    if as_json:
        bounded = _bound_json_payload(payload, limit=limit, full=full)
        cleaned = _strip_ansi_obj(bounded)
        raw = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        sys.stdout.write(_ANSI_RE.sub("", raw) + "\n")
        return
    for key, value in payload.items():
        sys.stdout.write(f"{key}: {value}\n")


def _resolve_archive_path(raw_archive: str | None, output_dir: Path) -> Path | None:
    if raw_archive is None:
        return None
    if raw_archive == "":
        return output_dir.resolve().parent / f"{output_dir.resolve().name}.tar.gz"
    return Path(raw_archive)


def _handle_build(args: argparse.Namespace) -> int:
    output_dir = Path(args.output)
    options = BuildOptions(
        repo=Path(args.repo),
        output=output_dir,
        lang=args.lang,
        timestamp=args.timestamp,
        archive_path=_resolve_archive_path(args.archive, output_dir),
        attestation_key=os.environ.get(ATTESTATION_KEY_ENV) or None,
        signing_key=os.environ.get(SIGNING_KEY_ENV) or None,
        repo_name=args.repo_name,
        frameworks=parse_frameworks(args.frameworks),
        cosign_key=Path(args.cosign_key) if args.cosign_key else None,
    )
    summary = build_bundle(options)
    _emit_output(summary, bool(args.json))
    return 0


def _handle_verify(args: argparse.Namespace) -> int:
    signing_key = os.environ.get(SIGNING_KEY_ENV) or None
    cosign_opts = CosignVerifyOptions(
        pub_key=Path(args.cosign_pub) if args.cosign_pub else None,
        require_cosign=bool(args.require_cosign),
    )
    result = verify_bundle(
        Path(args.bundle),
        signing_key=signing_key,
        require_signature=bool(args.require_signature),
        cosign_options=cosign_opts,
    )
    _emit_output(
        result.to_dict(),
        bool(args.json),
        limit=int(getattr(args, "limit", DEFAULT_JSON_LIMIT)),
        full=bool(getattr(args, "full", False)),
    )
    return 0 if result.valid else 1


def _handle_inspect(args: argparse.Namespace) -> int:
    summary = inspect_bundle(Path(args.bundle))
    _emit_output(summary, bool(args.json))
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compliance-bundle",
        description="Local-first NIST OSCAL 1.1.3 Release Evidence Bundler for QA-11X.",
        epilog=(
            "Examples:\n"
            "  compliance-bundle build --repo . --output ./out --frameworks all --json\n"
            "  compliance-bundle build --repo . --output ./out --cosign-key /keys/cosign.key\n"
            "  compliance-bundle verify --bundle ./out --cosign-pub /keys/cosign.pub --json\n"
            "Exit codes: 0=OK, 1=FAIL/TAMPER, 2=CLI_ERROR"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"qa-11x-compliance-bundle {__version__}"
    )
    sub = parser.add_subparsers(dest="command")

    p_build = sub.add_parser("build", help="Assemble deterministic release evidence bundle")
    p_build.add_argument("--repo", default=".", help="Source QA-11X repository (read-only)")
    p_build.add_argument("--repo-name", default=None, help="Explicit logical repository name")
    p_build.add_argument("--output", required=True, help="Destination bundle directory")
    p_build.add_argument("--lang", choices=("en", "es"), default="en", help="Report language")
    p_build.add_argument("--timestamp", default=None, help="Fixed ISO-8601 UTC timestamp")
    p_build.add_argument(
        "--frameworks",
        default=None,
        help=(
            "Comma-separated compliance frameworks "
            "(default: stig,asvs; supports iso27001,soc2,eu-cra,dora,all)"
        ),
    )
    p_build.add_argument(
        "--cosign-key",
        default=None,
        help="Optional external Cosign private PEM key for detached .cosign.bundle sidecars",
    )
    p_build.add_argument(
        "--archive", nargs="?", const="", default=None, help="Emit deterministic .tar.gz archive"
    )
    p_build.add_argument("--json", action="store_true", help="Emit JSON output")

    p_verify = sub.add_parser("verify", help="Verify cryptographic integrity of a bundle offline")
    p_verify.add_argument("--bundle", required=True, help="Bundle directory or .tar.gz to verify")
    p_verify.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed if COMPLIANCE_SIGNING_KEY or hmac_sha256 is missing",
    )
    p_verify.add_argument(
        "--cosign-pub",
        default=None,
        help="Optional Cosign public PEM key to verify detached .cosign.bundle sidecars offline",
    )
    p_verify.add_argument(
        "--require-cosign",
        action="store_true",
        help="Fail closed unless detached .cosign.bundle sidecars exist and verify",
    )
    p_verify.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_JSON_LIMIT,
        help="Max errors in --json stdout (default: 20; 0=unlimited)",
    )
    p_verify.add_argument(
        "--full", action="store_true", help="Disable --limit truncation in --json stdout"
    )
    p_verify.add_argument("--json", action="store_true", help="Emit compact JSON output")

    p_inspect = sub.add_parser("inspect", help="Display summary metadata of a compliance bundle")
    p_inspect.add_argument("--bundle", required=True, help="Bundle directory to inspect")
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


_HANDLERS = {
    "build": _handle_build,
    "verify": _handle_verify,
    "inspect": _handle_inspect,
}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    handler = _HANDLERS[args.command]
    try:
        return handler(args)
    except ComplianceBundleError as exc:
        if getattr(args, "json", False):
            _emit_output({"status": "ERROR", "error": str(exc)}, as_json=True)
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1
