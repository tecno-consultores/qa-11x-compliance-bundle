#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
#
# Rule Zero host wrapper for qa-11x-compliance-bundle.
# Executes strictly offline (--network none) inside pinned non-root Docker.
# shellcheck enable=check-extra-masked-returns

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(dirname "${SCRIPT_PATH}")"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PY_IMG="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653}"
QA_CPU_LIMIT="${QA_CPU_LIMIT:-2}"
QA_MEM_LIMIT="${QA_MEM_LIMIT:-2g}"
QA_PIDS_LIMIT="${QA_PIDS_LIMIT:-256}"

usage() {
  cat <<'EOF'
Usage: ./scripts/compliance-bundle.sh <command> [options]

Commands:
  build --repo <dir> --output <dir> [--lang en|es] [--timestamp <iso8601>] [--frameworks <csv>] [--archive [path]] [--json]
      Collect QA-11X evidence read-only (--repo :ro) and emit a deterministic
      NIST OSCAL 1.1.3 Release Evidence Bundle offline (--network none).

  verify --bundle <dir|tar.gz> [--require-signature] [--json]
      Verify SHA-256 manifest digests, multi-line in-toto SLSA v1/v1.1 VSA
      provenance, and optional HMAC-SHA256 seal offline (--network none).

  inspect --bundle <dir> [--json]
      Inspect summary metadata of an existing compliance bundle (:ro).

  --version | -V    Show tool version.
  --help    | -h    Show this help message.

Environment variables (never passed via CLI argv):
  QA11X_ATTESTATION_KEY   Optional HMAC key to verify pr_verdict_attestation.json.
  COMPLIANCE_SIGNING_KEY  Optional HMAC key to seal/verify bundle-manifest.json.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

guard_non_root_host() {
  local eff_uid="${COMPLIANCE_BUNDLE_EUID:-${EUID}}"
  local dockerenv="${COMPLIANCE_BUNDLE_DOCKERENV:-/.dockerenv}"
  if [ "${eff_uid}" -eq 0 ] && [ ! -f "${dockerenv}" ]; then
    die "Refusing to execute compliance-bundle.sh as root on host (Rule Zero)."
  fi
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker Engine is required on PATH (Rule Zero)."
}

resolve_abs_dir() {
  local raw="$1"
  [ -d "${raw}" ] || die "Directory not found: ${raw}"
  (cd "${raw}" && pwd)
}

run_python_container() {
  local uid_val gid_val
  uid_val="$(id -u)"
  gid_val="$(id -g)"
  local docker_args=(run --rm --restart=no --init)
  docker_args+=(--network none)
  docker_args+=(--cpus="${QA_CPU_LIMIT}" --memory="${QA_MEM_LIMIT}" --pids-limit="${QA_PIDS_LIMIT}")
  docker_args+=(--read-only --tmpfs "/tmp:rw,nosuid,nodev" --cap-drop=ALL)
  docker_args+=(--security-opt=no-new-privileges:true -u "${uid_val}:${gid_val}")
  docker_args+=(-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/app/src)
  docker_args+=(-v "${REPO_ROOT}:/app:ro" -w /app)
  if [ -n "${QA11X_ATTESTATION_KEY:-}" ]; then
    docker_args+=(-e QA11X_ATTESTATION_KEY)
  fi
  if [ -n "${COMPLIANCE_SIGNING_KEY:-}" ]; then
    docker_args+=(-e COMPLIANCE_SIGNING_KEY)
  fi
  docker "${docker_args[@]}" "$@"
}

cmd_version() {
  run_python_container "${PY_IMG}" python3 -m compliance_bundle --version
}

cmd_build() {
  local repo="."
  local output=""
  local lang="en"
  local timestamp=""
  local frameworks=""
  local archive_enabled=0
  local archive_path=""
  local json_mode=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires a directory path"
        repo="$2"
        shift 2
        ;;
      --output)
        [ "$#" -ge 2 ] || die "--output requires a directory path"
        output="$2"
        shift 2
        ;;
      --lang)
        [ "$#" -ge 2 ] || die "--lang requires en or es"
        lang="$2"
        shift 2
        ;;
      --timestamp)
        [ "$#" -ge 2 ] || die "--timestamp requires an ISO-8601 value"
        timestamp="$2"
        shift 2
        ;;
      --frameworks)
        [ "$#" -ge 2 ] || die "--frameworks requires a comma-separated list"
        frameworks="$2"
        shift 2
        ;;
      --archive)
        archive_enabled=1
        if [ "$#" -ge 2 ] && [[ "$2" != --* ]]; then
          archive_path="$2"
          shift 2
        else
          shift
        fi
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for build: $1"
        ;;
    esac
  done

  [ -n "${output}" ] || die "build requires --output <dir>"
  local abs_repo repo_name abs_output
  abs_repo="$(resolve_abs_dir "${repo}")"
  repo_name="$(basename "${abs_repo}")"
  mkdir -p "${output}"
  abs_output="$(resolve_abs_dir "${output}")"

  local mount_args=(-v "${abs_repo}:/repo:ro" -v "${abs_output}:/out:rw")
  local cli_args=(build --repo /repo --repo-name "${repo_name}" --output /out --lang "${lang}")
  if [ -n "${timestamp}" ]; then
    cli_args+=(--timestamp "${timestamp}")
  fi
  if [ -n "${frameworks}" ]; then
    cli_args+=(--frameworks "${frameworks}")
  fi
  if [ "${archive_enabled}" -eq 1 ]; then
    local target_archive="${archive_path:-${abs_output}.tar.gz}"
    local arch_dir arch_base abs_arch_dir
    arch_dir="$(dirname "${target_archive}")"
    arch_base="$(basename "${target_archive}")"
    mkdir -p "${arch_dir}"
    abs_arch_dir="$(resolve_abs_dir "${arch_dir}")"
    mount_args+=(-v "${abs_arch_dir}:/archive-out:rw")
    cli_args+=(--archive "/archive-out/${arch_base}")
  fi
  if [ "${json_mode}" -eq 1 ]; then
    cli_args+=(--json)
  fi

  run_python_container "${mount_args[@]}" "${PY_IMG}" python3 -m compliance_bundle "${cli_args[@]}"
}

cmd_verify() {
  local bundle=""
  local require_sig=0
  local json_mode=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --bundle)
        [ "$#" -ge 2 ] || die "--bundle requires a directory or archive path"
        bundle="$2"
        shift 2
        ;;
      --require-signature)
        require_sig=1
        shift
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for verify: $1"
        ;;
    esac
  done

  [ -n "${bundle}" ] || die "verify requires --bundle <dir|tar.gz>"
  local mount_spec container_target
  if [ -d "${bundle}" ]; then
    local abs_bundle
    abs_bundle="$(resolve_abs_dir "${bundle}")"
    mount_spec="${abs_bundle}:/bundle:ro"
    container_target="/bundle"
  elif [ -f "${bundle}" ]; then
    local abs_parent file_base
    abs_parent="$(resolve_abs_dir "$(dirname "${bundle}")")"
    file_base="$(basename "${bundle}")"
    mount_spec="${abs_parent}/${file_base}:/bundle.tar.gz:ro"
    container_target="/bundle.tar.gz"
  else
    die "Bundle directory or archive not found: ${bundle}"
  fi

  local cli_args=(verify --bundle "${container_target}")
  if [ "${require_sig}" -eq 1 ]; then
    cli_args+=(--require-signature)
  fi
  if [ "${json_mode}" -eq 1 ]; then
    cli_args+=(--json)
  fi

  run_python_container -v "${mount_spec}" "${PY_IMG}" python3 -m compliance_bundle "${cli_args[@]}"
}

cmd_inspect() {
  local bundle=""
  local json_mode=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --bundle)
        [ "$#" -ge 2 ] || die "--bundle requires a directory path"
        bundle="$2"
        shift 2
        ;;
      --json)
        json_mode=1
        shift
        ;;
      *)
        die "Unknown option for inspect: $1"
        ;;
    esac
  done

  [ -n "${bundle}" ] || die "inspect requires --bundle <dir>"
  local abs_bundle
  abs_bundle="$(resolve_abs_dir "${bundle}")"

  local cli_args=(inspect --bundle /bundle)
  if [ "${json_mode}" -eq 1 ]; then
    cli_args+=(--json)
  fi

  run_python_container -v "${abs_bundle}:/bundle:ro" "${PY_IMG}" python3 -m compliance_bundle "${cli_args[@]}"
}

main() {
  guard_non_root_host
  if [ "$#" -eq 0 ]; then
    usage
    exit 0
  fi
  case "$1" in
    -h | --help | help)
      usage
      exit 0
      ;;
    -V | --version)
      require_docker
      cmd_version
      ;;
    build)
      require_docker
      shift
      cmd_build "$@"
      ;;
    verify)
      require_docker
      shift
      cmd_verify "$@"
      ;;
    inspect)
      require_docker
      shift
      cmd_inspect "$@"
      ;;
    *)
      die "Unknown command: $1 (use --help for usage)"
      ;;
  esac
}

main "$@"
