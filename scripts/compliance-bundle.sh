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

PY_IMG="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
QA_CPU_LIMIT="${QA_CPU_LIMIT:-2}"
QA_MEM_LIMIT="${QA_MEM_LIMIT:-2g}"
QA_PIDS_LIMIT="${QA_PIDS_LIMIT:-256}"

usage() {
  cat <<'EOF'
Usage: ./scripts/compliance-bundle.sh <command> [options]

Commands:
  build --repo <dir> --output <dir> [--lang en|es] [--timestamp <iso8601>] [--frameworks <csv>] [--cosign-key <pem>] [--archive [path]] [--json]
      Collect QA-11X evidence read-only (--repo :ro) and emit a deterministic
      NIST OSCAL 1.1.3 Release Evidence Bundle offline (--network none).

  verify --bundle <dir|tar.gz> [--require-signature] [--cosign-pub <pem>] [--require-cosign] [--json]
      Verify SHA-256 manifest digests, multi-line in-toto SLSA v1/v1.1 VSA
      provenance, optional HMAC-SHA256 seal, and detached Cosign sidecars offline.

  inspect --bundle <dir> [--json]
      Inspect summary metadata of an existing compliance bundle (:ro).

  --version | -V    Show tool version.
  --help    | -h    Show this help message.

Examples:
  ./scripts/compliance-bundle.sh build --repo . --output ./out --frameworks all --json
  ./scripts/compliance-bundle.sh build --repo . --output ./out --cosign-key ~/.keys/cosign.key
  ./scripts/compliance-bundle.sh verify --bundle ./out --cosign-pub ~/.keys/cosign.pub --require-cosign --json

Exit codes:
  0  PASS (valid bundle / metadata inspected)
  1  FAIL (tamper, missing evidence, invalid HMAC/Cosign, or host error)
  2  CLI argument validation error

Environment variables (never passed via CLI argv):
  QA11X_ATTESTATION_KEY   Optional HMAC key to verify pr_verdict_attestation.json.
  COMPLIANCE_SIGNING_KEY  Optional HMAC key to seal/verify bundle-manifest.json.
  COSIGN_PASSWORD         Optional passphrase for encrypted Cosign private key.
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
  local resolved
  resolved="$(cd "${raw}" && pwd -P)"
  [[ "${resolved}" != *:* ]] || die "Colon in path is not supported by Docker bind mounts: ${raw}"
  printf '%s\n' "${resolved}"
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
  if [ -n "${COSIGN_PASSWORD+x}" ]; then
    docker_args+=(-e COSIGN_PASSWORD)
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
  local cosign_key=""
  local archive_enabled=0
  local archive_path=""
  local json_mode=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h | --help)
        usage
        return 0
        ;;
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
      --cosign-key)
        [ "$#" -ge 2 ] || die "--cosign-key requires a PEM key file path"
        cosign_key="$2"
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
  if [ -n "${cosign_key}" ]; then
    [ ! -L "${cosign_key}" ] || die "Symlink rejected for --cosign-key (SEC-PATH-01): ${cosign_key}"
    [ -f "${cosign_key}" ] || die "Cosign private key file not found: ${cosign_key}"
    local abs_key
    abs_key="$(readlink -f "${cosign_key}")"
    case "${abs_key}" in
      "${abs_repo}/"*) die "[QA-COSIGN-KEY-IN-REPO] Private key must reside outside --repo: ${cosign_key}" ;;
    esac
    mount_args+=(-v "${abs_key}:/keys/cosign.key:ro")
    cli_args+=(--cosign-key /keys/cosign.key)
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
  local cosign_pub=""
  local require_cosign=0
  local json_mode=0
  local json_extra=()

  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h | --help)
        usage
        return 0
        ;;
      --bundle)
        [ "$#" -ge 2 ] || die "--bundle requires a directory or archive path"
        bundle="$2"
        shift 2
        ;;
      --require-signature)
        require_sig=1
        shift
        ;;
      --cosign-pub)
        [ "$#" -ge 2 ] || die "--cosign-pub requires a public PEM key file path"
        cosign_pub="$2"
        shift 2
        ;;
      --require-cosign)
        require_cosign=1
        shift
        ;;
      --json)
        json_mode=1
        shift
        ;;
      --limit)
        [ "$#" -ge 2 ] || die "--limit requires an integer value"
        json_extra+=(--limit "$2")
        shift 2
        ;;
      --full)
        json_extra+=(--full)
        shift
        ;;
      *)
        die "Unknown option for verify: $1"
        ;;
    esac
  done

  [ -n "${bundle}" ] || die "verify requires --bundle <dir|tar.gz>"
  [ ! -L "${bundle}" ] || die "Symlink rejected for --bundle (SEC-PATH-01): ${bundle}"
  local mount_args=()
  local container_target
  if [ -d "${bundle}" ]; then
    local abs_bundle
    abs_bundle="$(resolve_abs_dir "${bundle}")"
    mount_args+=(-v "${abs_bundle}:/bundle:ro")
    container_target="/bundle"
  elif [ -f "${bundle}" ]; then
    local abs_parent file_base
    abs_parent="$(resolve_abs_dir "$(dirname "${bundle}")")"
    file_base="$(basename "${bundle}")"
    mount_args+=(-v "${abs_parent}/${file_base}:/bundle.tar.gz:ro")
    container_target="/bundle.tar.gz"
  else
    die "Bundle directory or archive not found: ${bundle}"
  fi

  local cli_args=(verify --bundle "${container_target}")
  if [ "${require_sig}" -eq 1 ]; then
    cli_args+=(--require-signature)
  fi
  if [ -n "${cosign_pub}" ]; then
    [ ! -L "${cosign_pub}" ] || die "Symlink rejected for --cosign-pub (SEC-PATH-01): ${cosign_pub}"
    [ -f "${cosign_pub}" ] || die "Cosign public key file not found: ${cosign_pub}"
    local abs_pub
    abs_pub="$(readlink -f "${cosign_pub}")"
    mount_args+=(-v "${abs_pub}:/keys/cosign.pub:ro")
    cli_args+=(--cosign-pub /keys/cosign.pub)
  fi
  if [ "${require_cosign}" -eq 1 ]; then
    cli_args+=(--require-cosign)
  fi
  if [ "${json_mode}" -eq 1 ]; then
    cli_args+=(--json)
  fi

  run_python_container "${mount_args[@]}" "${PY_IMG}" python3 -m compliance_bundle "${cli_args[@]}"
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
