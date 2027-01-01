#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

setup() {
  export _USER="${_USER:-$(id -un 2>/dev/null || id -u)}"
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'
  REPO_DIR="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  export REPO_DIR
  SCRIPT="${REPO_DIR}/scripts/compliance-bundle.sh"
  export SCRIPT
  MOCK_BIN="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${MOCK_BIN}"
  export MOCK_BIN
}

create_docker_shim() {
  local log_file="${BATS_TEST_TMPDIR}/docker.args.log"
  cat >"${MOCK_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${DOCKER_LOG_FILE}"

# Verify Rule Zero invariants on every docker run invocation
has_net_none=0
has_cap_drop=0
has_no_new_priv=0
has_read_only=0
declare -A mount_map=()
py_cmd=()
in_py=0

args=("$@")
idx=0
while [ "${idx}" -lt "${#args[@]}" ]; do
  tok="${args[${idx}]}"
  if [ "${in_py}" -eq 1 ]; then
    py_cmd+=("${tok}")
    idx=$((idx + 1))
    continue
  fi
  case "${tok}" in
    --network)
      if [ "${args[$((idx + 1))]}" = "none" ]; then has_net_none=1; fi
      idx=$((idx + 2))
      ;;
    --cap-drop=ALL)
      has_cap_drop=1
      idx=$((idx + 1))
      ;;
    --security-opt=no-new-privileges:true)
      has_no_new_priv=1
      idx=$((idx + 1))
      ;;
    --read-only)
      has_read_only=1
      idx=$((idx + 1))
      ;;
    -v)
      spec="${args[$((idx + 1))]}"
      host_p="${spec%%:*}"
      rest="${spec#*:}"
      cont_p="${rest%%:*}"
      mount_map["${cont_p}"]="${host_p}"
      idx=$((idx + 2))
      ;;
    python3)
      in_py=1
      idx=$((idx + 1))
      ;;
    *)
      idx=$((idx + 1))
      ;;
  esac
done

[ "${has_net_none}" -eq 1 ] || { echo "Missing --network none" >&2; exit 91; }
[ "${has_cap_drop}" -eq 1 ] || { echo "Missing --cap-drop=ALL" >&2; exit 92; }
[ "${has_no_new_priv}" -eq 1 ] || { echo "Missing no-new-privileges" >&2; exit 93; }
[ "${has_read_only}" -eq 1 ] || { echo "Missing --read-only" >&2; exit 94; }

mapped=()
for arg in "${py_cmd[@]}"; do
  replaced="${arg}"
  for cont_p in "${!mount_map[@]}"; do
    if [ "${replaced}" = "${cont_p}" ]; then
      replaced="${mount_map[${cont_p}]}"
      break
    elif [[ "${replaced}" == "${cont_p}/"* ]]; then
      replaced="${mount_map[${cont_p}]}/${replaced#${cont_p}/}"
      break
    fi
  done
  mapped+=("${replaced}")
done

PYTHONPATH="${mount_map[/app]}/src" exec /usr/bin/python3 "${mapped[@]}"
EOF
  chmod +x "${MOCK_BIN}/docker"
  export DOCKER_LOG_FILE="${log_file}"
}

@test "REQ-007 QA-GIT-MODE-01: compliance-bundle.sh is executable and resolves readlink -f symlinks" {
  [ -x "${SCRIPT}" ]
  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"

  local sym_dir="${BATS_TEST_TMPDIR}/usr-bin"
  mkdir -p "${sym_dir}"
  ln -s "${SCRIPT}" "${sym_dir}/qa-11x-compliance-bundle"

  run "${sym_dir}/qa-11x-compliance-bundle" --version
  assert_success
  assert_output --partial "qa-11x-compliance-bundle 1.2.3"
}

@test "help and bare invocation exit 0 with usage" {
  run bash "${SCRIPT}" --help
  assert_success
  assert_output --partial "Usage: ./scripts/compliance-bundle.sh"

  run bash "${SCRIPT}"
  assert_success
  assert_output --partial "Usage: ./scripts/compliance-bundle.sh"
}

@test "blocks execution as root on host (Rule Zero)" {
  COMPLIANCE_BUNDLE_EUID=0 COMPLIANCE_BUNDLE_DOCKERENV="${BATS_TEST_TMPDIR}/no-dockerenv" \
    run bash "${SCRIPT}" --help
  assert_failure
  assert_output --partial "Refusing to execute compliance-bundle.sh as root on host"
}

@test "fails cleanly when docker binary is missing, bundle is missing, or unknown command is passed" {
  local no_docker_bin="${BATS_TEST_TMPDIR}/no-docker-bin"
  mkdir -p "${no_docker_bin}"
  ln -s "$(command -v readlink)" "${no_docker_bin}/readlink"
  ln -s "$(command -v dirname)" "${no_docker_bin}/dirname"
  ln -s "$(command -v basename)" "${no_docker_bin}/basename"
  run /usr/bin/env PATH="${no_docker_bin}" /bin/bash "${SCRIPT}" --version
  assert_failure
  assert_output --partial "Docker Engine is required"

  run bash "${SCRIPT}" bogus-cmd
  assert_failure
  assert_output --partial "Unknown command: bogus-cmd"

  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"
  run bash "${SCRIPT}" verify --bundle "${BATS_TEST_TMPDIR}/does-not-exist"
  assert_failure
  assert_output --partial "Bundle directory or archive not found"

  run bash "${SCRIPT}" inspect --bundle "${BATS_TEST_TMPDIR}/does-not-exist"
  assert_failure
  assert_output --partial "Directory not found"
}

@test "validates required and unknown options across build, verify, and inspect" {
  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"

  run bash "${SCRIPT}" build --repo "${BATS_TEST_TMPDIR}"
  assert_failure
  assert_output --partial "build requires --output"

  run bash "${SCRIPT}" build --unknown
  assert_failure
  assert_output --partial "Unknown option for build"

  run bash "${SCRIPT}" verify
  assert_failure
  assert_output --partial "verify requires --bundle"

  run bash "${SCRIPT}" verify --unknown
  assert_failure
  assert_output --partial "Unknown option for verify"

  run bash "${SCRIPT}" inspect
  assert_failure
  assert_output --partial "inspect requires --bundle"

  run bash "${SCRIPT}" inspect --unknown
  assert_failure
  assert_output --partial "Unknown option for inspect"
}

@test "REQ-007 end-to-end build, inspect, directory and tar.gz verify, secret hygiene, and tamper rejection" {
  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"

  run bash "${SCRIPT}" --version
  assert_success
  assert_output --partial "qa-11x-compliance-bundle 1.2.3"

  local sample_repo="${BATS_TEST_TMPDIR}/sample-repo"
  local out_dir="${BATS_TEST_TMPDIR}/bundle-out"
  local arch_file="${BATS_TEST_TMPDIR}/custom.tar.gz"
  mkdir -p "${sample_repo}/architecture"
  cat >"${sample_repo}/architecture/app.calm.json" <<'EOF'
{
  "nodes": [{"unique-id": "svc", "node-type": "service", "name": "Svc"}],
  "relationships": [],
  "controls": {
    "rule-zero": {
      "description": "Rule Zero",
      "nodes": ["svc"],
      "relationships": [],
      "requirements": [{"config": {"control-id": "QA-RULE-ZERO", "name": "Rule Zero"}}]
    }
  }
}
EOF

  QA11X_ATTESTATION_KEY="fake-bats-att-key-0001" \
    COMPLIANCE_SIGNING_KEY="fake-bats-sign-key-0002" \
    run bash "${SCRIPT}" build \
      --repo "${sample_repo}" \
      --output "${out_dir}" \
      --lang es \
      --timestamp "2026-12-13T18:00:00Z" \
      --archive "${arch_file}" \
      --json
  assert_success
  assert_output --partial '"signed":true'
  [ -f "${out_dir}/oscal-assessment-results.json" ]
  [ -f "${out_dir}/bundle-manifest.json" ]
  [ -f "${arch_file}" ]

  # Ensure secrets were passed by env name only, never as values in docker argv
  run grep -F "fake-bats-sign-key-0002" "${DOCKER_LOG_FILE}"
  assert_failure
  run grep -F "fake-bats-att-key-0001" "${DOCKER_LOG_FILE}"
  assert_failure
  run grep -F ":ro" "${DOCKER_LOG_FILE}"
  assert_success

  # Also test default --archive (no explicit path)
  local out_dir_2="${BATS_TEST_TMPDIR}/bundle-out-2"
  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_dir_2}" --archive
  assert_success
  [ -f "${out_dir_2}.tar.gz" ]

  run bash "${SCRIPT}" inspect --bundle "${out_dir}" --json
  assert_success
  assert_output --partial '"oscal_version":"1.1.3"'

  COMPLIANCE_SIGNING_KEY="fake-bats-sign-key-0002" \
    run bash "${SCRIPT}" verify --bundle "${out_dir}" --require-signature --json
  assert_success
  assert_output --partial '"valid":true'

  # Verify .tar.gz archive directly (REQ-004 / REQ-007)
  COMPLIANCE_SIGNING_KEY="fake-bats-sign-key-0002" \
    run bash "${SCRIPT}" verify --bundle "${arch_file}" --require-signature --json
  assert_success
  assert_output --partial '"valid":true'

  # 1-byte tamper must fail verify with exit 1
  printf 'x' >>"${out_dir}/EXECUTIVE_AUDIT_REPORT.md"
  COMPLIANCE_SIGNING_KEY="fake-bats-sign-key-0002" \
    run bash "${SCRIPT}" verify --bundle "${out_dir}" --require-signature --json
  assert_failure
  assert_output --partial '"valid":false'
}

@test "REQ-002 REQ-006 forwards --frameworks and rejects missing/unknown framework values" {
  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"

  local sample_repo="${BATS_TEST_TMPDIR}/fw-repo"
  local out_fw="${BATS_TEST_TMPDIR}/fw-out"
  mkdir -p "${sample_repo}/architecture"
  printf '{"nodes":[],"relationships":[],"controls":{}}\n' >"${sample_repo}/architecture/app.calm.json"

  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_fw}" --frameworks all --json
  assert_success
  assert_output --partial '"frameworks"'
  run grep -F '"compliance-frameworks"' "${out_fw}/oscal-assessment-results.json"
  assert_success

  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${BATS_TEST_TMPDIR}/bad-fw" --frameworks
  assert_failure
  assert_output --partial "--frameworks requires"

  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${BATS_TEST_TMPDIR}/bad-fw2" --frameworks bogus
  assert_failure
  assert_output --partial "Unsupported compliance framework"
}

@test "M49 forwards --cosign-key, --cosign-pub, --require-cosign and blocks in-repo private keys" {
  create_docker_shim
  export PATH="${MOCK_BIN}:${PATH}"

  local sample_repo="${BATS_TEST_TMPDIR}/cs-repo"
  local out_cs="${BATS_TEST_TMPDIR}/cs-out"
  mkdir -p "${sample_repo}/architecture"
  printf '{"nodes":[],"relationships":[],"controls":{}}\n' >"${sample_repo}/architecture/app.calm.json"

  # Reject key inside --repo on host before launching container
  local leaked_key="${sample_repo}/leaked.key"
  printf 'KEY\n' >"${leaked_key}"
  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_cs}" --cosign-key "${leaked_key}"
  assert_failure
  assert_output --partial "QA-COSIGN-KEY-IN-REPO"

  # Reject missing key / pub files
  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_cs}" --cosign-key "${BATS_TEST_TMPDIR}/nope.key"
  assert_failure
  assert_output --partial "Cosign private key file not found"

  run bash "${SCRIPT}" verify --bundle "${sample_repo}" --cosign-pub "${BATS_TEST_TMPDIR}/nope.pub"
  assert_failure
  assert_output --partial "Cosign public key file not found"

  # Verify mount forwarding for external key/pub and COSIGN_PASSWORD env-only pass-through
  local ext_key="${BATS_TEST_TMPDIR}/ext.key"
  local ext_pub="${BATS_TEST_TMPDIR}/ext.pub"
  printf 'KEY\n' >"${ext_key}"
  printf 'PUB\n' >"${ext_pub}"
  COSIGN_PASSWORD="secret-pass-never-argv" \
    run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_cs}" --cosign-key "${ext_key}"
  # Shim runs python3 without cosign binary inside qa-bash; docker args still must mount key :ro and keep password out of argv
  run grep -F ":/keys/cosign.key:ro" "${DOCKER_LOG_FILE}"
  assert_success
  run grep -F "secret-pass-never-argv" "${DOCKER_LOG_FILE}"
  assert_failure

  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_cs}"
  assert_success
  run bash "${SCRIPT}" verify --bundle "${out_cs}" --cosign-pub "${ext_pub}" --require-cosign --json
  assert_failure
  assert_output --partial "QA-COSIGN-MISSING"
  run grep -F ":/keys/cosign.pub:ro" "${DOCKER_LOG_FILE}"
  assert_success

  # Ola 3 hardening: subcommand --help, --limit/--full forwarding, symlink rejections
  run bash "${SCRIPT}" build --help
  assert_success
  assert_output --partial "Usage:"
  run bash "${SCRIPT}" verify --help
  assert_success
  assert_output --partial "Usage:"

  local out_lim="${BATS_TEST_TMPDIR}/lim-out"
  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_lim}" --json
  assert_success
  run bash "${SCRIPT}" verify --bundle "${out_lim}" --json --limit 5 --full
  assert_success

  ln -s "${ext_key}" "${BATS_TEST_TMPDIR}/sym.key"
  run bash "${SCRIPT}" build --repo "${sample_repo}" --output "${out_cs}" --cosign-key "${BATS_TEST_TMPDIR}/sym.key"
  assert_failure
  assert_output --partial "SEC-PATH-01"

  ln -s "${ext_pub}" "${BATS_TEST_TMPDIR}/sym.pub"
  run bash "${SCRIPT}" verify --bundle "${out_lim}" --cosign-pub "${BATS_TEST_TMPDIR}/sym.pub"
  assert_failure
  assert_output --partial "SEC-PATH-01"

  ln -s "${out_lim}" "${BATS_TEST_TMPDIR}/sym-bundle"
  run bash "${SCRIPT}" verify --bundle "${BATS_TEST_TMPDIR}/sym-bundle"
  assert_failure
  assert_output --partial "SEC-PATH-01"
}
