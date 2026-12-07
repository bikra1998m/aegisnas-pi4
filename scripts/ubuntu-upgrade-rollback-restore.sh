#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ADMIN_BIN="${AEGIS_ADMIN_BIN:-/opt/aegisnas/bin/aegis-admin}"
CONFIG_PATH="/etc/aegisnas/config.yaml"
PACKAGE_PATH=""
OUTPUT_DIR=""
APPLY_RESTORE=0
FORCE_OFFLINE=0
CONFIRMATION_TEXT=""
EXPECTED_CONFIRMATION="APPLY OFFLINE ROLLBACK"

usage() {
  cat <<EOF
Usage:
  sudo bash scripts/ubuntu-upgrade-rollback-restore.sh --package PACKAGE.zip [options]

Options:
  --output-dir DIR     Workspace for inspection, extraction, and live backups.
  --apply              Rejected: raw package activation is disabled.
  --force-offline      Rejected: there is no raw restore override.
  --confirm TEXT       Required with --apply. Must equal: ${EXPECTED_CONFIRMATION}
  --config PATH        Appliance config path. Default: ${CONFIG_PATH}
  --admin-bin PATH     aegis-admin binary path. Default: ${ADMIN_BIN}
  --help               Show this help text.

This helper only inspects and extracts a raw ZIP into a new private workspace.
Use restore-sealed-upgrade-rollback-package with an independently approved
recovery record after stopping every database client for authenticated restore.
EOF
}

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    fail "run this script with sudo or as root"
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --package)
        PACKAGE_PATH="${2:-}"
        shift 2
        ;;
      --output-dir)
        OUTPUT_DIR="${2:-}"
        shift 2
        ;;
      --apply)
        APPLY_RESTORE=1
        shift
        ;;
      --force-offline)
        FORCE_OFFLINE=1
        shift
        ;;
      --confirm)
        CONFIRMATION_TEXT="${2:-}"
        shift 2
        ;;
      --config)
        CONFIG_PATH="${2:-}"
        shift 2
        ;;
      --admin-bin)
        ADMIN_BIN="${2:-}"
        shift 2
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        fail "unknown option: $1"
        ;;
    esac
  done

  if [[ "${APPLY_RESTORE}" -eq 1 || "${FORCE_OFFLINE}" -eq 1 ]]; then
    fail "raw rollback activation is disabled; use authenticated offline recovery"
  fi

  [[ -n "${PACKAGE_PATH}" ]] || fail "--package is required"
  [[ -f "${PACKAGE_PATH}" ]] || fail "rollback package not found: ${PACKAGE_PATH}"

  if [[ -z "${OUTPUT_DIR}" ]]; then
    OUTPUT_DIR="/var/tmp/aegisnas-upgrade-rollback/$(date '+%Y%m%d-%H%M%S')"
  fi
  [[ ! -e "${OUTPUT_DIR}" && ! -L "${OUTPUT_DIR}" ]] || fail "output workspace must be new"
  mkdir -p -m 700 "${OUTPUT_DIR}"

  if [[ "${APPLY_RESTORE}" -eq 1 && "${CONFIRMATION_TEXT}" != "${EXPECTED_CONFIRMATION}" ]]; then
    fail "--confirm must exactly equal: ${EXPECTED_CONFIRMATION}"
  fi
}

capture_current_state() {
  "${ADMIN_BIN}" upgrade-readiness --config "${CONFIG_PATH}" --json >"${OUTPUT_DIR}/current-readiness.json"
}

inspect_package() {
  "${ADMIN_BIN}" inspect-upgrade-rollback-package --config "${CONFIG_PATH}" --input "${PACKAGE_PATH}" >"${OUTPUT_DIR}/inspection.json"
}

extract_package() {
  "${ADMIN_BIN}" extract-upgrade-rollback-package --input "${PACKAGE_PATH}" --output-dir "${OUTPUT_DIR}/extracted" >"${OUTPUT_DIR}/extraction.json"
}

write_plan() {
  cat >"${OUTPUT_DIR}/next-steps.txt" <<EOF
Rollback package inspection complete.

Workspace:
  ${OUTPUT_DIR}

Files:
  inspection.json
  current-readiness.json
  extraction.json
  extracted/

Next steps:
  1. Review inspection.json for warnings and compatibility status.
  2. Review extracted/config/system-settings.json and extracted/config/config.yaml.
  3. Select an authenticated snapshot and its trusted recovery record.
  4. Stop every database client, then use restore-sealed-upgrade-rollback-package.
     This raw ZIP workspace is for review only; it does not authorize activation.
EOF
}

main() {
  require_root
  parse_args "$@"
  require_cmd "${ADMIN_BIN}"
  require_cmd jq

  log "Capturing current readiness"
  capture_current_state
  log "Inspecting rollback package"
  inspect_package
  log "Extracting rollback package"
  extract_package
  write_plan

  log "Offline rollback workspace prepared. Review ${OUTPUT_DIR}/next-steps.txt"
}

main "$@"
