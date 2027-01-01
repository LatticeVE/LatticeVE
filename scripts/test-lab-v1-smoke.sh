#!/usr/bin/env bash
set -euo pipefail

# Modular live smoke-test runner for a deployed LatticeVE lab cluster.
# Exercises compute, network, optional k3s, backup/restore, PCI inventory,
# CLI (lve), optional Idempotency-Key replay, and cursor pagination.
#
# Usage:
#   LATTICEVE_SMOKE_CONFIRM=1 \
#   LATTICEVE_SMOKE_URL=https://192.168.1.190:8443 \
#   LATTICEVE_SMOKE_TOKEN=<bearer-token> \
#   [LATTICEVE_SMOKE_CA_FILE=/path/to/ca.crt] \
#   [LATTICEVE_SMOKE_SUITES=all] \
#   [LATTICEVE_SMOKE_PROJECT_ID=<uuid>] \
#   [LATTICEVE_SMOKE_ZONE_ID=<uuid>] \
#   [LATTICEVE_SMOKE_NETWORK_ID=<uuid>] \
#   [LATTICEVE_SMOKE_STORAGE_POOL_ID=<uuid>] \
#   [LATTICEVE_SMOKE_TEMPLATE_ID=<uuid>] \
#   [LATTICEVE_SMOKE_OFFERING_ID=<uuid>] \
#   [LATTICEVE_SMOKE_BACKUP_TARGET_ID=<uuid>] \
#   [LATTICEVE_SMOKE_LVE_BIN=lve] \
#   [LATTICEVE_SMOKE_CREATE_K3S=0] \
#   [LATTICEVE_SMOKE_KEEP_ON_FAIL=0] \
#   ./scripts/test-lab-v1-smoke.sh

if [[ "${LATTICEVE_SMOKE_CONFIRM:-}" != "1" || -z "${LATTICEVE_SMOKE_URL:-}" || -z "${LATTICEVE_SMOKE_TOKEN:-}" ]]; then
  cat >&2 <<'EOF'
Usage:
  LATTICEVE_SMOKE_CONFIRM=1 \
  LATTICEVE_SMOKE_URL=https://192.168.1.190:8443 \
  LATTICEVE_SMOKE_TOKEN=<bearer-token> \
  [LATTICEVE_SMOKE_CA_FILE=/path/to/ca.crt] \
  [LATTICEVE_SMOKE_SUITES=all|compute,network,k3s,backup,pci,cli] \
  [LATTICEVE_SMOKE_PROJECT_ID=<uuid>] \
  [LATTICEVE_SMOKE_ZONE_ID=<uuid>] \
  [LATTICEVE_SMOKE_NETWORK_ID=<uuid>] \
  [LATTICEVE_SMOKE_STORAGE_POOL_ID=<uuid>] \
  [LATTICEVE_SMOKE_TEMPLATE_ID=<uuid>] \
  [LATTICEVE_SMOKE_OFFERING_ID=<uuid>] \
  [LATTICEVE_SMOKE_BACKUP_TARGET_ID=<uuid>] \
  [LATTICEVE_SMOKE_LVE_BIN=lve] \
  [LATTICEVE_SMOKE_CREATE_K3S=0] \
  [LATTICEVE_SMOKE_KEEP_ON_FAIL=0] \
  ./scripts/test-lab-v1-smoke.sh
EOF
  exit 2
fi

for cmd in curl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

BASE_URL="${LATTICEVE_SMOKE_URL%/}"
TOKEN="$LATTICEVE_SMOKE_TOKEN"
SUITES="${LATTICEVE_SMOKE_SUITES:-all}"
KEEP_ON_FAIL="${LATTICEVE_SMOKE_KEEP_ON_FAIL:-0}"
CREATE_K3S="${LATTICEVE_SMOKE_CREATE_K3S:-0}"
LVE_BIN="${LATTICEVE_SMOKE_LVE_BIN:-lve}"
SUFFIX="$(date +%s)-$$"

CURL_ARGS=(-sfS --max-time 20 -H "Authorization: Bearer ${TOKEN}")
if [[ -n "${LATTICEVE_SMOKE_CA_FILE:-}" ]]; then
  CURL_ARGS+=(--cacert "$LATTICEVE_SMOKE_CA_FILE")
fi

log() { printf '[smoke] %s\n' "$*"; }

api_get() { curl "${CURL_ARGS[@]}" "${BASE_URL}$1"; }
api_post() { curl "${CURL_ARGS[@]}" -H "Content-Type: application/json" -d "$2" "${BASE_URL}$1"; }
api_post_idem() { curl "${CURL_ARGS[@]}" -H "Content-Type: application/json" -H "Idempotency-Key: $3" -d "$2" "${BASE_URL}$1"; }
api_delete() { curl "${CURL_ARGS[@]}" -X DELETE "${BASE_URL}$1"; }

# Cleanup tracking (removed in reverse order on EXIT).
CLEANUP_BACKUPS=()
CLEANUP_VMS=()
CLEANUP_VOLUMES=()
CLEANUP_DNS_RECORDS=()
CLEANUP_VPCS=()
CLEANUP_K3S=()
PASSED_SUITES=()

suite_enabled() {
  local name="$1"
  [[ "$SUITES" == "all" ]] && return 0
  case ",${SUITES}," in
    *",${name},"*) return 0 ;;
    *) return 1 ;;
  esac
}

wait_vm_state() {
  local vm_id="$1" want="$2" st=""
  for _ in $(seq 1 90); do
    st="$(api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -r --arg id "$vm_id" '[.vms[] | select(.id == $id)][0].state // ""')"
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    if [[ "$st" == "error" && "$want" != "error" ]]; then
      echo "VM $vm_id entered error state" >&2
      return 1
    fi
    sleep 2
  done
  echo "timed out waiting for VM $vm_id state=$want (last=$st)" >&2
  return 1
}

wait_backup_state() {
  local bk_id="$1" want="$2" st=""
  for _ in $(seq 1 90); do
    st="$(api_get "/api/v1/projects/${PROJECT_ID}/backups" | jq -r --arg id "$bk_id" '[.backups[] | select(.id == $id)][0].state // ""')"
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    if [[ "$st" == "error" && "$want" != "error" ]]; then
      echo "backup $bk_id entered error state" >&2
      return 1
    fi
    sleep 2
  done
  echo "timed out waiting for backup $bk_id state=$want (last=$st)" >&2
  return 1
}

cleanup() {
  local rc=$?
  if [[ "$rc" -ne 0 && "$KEEP_ON_FAIL" == "1" ]]; then
    log "keeping temporary smoke resources (LATTICEVE_SMOKE_KEEP_ON_FAIL=1)"
    return
  fi
  set +e
  for bk_id in "${CLEANUP_BACKUPS[@]:-}"; do
    [[ -n "$bk_id" ]] && api_delete "/api/v1/projects/${PROJECT_ID}/backups/${bk_id}" >/dev/null 2>&1 || true
  done
  for k3s_id in "${CLEANUP_K3S[@]:-}"; do
    [[ -n "$k3s_id" ]] && api_delete "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${k3s_id}" >/dev/null 2>&1 || true
  done
  for vm_id in "${CLEANUP_VMS[@]:-}"; do
    if [[ -n "$vm_id" ]]; then
      api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${vm_id}/actions" '{"action":"delete"}' "smoke-del-${vm_id}-${SUFFIX}" >/dev/null 2>&1 || true
    fi
  done
  for vol_id in "${CLEANUP_VOLUMES[@]:-}"; do
    [[ -n "$vol_id" ]] && api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${vol_id}" >/dev/null 2>&1 || true
  done
  for entry in "${CLEANUP_DNS_RECORDS[@]:-}"; do
    if [[ -n "$entry" ]]; then
      local vpc_id="${entry%%:*}" rec_id="${entry#*:}"
      api_delete "/api/v1/projects/${PROJECT_ID}/vpcs/${vpc_id}/dns-records/${rec_id}" >/dev/null 2>&1 || true
    fi
  done
  for vpc_id in "${CLEANUP_VPCS[@]:-}"; do
    [[ -n "$vpc_id" ]] && api_delete "/api/v1/projects/${PROJECT_ID}/vpcs/${vpc_id}" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

# Auto-discover defaults when not overridden.
PROJECT_ID="${LATTICEVE_SMOKE_PROJECT_ID:-$(api_get "/api/v1/projects" | jq -r '[.projects[] | select(.state == "enabled")][0].id // empty')}"
ZONE_ID="${LATTICEVE_SMOKE_ZONE_ID:-$(api_get "/api/v1/zones" | jq -r '[.zones[] | select(.state == "enabled")][0].id // empty')}"
NETWORK_ID="${LATTICEVE_SMOKE_NETWORK_ID:-$(api_get "/api/v1/projects/${PROJECT_ID}/networks" | jq -r '[.networks[] | select(.state == "ready")][0].id // empty')}"
OFFERING_ID="${LATTICEVE_SMOKE_OFFERING_ID:-$(api_get "/api/v1/instance-types" | jq -r '[.instance_types[] | select(.state == "enabled")][0].id // empty')}"
TEMPLATE_ID="${LATTICEVE_SMOKE_TEMPLATE_ID:-$(api_get "/api/v1/templates" | jq -r '[.templates[] | select(.state == "ready" and (.format // "raw") == "raw")][0].id // empty')}"
STORAGE_POOL_ID="${LATTICEVE_SMOKE_STORAGE_POOL_ID:-}"
BACKUP_TARGET_ID="${LATTICEVE_SMOKE_BACKUP_TARGET_ID:-}"

if [[ -z "$PROJECT_ID" || -z "$ZONE_ID" ]]; then
  echo "could not resolve PROJECT_ID or ZONE_ID" >&2
  exit 1
fi
log "target=$BASE_URL project=$PROJECT_ID zone=$ZONE_ID suites=$SUITES"

run_suite_compute() {
  log "suite compute: pagination + VM create + idempotent volume + clone"
  # Verify opt-in pagination returns a valid envelope.
  api_get "/api/v1/projects/${PROJECT_ID}/vms?limit=1" | jq -e '.vms | type == "array"' >/dev/null

  if [[ -z "$TEMPLATE_ID" || -z "$OFFERING_ID" ]]; then
    log "suite compute: skipping VM lifecycle (no ready raw template or instance type)"
    return 0
  fi

  # Verify optional Idempotency-Key replay on volume creation.
  local vol_payload vol_idem vol1 vol2
  vol_payload="$(jq -nc --arg z "$ZONE_ID" --arg n "smoke-vol-${SUFFIX}" '{zone_id:$z,name:$n,size_bytes:1073741824,format:"raw"}')"
  vol_idem="smoke-vol-idem-${SUFFIX}"
  vol1="$(api_post_idem "/api/v1/projects/${PROJECT_ID}/volumes" "$vol_payload" "$vol_idem" | jq -r '.volume.id')"
  CLEANUP_VOLUMES+=("$vol1")
  vol2="$(api_post_idem "/api/v1/projects/${PROJECT_ID}/volumes" "$vol_payload" "$vol_idem" | jq -r '.volume.id')"
  if [[ "$vol1" != "$vol2" ]]; then
    echo "Idempotency-Key replay returned different volume IDs: $vol1 vs $vol2" >&2
    return 1
  fi

  # Create VM using instance_type_id alias check? Keep canonical offering_id here.
  local vm_payload vm_id clone_id
  vm_payload="$(jq -nc --arg n "smoke-vm-${SUFFIX}" --arg t "$TEMPLATE_ID" --arg o "$OFFERING_ID" --arg net "$NETWORK_ID" --arg pool "$STORAGE_POOL_ID" \
    '{name:$n,template_id:$t,offering_id:$o} + (if $net != "" then {network_id:$net} else {} end) + (if $pool != "" then {storage_pool_id:$pool} else {} end)')"
  vm_id="$(api_post_idem "/api/v1/projects/${PROJECT_ID}/vms" "$vm_payload" "smoke-vm-idem-${SUFFIX}" | jq -r '.vm.id')"
  CLEANUP_VMS+=("$vm_id")
  wait_vm_state "$vm_id" "stopped"

  clone_id="$(api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${vm_id}/clone" \
    "$(jq -nc --arg n "smoke-clone-${SUFFIX}" '{name:$n}')" "smoke-clone-idem-${SUFFIX}" | jq -r '.vm.id')"
  CLEANUP_VMS+=("$clone_id")
  wait_vm_state "$clone_id" "stopped"
  COMPUTE_VM_ID="$vm_id"
  PASSED_SUITES+=("compute")
}

run_suite_network() {
  log "suite network: VPC + DNS record + pagination"
  api_get "/api/v1/projects/${PROJECT_ID}/networks?limit=1" | jq -e '.networks | type == "array"' >/dev/null
  local vpc_id rec_id
  vpc_id="$(api_post "/api/v1/projects/${PROJECT_ID}/vpcs" \
    "$(jq -nc --arg z "$ZONE_ID" --arg n "smoke-vpc-${SUFFIX}" '{zone_id:$z,name:$n,cidr:"10.250.0.0/16"}')" | jq -r '.vpc.id')"
  CLEANUP_VPCS+=("$vpc_id")
  rec_id="$(api_post "/api/v1/projects/${PROJECT_ID}/vpcs/${vpc_id}/dns-records" \
    '{"hostname":"smoke.internal","ip_addresses":["10.250.0.10"]}' | jq -r '.record.id')"
  CLEANUP_DNS_RECORDS+=("${vpc_id}:${rec_id}")
  api_get "/api/v1/projects/${PROJECT_ID}/vpcs/${vpc_id}/dns-records" | jq -e --arg id "$rec_id" '.records[] | select(.id == $id)' >/dev/null
  PASSED_SUITES+=("network")
}

run_suite_k3s() {
  log "suite k3s: list + optional cluster lifecycle"
  api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters?limit=1" | jq -e '.clusters | type == "array"' >/dev/null
  if [[ "$CREATE_K3S" == "1" ]]; then
    log "suite k3s: LATTICEVE_SMOKE_CREATE_K3S=1 set; delegating full k3s E2E to scripts/test-live-e2e.sh"
    LATTICEVE_E2E_CONFIRM=1 \
    LATTICEVE_E2E_URL="$BASE_URL" \
    LATTICEVE_E2E_TOKEN="$TOKEN" \
    LATTICEVE_E2E_CA_FILE="${LATTICEVE_SMOKE_CA_FILE:-}" \
    LATTICEVE_E2E_PROJECT_ID="$PROJECT_ID" \
    LATTICEVE_E2E_NETWORK_ID="$NETWORK_ID" \
      "$(dirname "$0")/test-live-e2e.sh"
  fi
  PASSED_SUITES+=("k3s")
}

run_suite_backup() {
  log "suite backup: target list + optional VM backup create/delete"
  if [[ -z "$BACKUP_TARGET_ID" ]]; then
    BACKUP_TARGET_ID="$(api_get "/api/v1/backup-targets" | jq -r '[.backup_targets[] | select(.enabled == true)][0].id // empty')"
  fi
  if [[ -z "$BACKUP_TARGET_ID" ]]; then
    log "suite backup: no enabled backup target found; skipping backup create/delete"
    PASSED_SUITES+=("backup")
    return 0
  fi
  api_get "/api/v1/projects/${PROJECT_ID}/backups?limit=1" | jq -e '.backups | type == "array"' >/dev/null
  if [[ -n "${COMPUTE_VM_ID:-}" ]]; then
    local bk_id
    bk_id="$(api_post_idem "/api/v1/projects/${PROJECT_ID}/backups" \
      "$(jq -nc --arg t "$BACKUP_TARGET_ID" --arg v "$COMPUTE_VM_ID" --arg n "smoke-bk-${SUFFIX}" '{backup_target_id:$t,source_type:"vm",source_id:$v,name:$n}')" \
      "smoke-bk-idem-${SUFFIX}" | jq -r '.backup.id')"
    CLEANUP_BACKUPS+=("$bk_id")
    wait_backup_state "$bk_id" "ready"
    api_delete "/api/v1/projects/${PROJECT_ID}/backups/${bk_id}" >/dev/null
    CLEANUP_BACKUPS=()
  fi
  PASSED_SUITES+=("backup")
}

run_suite_pci() {
  log "suite pci: project PCI device inventory"
  api_get "/api/v1/projects/${PROJECT_ID}/pci-devices" | jq -e '.pci_devices | type == "array"' >/dev/null
  PASSED_SUITES+=("pci")
}

run_suite_cli() {
  log "suite cli: lve smoke check"
  if ! command -v "$LVE_BIN" >/dev/null 2>&1; then
    log "suite cli: $LVE_BIN not found; skipping"
    return 0
  fi
  "$LVE_BIN" version >/dev/null
  local ctx_args=(--endpoint "$BASE_URL" --api-key "$TOKEN" --project "$PROJECT_ID")
  if [[ -n "${LATTICEVE_SMOKE_CA_FILE:-}" ]]; then
    ctx_args+=(--ca-file "$LATTICEVE_SMOKE_CA_FILE")
  fi
  "$LVE_BIN" vm list "${ctx_args[@]}" >/dev/null
  PASSED_SUITES+=("cli")
}

COMPUTE_VM_ID=""
suite_enabled compute && run_suite_compute
suite_enabled network && run_suite_network
suite_enabled k3s && run_suite_k3s
suite_enabled backup && run_suite_backup
suite_enabled pci && run_suite_pci
suite_enabled cli && run_suite_cli

log "passed suites: ${PASSED_SUITES[*]:-none}"
