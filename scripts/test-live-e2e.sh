#!/usr/bin/env bash
set -euo pipefail

# Live end-to-end test for LatticeVE K3s clusters and pod/node inspection.
#
# Prerequisites & caveats:
# - Requires a running LatticeVE controller + at least 1 enabled host with a
#   ready firecracker_ext4 K3s template and outbound registry access to pull
#   nginx:alpine and curlimages/curl:8.10.1.
# - By default creates an isolated project and routed network using
#   LATTICEVE_E2E_CIDR (default 10.222.0.0/24) and LATTICEVE_E2E_GATEWAY
#   (default 10.222.0.1). The controller must be able to reach that network.
# - To use an existing controller-reachable project/network (for example the lab
#   public-lan network), set LATTICEVE_E2E_PROJECT_ID and
#   LATTICEVE_E2E_NETWORK_ID. Existing project/network resources are not deleted.
# - Cleanup deletes the E2E cluster; isolated-mode networks are deleted. The API
#   has no project DELETE/state endpoint, so isolated-mode temporary projects
#   remain after cleanup.

if [[ "${LATTICEVE_E2E_CONFIRM:-}" != "1" || -z "${LATTICEVE_E2E_URL:-}" || -z "${LATTICEVE_E2E_TOKEN:-}" ]]; then
  cat >&2 <<'EOF'
Usage:
  LATTICEVE_E2E_CONFIRM=1 \
  LATTICEVE_E2E_URL=https://192.168.1.190:8443 \
  LATTICEVE_E2E_TOKEN=<bearer-token> \
  [LATTICEVE_E2E_CA_FILE=/tmp/latticeve-dist/lab-ca.crt] \
  [LATTICEVE_E2E_ZONE_ID=<uuid>] \
  [LATTICEVE_E2E_PROJECT_ID=<uuid> LATTICEVE_E2E_NETWORK_ID=<uuid>] \
  [LATTICEVE_E2E_ACCOUNT_ID=<uuid>] \
  [LATTICEVE_E2E_NETWORK_OFFERING_ID=<uuid>] \
  [LATTICEVE_E2E_PROVIDER_NETWORK_ID=<uuid>] \
  [LATTICEVE_E2E_TEMPLATE_ID=<uuid>] \
  [LATTICEVE_E2E_OFFERING_ID=<uuid>] \
  [LATTICEVE_E2E_CIDR=10.222.0.0/24] \
  [LATTICEVE_E2E_GATEWAY=10.222.0.1] \
  [LATTICEVE_E2E_K3S_VERSION=v1.37.4+k3s1] \
  [LATTICEVE_E2E_VM_STORAGE=1] \
  [LATTICEVE_E2E_KEEP_ON_FAIL=0] \
  ./scripts/test-live-e2e.sh
EOF
  exit 2
fi

for cmd in curl jq kubectl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required command: $cmd" >&2
    exit 1
  fi
done

BASE_URL="${LATTICEVE_E2E_URL%/}"
TOKEN="$LATTICEVE_E2E_TOKEN"
KEEP_ON_FAIL="${LATTICEVE_E2E_KEEP_ON_FAIL:-0}"
K3S_VERSION="${LATTICEVE_E2E_K3S_VERSION:-v1.37.4+k3s1}"
E2E_CIDR="${LATTICEVE_E2E_CIDR:-10.222.0.0/24}"
E2E_GATEWAY="${LATTICEVE_E2E_GATEWAY:-10.222.0.1}"
E2E_VM_STORAGE="${LATTICEVE_E2E_VM_STORAGE:-1}"
SUFFIX="$(date +%s)-$$"

CURL_ARGS=(-sfS --max-time 15 -H "Authorization: Bearer ${TOKEN}")
if [[ -n "${LATTICEVE_E2E_CA_FILE:-}" ]]; then
  CURL_ARGS+=(--cacert "$LATTICEVE_E2E_CA_FILE")
fi

api_get() {
  curl "${CURL_ARGS[@]}" "${BASE_URL}$1"
}

api_post() {
  curl "${CURL_ARGS[@]}" -H "Content-Type: application/json" -d "$2" "${BASE_URL}$1"
}

api_post_idem() {
  curl "${CURL_ARGS[@]}" -H "Content-Type: application/json" -H "Idempotency-Key: $3" -d "$2" "${BASE_URL}$1"
}

api_patch() {
  curl "${CURL_ARGS[@]}" -X PATCH -H "Content-Type: application/json" -d "$2" "${BASE_URL}$1"
}

api_delete() {
  curl "${CURL_ARGS[@]}" -X DELETE "${BASE_URL}$1"
}

wait_vm_state() {
  local vm_id="$1"
  local want="$2"
  local resp=""
  local vm_json=""
  local st=""
  local missing=0
  for _ in $(seq 1 120); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/vms" 2>/dev/null); then
      sleep 2
      continue
    fi
    vm_json=$(printf '%s' "$resp" | jq -c --arg id "$vm_id" '[.vms[] | select(.id == $id)][0] // empty')
    if [[ -z "$vm_json" ]]; then
      missing=$((missing + 1))
      if [[ "$missing" -ge 5 ]]; then
        echo "VM $vm_id not found while waiting for state=$want" >&2
        return 1
      fi
      sleep 2
      continue
    fi
    missing=0
    st=$(printf '%s' "$vm_json" | jq -r '.state // ""')
    if [[ "$st" == "error" && "$want" != "error" ]]; then
      echo "VM $vm_id entered error state: $vm_json" >&2
      return 1
    fi
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for VM $vm_id state=$want (last=$vm_json)" >&2
  return 1
}

delete_vm_and_wait() {
  local vm_id="$1"
  local resp=""
  local vm_json=""
  local st=""
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${vm_id}/actions" '{"action":"delete"}' "e2e-vm-del-${vm_id}-${SUFFIX}" >/dev/null 2>&1 || true
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/vms" 2>/dev/null); then
      sleep 2
      continue
    fi
    vm_json=$(printf '%s' "$resp" | jq -c --arg id "$vm_id" '[.vms[] | select(.id == $id)][0] // empty')
    if [[ -z "$vm_json" ]]; then
      return 0
    fi
    st=$(printf '%s' "$vm_json" | jq -r '.state // ""')
    if [[ "$st" == "deleted" ]]; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for VM $vm_id deletion (last=$vm_json)" >&2
  return 1
}

wait_volume_state() {
  local vol_id="$1"
  local want="$2"
  local resp=""
  local vol_json=""
  local st=""
  local missing=0
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/volumes" 2>/dev/null); then
      sleep 2
      continue
    fi
    vol_json=$(printf '%s' "$resp" | jq -c --arg id "$vol_id" '[.volumes[] | select(.id == $id)][0] // empty')
    if [[ -z "$vol_json" ]]; then
      missing=$((missing + 1))
      if [[ "$missing" -ge 5 ]]; then
        echo "Volume $vol_id not found while waiting for state=$want" >&2
        return 1
      fi
      sleep 2
      continue
    fi
    missing=0
    st=$(printf '%s' "$vol_json" | jq -r '.state // ""')
    if [[ "$st" == "error" && "$want" != "error" ]]; then
      echo "Volume $vol_id entered error state: $vol_json" >&2
      return 1
    fi
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for volume $vol_id state=$want (last=$vol_json)" >&2
  return 1
}

wait_volume_deleted() {
  local vol_id="$1"
  local resp=""
  local vol_json=""
  local st=""
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/volumes" 2>/dev/null); then
      sleep 2
      continue
    fi
    vol_json=$(printf '%s' "$resp" | jq -c --arg id "$vol_id" '[.volumes[] | select(.id == $id)][0] // empty')
    if [[ -z "$vol_json" ]]; then
      return 0
    fi
    st=$(printf '%s' "$vol_json" | jq -r '.state // ""')
    if [[ "$st" == "deleted" ]]; then
      return 0
    fi
    if [[ "$st" == "error" ]]; then
      echo "Volume $vol_id entered error state during delete: $vol_json" >&2
      return 1
    fi
    sleep 2
  done
  echo "timed out waiting for volume $vol_id deletion (last=$vol_json)" >&2
  return 1
}

wait_vol_snap_state() {
  local snap_id="$1"
  local want="$2"
  local resp=""
  local snap_json=""
  local st=""
  local missing=0
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/volume-snapshots" 2>/dev/null); then
      sleep 2
      continue
    fi
    snap_json=$(printf '%s' "$resp" | jq -c --arg id "$snap_id" '[.snapshots[] | select(.id == $id)][0] // empty')
    if [[ -z "$snap_json" ]]; then
      missing=$((missing + 1))
      if [[ "$missing" -ge 5 ]]; then
        echo "Volume snapshot $snap_id not found while waiting for state=$want" >&2
        return 1
      fi
      sleep 2
      continue
    fi
    missing=0
    st=$(printf '%s' "$snap_json" | jq -r '.state // ""')
    if [[ "$st" == "error" ]]; then
      echo "Volume snapshot $snap_id entered error state: $snap_json" >&2
      return 1
    fi
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for volume snapshot $snap_id state=$want (last=$snap_json)" >&2
  return 1
}

wait_vol_snap_deleted() {
  local snap_id="$1"
  local resp=""
  local snap_json=""
  local st=""
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/volume-snapshots" 2>/dev/null); then
      sleep 2
      continue
    fi
    snap_json=$(printf '%s' "$resp" | jq -c --arg id "$snap_id" '[.snapshots[] | select(.id == $id)][0] // empty')
    if [[ -z "$snap_json" ]]; then
      return 0
    fi
    st=$(printf '%s' "$snap_json" | jq -r '.state // ""')
    if [[ "$st" == "deleted" ]]; then
      return 0
    fi
    if [[ "$st" == "error" ]]; then
      echo "Volume snapshot $snap_id entered error state during delete: $snap_json" >&2
      return 1
    fi
    sleep 2
  done
  echo "timed out waiting for volume snapshot $snap_id deletion (last=$snap_json)" >&2
  return 1
}

wait_vm_snap_state() {
  local snap_id="$1"
  local want="$2"
  local resp=""
  local snap_json=""
  local st=""
  local missing=0
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/vm-snapshots" 2>/dev/null); then
      sleep 2
      continue
    fi
    snap_json=$(printf '%s' "$resp" | jq -c --arg id "$snap_id" '[.snapshots[] | select(.id == $id)][0] // empty')
    if [[ -z "$snap_json" ]]; then
      missing=$((missing + 1))
      if [[ "$missing" -ge 5 ]]; then
        echo "VM snapshot $snap_id not found while waiting for state=$want" >&2
        return 1
      fi
      sleep 2
      continue
    fi
    missing=0
    st=$(printf '%s' "$snap_json" | jq -r '.state // ""')
    if [[ "$st" == "error" ]]; then
      echo "VM snapshot $snap_id entered error state: $snap_json" >&2
      return 1
    fi
    if [[ "$st" == "$want" ]]; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for VM snapshot $snap_id state=$want (last=$snap_json)" >&2
  return 1
}

wait_vm_snap_deleted() {
  local snap_id="$1"
  local resp=""
  local snap_json=""
  local st=""
  for _ in $(seq 1 90); do
    if ! resp=$(api_get "/api/v1/projects/${PROJECT_ID}/vm-snapshots" 2>/dev/null); then
      sleep 2
      continue
    fi
    snap_json=$(printf '%s' "$resp" | jq -c --arg id "$snap_id" '[.snapshots[] | select(.id == $id)][0] // empty')
    if [[ -z "$snap_json" ]]; then
      return 0
    fi
    st=$(printf '%s' "$snap_json" | jq -r '.state // ""')
    if [[ "$st" == "deleted" ]]; then
      return 0
    fi
    if [[ "$st" == "error" ]]; then
      echo "VM snapshot $snap_id entered error state during delete: $snap_json" >&2
      return 1
    fi
    sleep 2
  done
  echo "timed out waiting for VM snapshot $snap_id deletion (last=$snap_json)" >&2
  return 1
}

PROJECT_ID=""
NETWORK_ID=""
CLUSTER_ID=""
IG_ID=""
AG_ID=""
ASG_ID=""
E2E_VM_ID=""
E2E_VOL_ID=""
E2E_VOL_SNAP_ID=""
E2E_CLONE_VOL_ID=""
E2E_VM_SNAP_ID=""
E2E_CLONE_VM_ID=""
E2E_CLONE_VM_VOL_ID=""
E2E_ETCD_SNAP_ID=""
E2E_SSH_KEY_ID=""
E2E_POLICY_ID=""
E2E_POLICY_SNAP_ID=""
E2E_KVM_VM_ID=""
E2E_WEBHOOK_ID=""
DUAL_NET_ID=""
DUAL_VM_ID=""
KUBECONFIG_FILE=""
FAILED=1
OWN_NETWORK=0
EXISTING_PROJECT_ID="${LATTICEVE_E2E_PROJECT_ID:-}"
EXISTING_NETWORK_ID="${LATTICEVE_E2E_NETWORK_ID:-}"
if [[ -n "$EXISTING_PROJECT_ID" || -n "$EXISTING_NETWORK_ID" ]]; then
  if [[ -z "$EXISTING_PROJECT_ID" || -z "$EXISTING_NETWORK_ID" ]]; then
    echo "LATTICEVE_E2E_PROJECT_ID and LATTICEVE_E2E_NETWORK_ID must be set together" >&2
    exit 2
  fi
  PROJECT_ID="$EXISTING_PROJECT_ID"
  NETWORK_ID="$EXISTING_NETWORK_ID"
fi

cleanup() {
  set +e
  if [[ -n "$KUBECONFIG_FILE" && -f "$KUBECONFIG_FILE" ]]; then
    rm -f "$KUBECONFIG_FILE"
  fi
  if [[ "$FAILED" -eq 1 && "$KEEP_ON_FAIL" == "1" ]]; then
    echo "Keeping E2E resources for debugging (LATTICEVE_E2E_KEEP_ON_FAIL=1): project=$PROJECT_ID cluster=$CLUSTER_ID" >&2
    return
  fi
  if [[ -n "$DUAL_VM_ID" && -n "$PROJECT_ID" ]]; then
    delete_vm_and_wait "$DUAL_VM_ID" || echo "warning: failed deleting dual-stack VM $DUAL_VM_ID" >&2
  fi
  if [[ -n "$DUAL_NET_ID" && -n "$PROJECT_ID" ]]; then
    for _ in $(seq 1 30); do
      pcount=$(api_get "/api/v1/projects/${PROJECT_ID}/networks/${DUAL_NET_ID}/ports" 2>/dev/null | jq -r '.ports | length' 2>/dev/null || echo "")
      [[ "$pcount" == "0" ]] && break
      sleep 2
    done
    api_delete "/api/v1/projects/${PROJECT_ID}/networks/${DUAL_NET_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$E2E_WEBHOOK_ID" ]]; then
    api_delete "/api/v1/cluster/alert-webhooks/${E2E_WEBHOOK_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$E2E_KVM_VM_ID" && -n "$PROJECT_ID" ]]; then
    api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/actions" '{"action":"stop"}' "e2e-kvm-cleanup-stop-${SUFFIX}" >/dev/null 2>&1 || true
    wait_vm_state "$E2E_KVM_VM_ID" "stopped" >/dev/null 2>&1 || true
    delete_vm_and_wait "$E2E_KVM_VM_ID" || echo "warning: failed deleting KVM VM $E2E_KVM_VM_ID" >&2
  fi
  if [[ -n "$E2E_POLICY_SNAP_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/volume-snapshots/${E2E_POLICY_SNAP_ID}" >/dev/null 2>&1 || true
    wait_vol_snap_deleted "$E2E_POLICY_SNAP_ID" || echo "warning: failed waiting for policy snapshot $E2E_POLICY_SNAP_ID deletion" >&2
  fi
  if [[ -n "$E2E_POLICY_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/snapshot-policies/${E2E_POLICY_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$E2E_CLONE_VM_ID" && -n "$PROJECT_ID" ]]; then
    delete_vm_and_wait "$E2E_CLONE_VM_ID" || echo "warning: failed deleting cloned VM $E2E_CLONE_VM_ID" >&2
  fi
  if [[ -n "$E2E_CLONE_VM_VOL_ID" && -n "$PROJECT_ID" ]]; then
    api_post "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_CLONE_VM_VOL_ID}/detach" '{}' >/dev/null 2>&1 || true
    wait_volume_state "$E2E_CLONE_VM_VOL_ID" "available" >/dev/null 2>&1 || true
    api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_CLONE_VM_VOL_ID}" >/dev/null 2>&1 || true
    wait_volume_deleted "$E2E_CLONE_VM_VOL_ID" || echo "warning: failed waiting for cloned VM volume $E2E_CLONE_VM_VOL_ID deletion" >&2
  fi
  if [[ -n "$E2E_VM_SNAP_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/vm-snapshots/${E2E_VM_SNAP_ID}" >/dev/null 2>&1 || true
    wait_vm_snap_deleted "$E2E_VM_SNAP_ID" || echo "warning: failed waiting for VM snapshot $E2E_VM_SNAP_ID deletion" >&2
  fi
  if [[ -n "$E2E_CLONE_VOL_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_CLONE_VOL_ID}" >/dev/null 2>&1 || true
    wait_volume_deleted "$E2E_CLONE_VOL_ID" || echo "warning: failed waiting for cloned volume $E2E_CLONE_VOL_ID deletion" >&2
  fi
  if [[ -n "$E2E_VOL_SNAP_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/volume-snapshots/${E2E_VOL_SNAP_ID}" >/dev/null 2>&1 || true
    wait_vol_snap_deleted "$E2E_VOL_SNAP_ID" || echo "warning: failed waiting for volume snapshot $E2E_VOL_SNAP_ID deletion" >&2
  fi
  if [[ -n "$E2E_VOL_ID" && -n "$PROJECT_ID" ]]; then
    if [[ -n "$E2E_VM_ID" ]]; then
      api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"stop"}' "e2e-vm-cleanup-stop-${SUFFIX}" >/dev/null 2>&1 || true
      wait_vm_state "$E2E_VM_ID" "stopped" >/dev/null 2>&1 || true
    fi
    api_post "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}/detach" '{}' >/dev/null 2>&1 || true
    wait_volume_state "$E2E_VOL_ID" "available" >/dev/null 2>&1 || true
    api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}" >/dev/null 2>&1 || true
    wait_volume_deleted "$E2E_VOL_ID" || echo "warning: failed waiting for volume $E2E_VOL_ID deletion" >&2
  fi
  if [[ -n "$E2E_VM_ID" && -n "$PROJECT_ID" ]]; then
    delete_vm_and_wait "$E2E_VM_ID" || echo "warning: failed deleting VM $E2E_VM_ID" >&2
  fi
  if [[ -n "$E2E_SSH_KEY_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/ssh-keys/${E2E_SSH_KEY_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$E2E_ETCD_SNAP_ID" && -n "$PROJECT_ID" && -n "$CLUSTER_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/etcd-snapshots/${E2E_ETCD_SNAP_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$ASG_ID" && -n "$PROJECT_ID" ]]; then
    asg_vms=$(api_get "/api/v1/projects/${PROJECT_ID}/autoscale-groups" 2>/dev/null | jq -r --arg id "$ASG_ID" '.autoscale_groups[] | select(.id == $id) | .vm_ids[]?' 2>/dev/null || true)
    api_delete "/api/v1/projects/${PROJECT_ID}/autoscale-groups/${ASG_ID}" >/dev/null 2>&1 || true
    for vid in $asg_vms; do
      delete_vm_and_wait "$vid" || echo "warning: failed deleting ASG VM $vid" >&2
    done
  fi
  if [[ -n "$AG_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/affinity-groups/${AG_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$IG_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/instance-groups/${IG_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$CLUSTER_ID" && -n "$PROJECT_ID" ]]; then
    echo "==> Deleting E2E cluster $CLUSTER_ID"
    api_delete "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}" >/dev/null 2>&1 || true
    for _ in $(seq 1 90); do
      code=$(curl -s -o /dev/null -w '%{http_code}' "${CURL_ARGS[@]}" "${BASE_URL}/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}" 2>/dev/null || true)
      [[ "$code" == "404" ]] && break
      state=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}" 2>/dev/null | jq -r '.cluster.state // ""' || true)
      [[ "$state" == "deleted" || -z "$state" ]] && break
      sleep 2
    done
  fi
  if [[ "$OWN_NETWORK" -eq 1 && -n "$NETWORK_ID" && -n "$PROJECT_ID" ]]; then
    echo "==> Deleting E2E network $NETWORK_ID"
    api_delete "/api/v1/projects/${PROJECT_ID}/networks/${NETWORK_ID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> 1. Checking controller /readyz and enabled hosts"
ready_args=(-sfS --max-time 5)
[[ -n "${LATTICEVE_E2E_CA_FILE:-}" ]] && ready_args+=(--cacert "$LATTICEVE_E2E_CA_FILE")
curl "${ready_args[@]}" "${BASE_URL}/readyz"

if [[ -n "$EXISTING_PROJECT_ID" ]]; then
  ZONE_ID="${LATTICEVE_E2E_ZONE_ID:-$(api_get "/api/v1/projects/${PROJECT_ID}/networks" | jq -er --arg n "$NETWORK_ID" '[.networks[] | select(.id == $n) | .zone_id][0]')}"
else
  ZONE_ID="${LATTICEVE_E2E_ZONE_ID:-$(api_get /api/v1/zones | jq -er '.zones[0].id')}"
fi
ENABLED_HOSTS=$(api_get "/api/v1/zones/${ZONE_ID}/hosts" | jq '[.hosts[] | select(.state=="enabled")] | length')
if [[ "$ENABLED_HOSTS" -lt 1 ]]; then
  echo "no enabled hosts found in zone $ZONE_ID" >&2
  exit 1
fi
echo "Zone $ZONE_ID has $ENABLED_HOSTS enabled host(s)."

TEMPLATE_ID="${LATTICEVE_E2E_TEMPLATE_ID:-$(api_get /api/v1/templates | jq -er --arg ver "$K3S_VERSION" '([.templates[] | select(.official_k3s == true and .format=="firecracker_ext4" and .state=="ready" and .k3s_version == $ver) | .id][0]) // ([.templates[] | select(.format=="firecracker_ext4" and .state=="ready" and (.name | test("cilium"; "i"))) | .id][-1]) // ([.templates[] | select(.format=="firecracker_ext4" and .state=="ready") | .id][0])')}"
OFFERING_ID="${LATTICEVE_E2E_OFFERING_ID:-$(api_get /api/v1/vm-offerings | jq -er '[.offerings[] | select(.state=="enabled" and .cpus>=2 and .memory_bytes>=2147483648)] | sort_by(.cpus, .memory_bytes, .root_disk_bytes) | .[0].id')}"

echo "==> 2. Creating isolated project, network, and 1-CP+1-worker K3s cluster"
if [[ -n "$EXISTING_PROJECT_ID" ]]; then
  echo "Using existing project=$PROJECT_ID network=$NETWORK_ID"
else
  ACCOUNT_ID="${LATTICEVE_E2E_ACCOUNT_ID:-$(api_get /api/v1/accounts | jq -er '[.accounts[] | select(.state=="enabled") | .id][0]')}"
  NET_OFFERING_ID="${LATTICEVE_E2E_NETWORK_OFFERING_ID:-$(api_get /api/v1/network-offerings | jq -er '[.offerings[] | select(.topology=="routed" and .state=="enabled") | .id][0]')}"
  EXT_PROVIDER_ID="${LATTICEVE_E2E_PROVIDER_NETWORK_ID:-$(api_get "/api/v1/zones/${ZONE_ID}/provider-networks" | jq -r '([.provider_networks[] | select(.state=="enabled") | .id][0]) // ""')}"
  PROJECT_ID=$(api_post "/api/v1/accounts/${ACCOUNT_ID}/projects" "$(jq -nc --arg name "e2e-${SUFFIX}" '{name:$name}')" | jq -er '.project.id')

  NET_BODY=$(jq -nc \
    --arg zone "$ZONE_ID" \
    --arg off "$NET_OFFERING_ID" \
    --arg name "e2e-net-${SUFFIX}" \
    --arg cidr "$E2E_CIDR" \
    --arg gw "$E2E_GATEWAY" \
    --arg ext "$EXT_PROVIDER_ID" \
    '{zone_id:$zone, offering_id:$off, name:$name, ipv4_cidr:$cidr, ipv4_gateway:$gw} + (if $ext != "" then {external_provider_network_id:$ext} else {} end)')
  NETWORK_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/networks" "$NET_BODY" | jq -er '.network.id')
  OWN_NETWORK=1
fi

CLUSTER_BODY=$(jq -nc \
  --arg name "e2e-k3s-${SUFFIX}" \
  --arg net "$NETWORK_ID" \
  --arg ver "$K3S_VERSION" \
  --arg tpl "$TEMPLATE_ID" \
  --arg off "$OFFERING_ID" \
  '{name:$name, network_id:$net, runtime:"firecracker", cni:"cilium", k3s_version:$ver, template_id:$tpl, control_plane_offering_id:$off, worker_offering_id:$off, control_plane_count:1, worker_count:1}')
CLUSTER_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters" "$CLUSTER_BODY" | jq -er '.cluster.id')
echo "Created project=$PROJECT_ID network=$NETWORK_ID cluster=$CLUSTER_ID"

echo "==> 3. Waiting for cluster ready + kubeconfig_ready"
CLUSTER_READY=0
last_info=""
for _ in $(seq 1 180); do
  last_info=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}")
  cstate=$(printf '%s' "$last_info" | jq -r '.cluster.state')
  kready=$(printf '%s' "$last_info" | jq -r '.cluster.kubeconfig_ready')
  if [[ "$cstate" == "error" ]]; then
    echo "cluster entered error state: $last_info" >&2
    exit 1
  fi
  if [[ "$cstate" == "ready" && "$kready" == "true" ]]; then
    CLUSTER_READY=1
    break
  fi
  sleep 3
done
if [[ "$CLUSTER_READY" -ne 1 ]]; then
  echo "timed out waiting for cluster ready + kubeconfig_ready: $last_info" >&2
  exit 1
fi

wait_live_nodes() {
  local expected="$1"
  local attempts="${LATTICEVE_E2E_LIVE_NODES_ATTEMPTS:-100}"
  local info=""
  local matched=0
  for _ in $(seq 1 "$attempts"); do
    if info=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" 2>/dev/null) &&
      printf '%s' "$info" | jq -e --argjson n "$expected" '.pod_counts_available == true and (.nodes | length == $n) and all(.nodes[]; .ready == true)' >/dev/null; then
      matched=1
      break
    fi
    sleep 3
  done
  if [[ "$matched" -ne 1 ]]; then
    echo "timed out waiting for $expected ready live nodes: $info" >&2
    local pods=""
    pods=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=kube-system&refresh=true" 2>/dev/null || true)
    if [[ -n "$pods" ]]; then
      echo "kube-system pods at timeout: $pods" >&2
    fi
    exit 1
  fi
}

echo "==> 4. Exercising controller-proxied /live-nodes, /pods, and VM cluster ownership"
wait_live_nodes 2
FIRST_NODE_NAME=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes" | jq -er '.nodes[0].name')
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=kube-system&refresh=true" | jq -e '.pods | length > 0'
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?node=${FIRST_NODE_NAME}&refresh=true" | jq -e --arg n "$FIRST_NODE_NAME" '(.pods | length > 0) and all(.pods[]; .node_name == $n)'
api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -e --arg cid "$CLUSTER_ID" '[.vms[] | select(.k3s_cluster_id == $cid and (.k3s_cluster_name | length > 0))] | length == 2'

echo "==> 5. Running cross-node workload & metrics check via kubeconfig"
KUBECONFIG_FILE=$(mktemp /tmp/latticeve-e2e-kc.XXXXXX)
chmod 0600 "$KUBECONFIG_FILE"
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/kubeconfig" > "$KUBECONFIG_FILE"

export KUBECONFIG="$KUBECONFIG_FILE"
kubectl wait --for=condition=Ready nodes --all --timeout=120s
kubectl create namespace e2e-verify
kubectl -n e2e-verify create deployment web --image=nginx:alpine --replicas=2
kubectl -n e2e-verify expose deployment web --port=80
kubectl -n e2e-verify rollout status deployment/web --timeout=180s
kubectl -n e2e-verify run curl-check --restart=Never --image=curlimages/curl:8.10.1 -- \
  curl -sfS --max-time 10 http://web.e2e-verify.svc.cluster.local/ >/dev/null
CURL_SUCCEEDED=0
for _ in $(seq 1 60); do
  phase=$(kubectl -n e2e-verify get pod curl-check -o jsonpath='{.status.phase}' 2>/dev/null || true)
  if [[ "$phase" == "Succeeded" ]]; then
    CURL_SUCCEEDED=1
    break
  fi
  if [[ "$phase" == "Failed" ]]; then
    break
  fi
  sleep 2
done
if [[ "$CURL_SUCCEEDED" -ne 1 ]]; then
  echo "curl-check pod did not succeed (phase=${phase:-unknown})" >&2
  kubectl -n e2e-verify describe pod curl-check >&2 || true
  exit 1
fi
curl_out=$(kubectl -n e2e-verify logs curl-check)
if [[ "$curl_out" != *"Welcome to nginx!"* ]]; then
  echo "unexpected service response: $curl_out" >&2
  exit 1
fi
kubectl -n e2e-verify delete pod curl-check --ignore-not-found >/dev/null 2>&1 || true
METRICS_READY=0
for _ in $(seq 1 60); do
  if metrics_json=$(kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes 2>/dev/null) &&
    printf '%s' "$metrics_json" | jq -e '.items | length >= 2' >/dev/null; then
    METRICS_READY=1
    break
  fi
  sleep 3
done
if [[ "$METRICS_READY" -ne 1 ]]; then
  echo "timed out waiting for metrics-server node metrics" >&2
  exit 1
fi
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" | jq -e '.metrics_available == true'
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=kube-system&refresh=true" | jq -e '.metrics_available == true'

echo "==> 5b. Exercising K3s Console Phase 2 (workloads, events, logs, scale/restart/delete, cordon/drain/uncordon)"
echo "    - workloads & events"
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/workloads?namespace=e2e-verify&kind=Deployment&refresh=true" | jq -e '
  [.workloads[] | select(.name == "web" and .desired == 2 and .ready == 2)] | length == 1
' >/dev/null
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/events?namespace=e2e-verify&refresh=true" | jq -e '(.events | type == "array") and (.events | length > 0)' >/dev/null

echo "    - pod logs"
WEB_POD_NAME=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=e2e-verify&refresh=true" | jq -er '
  ([.pods[] | select((.containers | length > 0))][0].name)
')
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods/e2e-verify/${WEB_POD_NAME}/logs?tail_lines=50" | jq -e --arg p "$WEB_POD_NAME" '
  .pod == $p and (.logs | type == "string")
' >/dev/null

echo "    - workload scale (2 -> 3)"
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/workloads/deployment/e2e-verify/web/scale" '{"replicas":3}' | jq -e '.replicas == 3' >/dev/null
kubectl -n e2e-verify rollout status deployment/web --timeout=120s
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/workloads?namespace=e2e-verify&kind=Deployment&refresh=true" | jq -e '
  [.workloads[] | select(.name == "web" and .ready == 3)] | length == 1
' >/dev/null

echo "    - workload restart"
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/workloads/deployment/e2e-verify/web/restart" '{}' | jq -e '.restarted_at | length > 0' >/dev/null
kubectl -n e2e-verify rollout status deployment/web --timeout=120s

echo "    - pod delete"
WEB_POD_NAME=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=e2e-verify&refresh=true" | jq -er '.pods[0].name')
api_delete "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods/e2e-verify/${WEB_POD_NAME}" >/dev/null
kubectl -n e2e-verify rollout status deployment/web --timeout=120s

echo "    - node cordon / drain / uncordon"

WORKER_NODE_NAME=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" | jq -er '
  ([.nodes[] | select((.roles | index("control-plane")) == null) | .name][0]) // .nodes[0].name
')
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes/${WORKER_NODE_NAME}/action" '{"action":"cordon"}' | jq -e '.unschedulable == true' >/dev/null
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" | jq -e --arg n "$WORKER_NODE_NAME" '
  [.nodes[] | select(.name == $n and .unschedulable == true)] | length == 1
' >/dev/null
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes/${WORKER_NODE_NAME}/action" '{"action":"drain"}' | jq -e '.action == "drain" and .unschedulable == true' >/dev/null
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes/${WORKER_NODE_NAME}/action" '{"action":"uncordon"}' | jq -e '.unschedulable == false' >/dev/null
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" | jq -e --arg n "$WORKER_NODE_NAME" '
  [.nodes[] | select(.name == $n and .unschedulable == false)] | length == 1
' >/dev/null

echo "    - OVN LoadBalancer Service sync & prune"
kubectl -n e2e-verify expose deployment web --name=web-lb --type=LoadBalancer --port=8080 --target-port=80
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/load-balancers/sync" '{}' | jq -e '
  [.load_balancers[] | select(.k3s_service_name == "web-lb" and (.backends | length > 0))] | length >= 1
' >/dev/null
kubectl -n e2e-verify delete service web-lb
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/load-balancers/sync" '{}' | jq -e '
  [.load_balancers[] | select(.k3s_service_name == "web-lb")] | length == 0
' >/dev/null

kubectl delete namespace e2e-verify --wait=false

echo "==> 5c. Exercising K3s Day-2 Operations (upgrade-plan, etcd-snapshots, load-balancers)"
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/upgrade-plan" | jq -e '
  (.current_version | length > 0) and (.progress.phase | length > 0)
' >/dev/null

E2E_ETCD_SNAP_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/etcd-snapshots" "$(jq -nc --arg n "e2e-etcd-${SUFFIX}" '{name:$n, description:"e2e backup"}')" | jq -er '.snapshot.id')
ETCD_READY=0
for _ in $(seq 1 90); do
  etcd_json=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/etcd-snapshots" | jq -c --arg id "$E2E_ETCD_SNAP_ID" '[.snapshots[] | select(.id == $id)][0] // empty')
  est=$(printf '%s' "$etcd_json" | jq -r '.state // ""')
  if [[ "$est" == "error" ]]; then
    echo "etcd snapshot $E2E_ETCD_SNAP_ID entered error state: $etcd_json" >&2
    exit 1
  fi
  if [[ "$est" == "ready" ]]; then
    ETCD_READY=1
    break
  fi
  sleep 2
done
if [[ "$ETCD_READY" -ne 1 ]]; then
  echo "timed out waiting for etcd snapshot $E2E_ETCD_SNAP_ID ready: $etcd_json" >&2
  exit 1
fi
api_delete "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/etcd-snapshots/${E2E_ETCD_SNAP_ID}" >/dev/null
ETCD_GONE=0
for _ in $(seq 1 60); do
  etcd_json=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/etcd-snapshots" | jq -c --arg id "$E2E_ETCD_SNAP_ID" '[.snapshots[] | select(.id == $id)][0] // empty')
  if [[ -z "$etcd_json" ]] || [[ "$(printf '%s' "$etcd_json" | jq -r '.state // ""')" == "deleted" ]]; then
    ETCD_GONE=1
    break
  fi
  sleep 2
done
if [[ "$ETCD_GONE" -ne 1 ]]; then
  echo "timed out waiting for etcd snapshot $E2E_ETCD_SNAP_ID deletion: $etcd_json" >&2
  exit 1
fi
E2E_ETCD_SNAP_ID=""

api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/load-balancers" | jq -e '.load_balancers | type == "array"' >/dev/null
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/load-balancers/sync" '{}' | jq -e '.load_balancers | type == "array"' >/dev/null

wait_cluster_workers() {
  local target_workers="$1"
  local info=""
  local matched=0
  for _ in $(seq 1 180); do
    info=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}")
    if printf '%s' "$info" | jq -e '.cluster.state == "error"' >/dev/null; then
      echo "cluster entered error state during scale to $target_workers: $info" >&2
      exit 1
    fi
    if printf '%s' "$info" | jq -e --argjson n "$target_workers" '
      .cluster.state == "ready"
      and .cluster.worker_count == $n
      and ([.nodes[] | select(.role == "agent" and .state == "ready")] | length) == $n
      and ([.nodes[] | select(.role == "agent" and .state != "deleted")] | length) == $n
    ' >/dev/null; then
      matched=1
      break
    fi
    sleep 3
  done
  if [[ "$matched" -ne 1 ]]; then
    echo "timed out waiting for cluster scale to $target_workers workers: $info" >&2
    exit 1
  fi
}

echo "==> 6. Scaling workers 1 -> 2 -> 1"
api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/scale" '{"worker_count":2}' >/dev/null
wait_cluster_workers 2
wait_live_nodes 3

api_post "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/scale" '{"worker_count":1}' >/dev/null
wait_cluster_workers 1
wait_live_nodes 2

echo "==> 7. Exercising Instance Groups, Affinity Groups, and AutoScale Groups"
SAMPLE_VM_ID=$(api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -er '[.vms[] | select(.state == "running") | .id][0]')

IG_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/instance-groups" '{"name":"e2e-ig","description":"e2e instance group"}' | jq -er '.instance_group.id')
api_post "/api/v1/projects/${PROJECT_ID}/instance-groups/${IG_ID}/vms" "$(jq -nc --arg vm "$SAMPLE_VM_ID" '{vm_id:$vm}')" >/dev/null
api_get "/api/v1/projects/${PROJECT_ID}/instance-groups" | jq -e --arg id "$IG_ID" --arg vm "$SAMPLE_VM_ID" '[.instance_groups[] | select(.id == $id and (.vm_ids | index($vm) != null))] | length == 1' >/dev/null
api_delete "/api/v1/projects/${PROJECT_ID}/instance-groups/${IG_ID}/vms/${SAMPLE_VM_ID}" >/dev/null
api_delete "/api/v1/projects/${PROJECT_ID}/instance-groups/${IG_ID}" >/dev/null
IG_ID=""

AG_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/affinity-groups" '{"name":"e2e-ag","type":"host_anti_affinity"}' | jq -er '.affinity_group.id')
api_post "/api/v1/projects/${PROJECT_ID}/affinity-groups/${AG_ID}/vms" "$(jq -nc --arg vm "$SAMPLE_VM_ID" '{vm_id:$vm}')" >/dev/null
api_get "/api/v1/projects/${PROJECT_ID}/affinity-groups" | jq -e --arg id "$AG_ID" --arg vm "$SAMPLE_VM_ID" '[.affinity_groups[] | select(.id == $id and .type == "host_anti_affinity" and (.vm_ids | index($vm) != null))] | length == 1' >/dev/null
api_delete "/api/v1/projects/${PROJECT_ID}/affinity-groups/${AG_ID}/vms/${SAMPLE_VM_ID}" >/dev/null
api_delete "/api/v1/projects/${PROJECT_ID}/affinity-groups/${AG_ID}" >/dev/null
AG_ID=""

ASG_BODY=$(jq -nc \
  --arg tpl "$TEMPLATE_ID" \
  --arg off "$OFFERING_ID" \
  --arg net "$NETWORK_ID" \
  '{name:"e2e-asg", template_id:$tpl, offering_id:$off, network_id:$net, min_members:1, max_members:2, desired_members:1, cooldown_seconds:300}')
ASG_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/autoscale-groups" "$ASG_BODY" | jq -er '.autoscale_group.id')

wait_asg_members() {
  local target="$1"
  local asg_json=""
  local vms_json=""
  local matched=0
  for _ in $(seq 1 120); do
    asg_json=$(api_get "/api/v1/projects/${PROJECT_ID}/autoscale-groups" | jq -c --arg id "$ASG_ID" '.autoscale_groups[] | select(.id == $id)')
    vms_json=$(api_get "/api/v1/projects/${PROJECT_ID}/vms")
    if printf '%s' "$asg_json" | jq -e --argjson n "$target" '.current_members == $n' >/dev/null; then
      if [[ "$target" -eq 0 ]]; then
        matched=1
        break
      fi
      if jq -e --argjson asg "$asg_json" --argjson vms "$vms_json" '
        ($asg.vm_ids | length) == ($asg.desired_members)
        and all($asg.vm_ids[]; . as $vid | ($vms.vms[] | select(.id == $vid) | .state == "running"))
      ' -n >/dev/null; then
        matched=1
        break
      fi
    fi
    if jq -e --argjson asg "$asg_json" --argjson vms "$vms_json" '
      any($asg.vm_ids[]; . as $vid | ($vms.vms[] | select(.id == $vid) | .state == "error"))
    ' -n >/dev/null 2>&1; then
      echo "autoscale group $ASG_ID member entered error state: asg=$asg_json vms=$vms_json" >&2
      exit 1
    fi
    sleep 3
  done
  if [[ "$matched" -ne 1 ]]; then
    echo "timed out waiting for autoscale group $ASG_ID to reach $target running members: $asg_json" >&2
    exit 1
  fi
}

wait_asg_members 1
api_post "/api/v1/projects/${PROJECT_ID}/autoscale-groups/${ASG_ID}/scale" '{"desired_members":2}' >/dev/null
wait_asg_members 2
api_post "/api/v1/projects/${PROJECT_ID}/autoscale-groups/${ASG_ID}/scale" '{"min_members":0,"desired_members":0}' >/dev/null
wait_asg_members 0
api_delete "/api/v1/projects/${PROJECT_ID}/autoscale-groups/${ASG_ID}" >/dev/null
ASG_ID=""

if [[ "$E2E_VM_STORAGE" == "1" ]]; then
  echo "==> 8. Exercising Standalone VM (SSH Key + Cloud-Init), Console Ticket, Storage/Snapshot/Clone, Policies, and Cold Migration"
  SSH_CREATE_OUT=$(api_post "/api/v1/projects/${PROJECT_ID}/ssh-keys" "$(jq -nc --arg n "e2e-key-${SUFFIX}" '{name:$n}')")
  printf '%s' "$SSH_CREATE_OUT" | jq -e '(.private_key_pem | startswith("-----BEGIN OPENSSH PRIVATE KEY-----"))' >/dev/null
  E2E_SSH_KEY_ID=$(printf '%s' "$SSH_CREATE_OUT" | jq -er '.ssh_key.id')

  VM_BODY=$(jq -nc \
    --arg name "e2e-vm-${SUFFIX}" \
    --arg tpl "$TEMPLATE_ID" \
    --arg off "$OFFERING_ID" \
    --arg net "$NETWORK_ID" \
    --arg kid "$E2E_SSH_KEY_ID" \
    --arg ud $'#cloud-config\npackage_update: false\n' \
    '{name:$name, template_id:$tpl, offering_id:$off, network_id:$net, ssh_key_ids:[$kid], cloud_init_user_data:$ud}')
  E2E_VM_ID=$(api_post_idem "/api/v1/projects/${PROJECT_ID}/vms" "$VM_BODY" "e2e-vm-create-${SUFFIX}" | jq -er '.vm.id')
  wait_vm_state "$E2E_VM_ID" "stopped"

  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"start"}' "e2e-vm-start0-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "running"

  api_post "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/console" '{}' | jq -e '(.token | length > 0) and (.wsUrl | length > 0) and (.protocol == "serial" or .protocol == "vnc")' >/dev/null

  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"stop"}' "e2e-vm-stop1-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "stopped"

  VOL_BODY=$(jq -nc --arg zone "$ZONE_ID" --arg name "e2e-vol-${SUFFIX}" '{zone_id:$zone, name:$name, size_bytes:1073741824, format:"raw"}')
  E2E_VOL_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/volumes" "$VOL_BODY" | jq -er '.volume.id')
  wait_volume_state "$E2E_VOL_ID" "available"

  api_post "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}/attach" "$(jq -nc --arg vm "$E2E_VM_ID" '{vm_id:$vm, device_name:"vdb"}')" >/dev/null
  wait_volume_state "$E2E_VOL_ID" "attached"

  api_post "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}/resize" '{"size_bytes":2147483648}' >/dev/null
  wait_volume_state "$E2E_VOL_ID" "attached"
  api_get "/api/v1/projects/${PROJECT_ID}/volumes" | jq -e --arg id "$E2E_VOL_ID" '[.volumes[] | select(.id == $id and .size_bytes == 2147483648)] | length == 1' >/dev/null

  # Volume artifacts are materialized when the VM starts (or on online attach);
  # start/stop once so the attached and resized volume exists on the host before
  # snapshotting it (both via snapshot policy and direct snapshot).
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"start"}' "e2e-vm-start-materialize-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "running"
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"stop"}' "e2e-vm-stop-materialize-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "stopped"

  E2E_POLICY_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/snapshot-policies" "$(jq -nc --arg n "e2e-pol-${SUFFIX}" --arg tid "$E2E_VOL_ID" '{name:$n, target_type:"volume", target_id:$tid, interval_minutes:1440, retention_count:3, enabled:false}')" | jq -er '.policy.id')
  api_get "/api/v1/projects/${PROJECT_ID}/snapshot-policies" | jq -e --arg id "$E2E_POLICY_ID" '[.policies[] | select(.id == $id and .retention_count == 3)] | length == 1' >/dev/null
  api_patch "/api/v1/projects/${PROJECT_ID}/snapshot-policies/${E2E_POLICY_ID}" '{"retention_count":5}' | jq -e '.policy.retention_count == 5' >/dev/null
  api_post "/api/v1/projects/${PROJECT_ID}/snapshot-policies/${E2E_POLICY_ID}/run" '{}' >/dev/null
  E2E_POLICY_SNAP_ID=""
  for _ in $(seq 1 30); do
    E2E_POLICY_SNAP_ID=$(api_get "/api/v1/projects/${PROJECT_ID}/volume-snapshots" | jq -r --arg pid "$E2E_POLICY_ID" '[.snapshots[] | select(.policy_id == $pid and .state != "deleted") | .id][0] // ""')
    [[ -n "$E2E_POLICY_SNAP_ID" ]] && break
    sleep 2
  done
  if [[ -z "$E2E_POLICY_SNAP_ID" ]]; then
    echo "timed out waiting for policy $E2E_POLICY_ID to create volume snapshot" >&2
    exit 1
  fi
  wait_vol_snap_state "$E2E_POLICY_SNAP_ID" "ready"
  api_delete "/api/v1/projects/${PROJECT_ID}/volume-snapshots/${E2E_POLICY_SNAP_ID}" >/dev/null
  wait_vol_snap_deleted "$E2E_POLICY_SNAP_ID"
  E2E_POLICY_SNAP_ID=""
  api_delete "/api/v1/projects/${PROJECT_ID}/snapshot-policies/${E2E_POLICY_ID}" >/dev/null
  E2E_POLICY_ID=""

  E2E_VOL_SNAP_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/volume-snapshots" "$(jq -nc --arg v "$E2E_VOL_ID" --arg n "e2e-vsnap-${SUFFIX}" '{volume_id:$v, name:$n}')" | jq -er '.snapshot.id')
  wait_vol_snap_state "$E2E_VOL_SNAP_ID" "ready"

  CLONE_BODY=$(jq -nc --arg zone "$ZONE_ID" --arg snap "$E2E_VOL_SNAP_ID" --arg n "e2e-vclone-${SUFFIX}" '{zone_id:$zone, source_snapshot_id:$snap, name:$n, size_bytes:2147483648, format:"raw"}')
  E2E_CLONE_VOL_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/volumes" "$CLONE_BODY" | jq -er '.volume.id')
  wait_volume_state "$E2E_CLONE_VOL_ID" "available"

  E2E_VM_SNAP_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/vm-snapshots" "$(jq -nc --arg vm "$E2E_VM_ID" --arg n "e2e-vmsnap-${SUFFIX}" '{vm_id:$vm, name:$n, include_memory:false}')" | jq -er '.snapshot.id')
  wait_vm_snap_state "$E2E_VM_SNAP_ID" "ready"

  E2E_CLONE_VM_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/vm-snapshots/${E2E_VM_SNAP_ID}/clone" "$(jq -nc --arg n "e2e-vmclone-${SUFFIX}" '{name:$n}')" | jq -er '.vm.id')
  E2E_CLONE_VM_VOL_ID=$(api_get "/api/v1/projects/${PROJECT_ID}/volumes" | jq -r --arg vm "$E2E_CLONE_VM_ID" '[.volumes[] | select(.attached_vm_id == $vm) | .id][0] // ""')
  wait_vm_state "$E2E_CLONE_VM_ID" "stopped"
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_CLONE_VM_ID}/actions" '{"action":"start"}' "e2e-vmclone-start-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_CLONE_VM_ID" "running"
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_CLONE_VM_ID}/actions" '{"action":"stop"}' "e2e-vmclone-stop-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_CLONE_VM_ID" "stopped"
  delete_vm_and_wait "$E2E_CLONE_VM_ID"
  E2E_CLONE_VM_ID=""
  if [[ -n "$E2E_CLONE_VM_VOL_ID" ]]; then
    api_get "/api/v1/projects/${PROJECT_ID}/volumes" | jq -e --arg id "$E2E_CLONE_VM_VOL_ID" '
      [.volumes[] | select(.id == $id and .state == "available" and ((.attached_vm_id // "") == ""))] | length == 1
    ' >/dev/null
    api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_CLONE_VM_VOL_ID}" >/dev/null
    wait_volume_deleted "$E2E_CLONE_VM_VOL_ID"
    E2E_CLONE_VM_VOL_ID=""
  fi

  api_post "/api/v1/projects/${PROJECT_ID}/vm-snapshots/${E2E_VM_SNAP_ID}/revert" '{}' >/dev/null
  wait_vm_snap_state "$E2E_VM_SNAP_ID" "ready"

  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"start"}' "e2e-vm-start-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "running"
  api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"stop"}' "e2e-vm-stop2-${SUFFIX}" >/dev/null
  wait_vm_state "$E2E_VM_ID" "stopped"

  api_post "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}/detach" '{}' >/dev/null
  wait_volume_state "$E2E_VOL_ID" "available"

  CUR_HOST_ID=$(api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -r --arg id "$E2E_VM_ID" '[.vms[] | select(.id == $id) | .host_id][0] // ""')
  OTHER_HOST_ID=$(api_get "/api/v1/zones/${ZONE_ID}/hosts" | jq -r --arg cur "$CUR_HOST_ID" '[.hosts[] | select(.state == "enabled" and .id != $cur) | .id][0] // ""')
  if [[ -n "$OTHER_HOST_ID" ]]; then
    echo "    - cold migrating VM $E2E_VM_ID from $CUR_HOST_ID to $OTHER_HOST_ID"
    api_post "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/migrate" "$(jq -nc --arg h "$OTHER_HOST_ID" '{target_host_id:$h, mode:"cold"}')" | jq -e --arg h "$OTHER_HOST_ID" '
      .migration.state == "completed" and .vm.host_id == $h
    ' >/dev/null
    api_get "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/migrations" | jq -e --arg h "$OTHER_HOST_ID" '
      [.migrations[] | select(.target_host_id == $h and .state == "completed")] | length >= 1
    ' >/dev/null
    api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"start"}' "e2e-vm-mig-start-${SUFFIX}" >/dev/null
    wait_vm_state "$E2E_VM_ID" "running"
    api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_VM_ID}/actions" '{"action":"stop"}' "e2e-vm-mig-stop-${SUFFIX}" >/dev/null
    wait_vm_state "$E2E_VM_ID" "stopped"
  fi

  api_delete "/api/v1/projects/${PROJECT_ID}/vm-snapshots/${E2E_VM_SNAP_ID}" >/dev/null
  wait_vm_snap_deleted "$E2E_VM_SNAP_ID"
  E2E_VM_SNAP_ID=""
  api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_CLONE_VOL_ID}" >/dev/null
  wait_volume_deleted "$E2E_CLONE_VOL_ID"
  E2E_CLONE_VOL_ID=""
  api_delete "/api/v1/projects/${PROJECT_ID}/volume-snapshots/${E2E_VOL_SNAP_ID}" >/dev/null
  wait_vol_snap_deleted "$E2E_VOL_SNAP_ID"
  E2E_VOL_SNAP_ID=""
  api_delete "/api/v1/projects/${PROJECT_ID}/volumes/${E2E_VOL_ID}" >/dev/null
  wait_volume_deleted "$E2E_VOL_ID"
  E2E_VOL_ID=""
  delete_vm_and_wait "$E2E_VM_ID"
  E2E_VM_ID=""
  api_delete "/api/v1/projects/${PROJECT_ID}/ssh-keys/${E2E_SSH_KEY_ID}" >/dev/null
  E2E_SSH_KEY_ID=""
fi

if [[ "${LATTICEVE_E2E_LIBVIRT:-0}" == "1" ]]; then
  RAW_TPL_ID="${LATTICEVE_E2E_LIBVIRT_TEMPLATE_ID:-$(api_get "/api/v1/projects/${PROJECT_ID}/templates" | jq -r '[.templates[] | select(.format == "raw" and .state == "ready") | .id][0] // ""')}"
  ENABLED_HOSTS_COUNT=$(api_get "/api/v1/zones/${ZONE_ID}/hosts" | jq -r '[.hosts[] | select(.state == "enabled")] | length')
  if [[ -n "$RAW_TPL_ID" && "$ENABLED_HOSTS_COUNT" -ge 2 ]]; then
    echo "==> 8b. Exercising Libvirt VM, VNC Console Ticket, and Live Migration"
    KVM_BODY=$(jq -nc \
      --arg name "e2e-kvm-${SUFFIX}" \
      --arg tpl "$RAW_TPL_ID" \
      --arg off "$OFFERING_ID" \
      --arg net "$NETWORK_ID" \
      '{name:$name, template_id:$tpl, offering_id:$off, network_id:$net}')
    E2E_KVM_VM_ID=$(api_post_idem "/api/v1/projects/${PROJECT_ID}/vms" "$KVM_BODY" "e2e-kvm-create-${SUFFIX}" | jq -er '.vm.id')
    wait_vm_state "$E2E_KVM_VM_ID" "stopped"
    api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/actions" '{"action":"start"}' "e2e-kvm-start-${SUFFIX}" >/dev/null
    wait_vm_state "$E2E_KVM_VM_ID" "running"
    api_post "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/console" '{}' | jq -e '.protocol == "vnc" and (.token | length > 0)' >/dev/null

    KVM_CUR_HOST=$(api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -er --arg id "$E2E_KVM_VM_ID" '[.vms[] | select(.id == $id) | .host_id][0]')
    KVM_OTHER_HOST=$(api_get "/api/v1/zones/${ZONE_ID}/hosts" | jq -er --arg cur "$KVM_CUR_HOST" '[.hosts[] | select(.state == "enabled" and .id != $cur) | .id][0]')
    echo "    - live migrating KVM VM $E2E_KVM_VM_ID from $KVM_CUR_HOST to $KVM_OTHER_HOST"
    api_post "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/migrate" "$(jq -nc --arg h "$KVM_OTHER_HOST" '{target_host_id:$h, mode:"live"}')" >/dev/null
    wait_vm_state "$E2E_KVM_VM_ID" "running"
    api_get "/api/v1/projects/${PROJECT_ID}/vms" | jq -e --arg id "$E2E_KVM_VM_ID" --arg h "$KVM_OTHER_HOST" '[.vms[] | select(.id == $id and .host_id == $h and .state == "running")] | length == 1' >/dev/null
    api_get "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/migrations" | jq -e --arg h "$KVM_OTHER_HOST" '[.migrations[] | select(.target_host_id == $h and .mode == "live" and .state == "completed")] | length >= 1' >/dev/null

    api_post_idem "/api/v1/projects/${PROJECT_ID}/vms/${E2E_KVM_VM_ID}/actions" '{"action":"stop"}' "e2e-kvm-stop-${SUFFIX}" >/dev/null
    wait_vm_state "$E2E_KVM_VM_ID" "stopped"
    delete_vm_and_wait "$E2E_KVM_VM_ID"
    E2E_KVM_VM_ID=""
  fi
fi

echo "==> 9. Exercising OVN Dual-Stack DHCPv4/DHCPv6/RA Network & VM Port Reconciliation"
DUAL_OFFER_ID=$(api_get /api/v1/network-offerings | jq -r '([.offerings[] | select(.name == "e2e-dual-dhcp-ra") | .id][0]) // ""')
if [[ -z "$DUAL_OFFER_ID" ]]; then
  DUAL_OFFER_ID=$(api_post /api/v1/network-offerings '{"name":"e2e-dual-dhcp-ra","topology":"routed","ipv4_enabled":true,"ipv6_enabled":true,"dhcp4_enabled":true,"dhcp6_enabled":true,"ra_enabled":true}' | jq -er '.offering.id')
fi
DUAL_NET_BODY=$(jq -nc \
  --arg zone "$ZONE_ID" \
  --arg off "$DUAL_OFFER_ID" \
  --arg name "e2e-dual-net-${SUFFIX}" \
  '{zone_id:$zone, offering_id:$off, name:$name, ipv4_cidr:"10.223.0.0/24", ipv4_gateway:"10.223.0.1", ipv6_prefix:"fd00:223::/64", ipv6_gateway:"fd00:223::1"}')
DUAL_NET_ID=$(api_post "/api/v1/projects/${PROJECT_ID}/networks" "$DUAL_NET_BODY" | jq -er '.network.id')

DUAL_NET_READY=0
for _ in $(seq 1 30); do
  net_json=$(api_get "/api/v1/projects/${PROJECT_ID}/networks" | jq -c --arg id "$DUAL_NET_ID" '[.networks[] | select(.id == $id)][0] // empty')
  nst=$(printf '%s' "$net_json" | jq -r '.state // ""')
  if [[ "$nst" == "error" ]]; then
    echo "dual-stack network $DUAL_NET_ID entered error state: $net_json" >&2
    exit 1
  fi
  if [[ "$nst" == "ready" ]]; then
    DUAL_NET_READY=1
    break
  fi
  sleep 2
done
if [[ "$DUAL_NET_READY" -ne 1 ]]; then
  echo "timed out waiting for dual-stack network $DUAL_NET_ID ready: $net_json" >&2
  exit 1
fi

DUAL_VM_BODY=$(jq -nc \
  --arg name "e2e-dual-vm-${SUFFIX}" \
  --arg tpl "$TEMPLATE_ID" \
  --arg off "$OFFERING_ID" \
  --arg net "$DUAL_NET_ID" \
  '{name:$name, template_id:$tpl, offering_id:$off, network_id:$net}')
DUAL_VM_ID=$(api_post_idem "/api/v1/projects/${PROJECT_ID}/vms" "$DUAL_VM_BODY" "e2e-dual-vm-${SUFFIX}" | jq -er '.vm.id')
wait_vm_state "$DUAL_VM_ID" "stopped"

DUAL_PORT_READY=0
for _ in $(seq 1 30); do
  port_json=$(api_get "/api/v1/projects/${PROJECT_ID}/networks/${DUAL_NET_ID}/ports" | jq -c --arg vm "$DUAL_VM_ID" '[.ports[] | select(.owner_id == $vm)][0] // empty')
  pst=$(printf '%s' "$port_json" | jq -r '.state // ""')
  if [[ "$pst" == "error" ]]; then
    echo "dual-stack port for VM $DUAL_VM_ID entered error state: $port_json" >&2
    exit 1
  fi
  if [[ "$pst" == "ready" ]] && printf '%s' "$port_json" | jq -e '
    (.ip_addresses | length) == 2
    and any(.ip_addresses[]; startswith("10.223.0."))
    and any(.ip_addresses[]; startswith("fd00:223::"))
  ' >/dev/null; then
    DUAL_PORT_READY=1
    break
  fi
  sleep 2
done
if [[ "$DUAL_PORT_READY" -ne 1 ]]; then
  echo "timed out waiting for dual-stack port ready: $port_json" >&2
  exit 1
fi

delete_vm_and_wait "$DUAL_VM_ID"
DUAL_VM_ID=""
for _ in $(seq 1 30); do
  pcount=$(api_get "/api/v1/projects/${PROJECT_ID}/networks/${DUAL_NET_ID}/ports" | jq -r '.ports | length')
  [[ "$pcount" == "0" ]] && break
  sleep 2
done
api_delete "/api/v1/projects/${PROJECT_ID}/networks/${DUAL_NET_ID}" >/dev/null
DUAL_NET_GONE=0
for _ in $(seq 1 30); do
  if api_get "/api/v1/projects/${PROJECT_ID}/networks" | jq -e --arg id "$DUAL_NET_ID" '[.networks[] | select(.id == $id)] | length == 0' >/dev/null; then
    DUAL_NET_GONE=1
    break
  fi
  sleep 2
done
if [[ "$DUAL_NET_GONE" -ne 1 ]]; then
  echo "timed out waiting for dual-stack network $DUAL_NET_ID deletion" >&2
  exit 1
fi
DUAL_NET_ID=""

echo "==> 10. Exercising Observability (/metrics, Host Metrics & Alert Webhooks)"
METRICS_OUT=$(api_get /metrics)
for metric in latticeve_up latticeve_build_info latticeve_host_cpu_percent latticeve_host_memory_used_bytes latticeve_host_load1; do
  if [[ "$METRICS_OUT" != *"$metric"* ]]; then
    echo "/metrics missing expected metric: $metric" >&2
    exit 1
  fi
done
api_get "/api/v1/zones/${ZONE_ID}/hosts" | jq -e '
  [.hosts[] | select(.state == "enabled" and .memory_used_bytes > 0)] | length >= 1
' >/dev/null

E2E_WEBHOOK_ID=$(api_post /api/v1/cluster/alert-webhooks "$(jq -nc --arg n "e2e-wh-${SUFFIX}" '{name:$n, url:"https://example.com/e2e-noop", secret:"e2e-hmac-secret", min_severity:"warning", categories:["host"], enabled:false}')" | jq -er '.webhook.id')
api_get /api/v1/cluster/alert-webhooks | jq -e --arg id "$E2E_WEBHOOK_ID" '[.webhooks[] | select(.id == $id and .has_secret == true)] | length == 1' >/dev/null
api_patch "/api/v1/cluster/alert-webhooks/${E2E_WEBHOOK_ID}" '{"min_severity":"critical"}' | jq -e '.webhook.min_severity == "critical"' >/dev/null
api_delete "/api/v1/cluster/alert-webhooks/${E2E_WEBHOOK_ID}" >/dev/null
E2E_WEBHOOK_ID=""

FAILED=0
echo "==> Live E2E passed!"
