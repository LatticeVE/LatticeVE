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

api_delete() {
  curl "${CURL_ARGS[@]}" -X DELETE "${BASE_URL}$1"
}

PROJECT_ID=""
NETWORK_ID=""
CLUSTER_ID=""
IG_ID=""
AG_ID=""
ASG_ID=""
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
  if [[ -n "$ASG_ID" && -n "$PROJECT_ID" ]]; then
    api_delete "/api/v1/projects/${PROJECT_ID}/autoscale-groups/${ASG_ID}" >/dev/null 2>&1 || true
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
      code=$(curl -s -o /dev/null -w '%{http_code}' "${CURL_ARGS[@]}" "${BASE_URL}/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}")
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

TEMPLATE_ID="${LATTICEVE_E2E_TEMPLATE_ID:-$(api_get /api/v1/templates | jq -er '[.templates[] | select(.format=="firecracker_ext4" and .state=="ready") | .id][0]')}"
OFFERING_ID="${LATTICEVE_E2E_OFFERING_ID:-$(api_get /api/v1/vm-offerings | jq -er '[.offerings[] | select(.state=="enabled" and .cpus>=2 and .memory_bytes>=2147483648) | .id][0]')}"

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
  local info=""
  local matched=0
  for _ in $(seq 1 60); do
    if info=$(api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/live-nodes?refresh=true" 2>/dev/null) &&
      printf '%s' "$info" | jq -e --argjson n "$expected" '.nodes | length == $n and all(.ready == true)' >/dev/null; then
      matched=1
      break
    fi
    sleep 3
  done
  if [[ "$matched" -ne 1 ]]; then
    echo "timed out waiting for $expected ready live nodes: $info" >&2
    exit 1
  fi
}

echo "==> 4. Exercising controller-proxied /live-nodes and /pods endpoints"
wait_live_nodes 2
api_get "/api/v1/projects/${PROJECT_ID}/k3s-clusters/${CLUSTER_ID}/pods?namespace=kube-system&refresh=true" | jq -e '.pods | length > 0'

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
kubectl delete namespace e2e-verify --wait=false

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

FAILED=0
echo "==> Live E2E passed!"
