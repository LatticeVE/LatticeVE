package k3s

import (
	"fmt"
	"strings"
)

const DefaultCSIImage = "ghcr.io/latticeve/latticeve-csi:latest"

// CSIManifestOptions configures the rendered Kubernetes CSI driver and
// latticeve-block StorageClass YAML manifest.
type CSIManifestOptions struct {
	ControllerURL string
	ProjectID     string
	ZoneID        string
	ClusterID     string
	StoragePoolID string
	Image         string
	DefaultClass  bool
}

func validImageRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	return ref != "" && len(ref) <= 255 && !strings.ContainsAny(ref, " \t\r\n\x00'\"`$;|&<>\\")
}

// RenderCSIManifest generates ready-to-apply Kubernetes manifests for the
// LatticeVE CSI driver (csi.latticeve.io) and the latticeve-block StorageClass.
// Secrets are never embedded; operators create Secret/latticeve-csi-credentials
// with key `api-key` in kube-system before applying.
func RenderCSIManifest(opts CSIManifestOptions) (string, error) {
	image := strings.TrimSpace(opts.Image)
	if image == "" {
		image = DefaultCSIImage
	}
	if !validImageRef(image) {
		return "", fmt.Errorf("invalid CSI container image reference %q", image)
	}
	controllerURL := strings.TrimRight(strings.TrimSpace(opts.ControllerURL), "/")
	if controllerURL == "" {
		controllerURL = "https://controller.example.invalid:8443"
	}
	isDefault := "false"
	if opts.DefaultClass {
		isDefault = "true"
	}
	scParams := "  csi.storage.k8s.io/fstype: ext4\n"
	zoneID := strings.TrimSpace(opts.ZoneID)
	if zoneID != "" {
		scParams += fmt.Sprintf("  zoneId: %q\n", zoneID)
	}
	if sp := strings.TrimSpace(opts.StoragePoolID); sp != "" {
		scParams += fmt.Sprintf("  storagePoolId: %q\n", sp)
	}
	var envLines strings.Builder
	fmt.Fprintf(&envLines, "            - name: LATTICEVE_ENDPOINT\n              value: %q\n", controllerURL)
	if opts.ProjectID != "" {
		fmt.Fprintf(&envLines, "            - name: LATTICEVE_PROJECT_ID\n              value: %q\n", opts.ProjectID)
	}
	if zoneID != "" {
		fmt.Fprintf(&envLines, "            - name: LATTICEVE_ZONE_ID\n              value: %q\n", zoneID)
	}
	if opts.ClusterID != "" {
		fmt.Fprintf(&envLines, "            - name: LATTICEVE_CLUSTER_ID\n              value: %q\n", opts.ClusterID)
	}
	if opts.StoragePoolID != "" {
		fmt.Fprintf(&envLines, "            - name: LATTICEVE_STORAGE_POOL_ID\n              value: %q\n", opts.StoragePoolID)
	}

	return fmt.Sprintf(`# LatticeVE CSI Driver (csi.latticeve.io) & latticeve-block StorageClass
# Requires KVM (libvirt) K3s clusters (online volume attach/detach); for
# Firecracker clusters use an NFS or in-cluster CSI provisioner instead.
# For private controller CAs, mount the CA bundle and set LATTICEVE_CA_FILE.
# Create credentials first:
#   kubectl -n kube-system create secret generic latticeve-csi-credentials \
#     --from-literal=api-key="$LATTICEVE_API_KEY"
---
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata:
  name: csi.latticeve.io
spec:
  attachRequired: true
  podInfoOnMount: false
  fsGroupPolicy: File
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: latticeve-csi-controller
  namespace: kube-system
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: latticeve-csi-node
  namespace: kube-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: latticeve-csi-controller
rules:
  - apiGroups: [""]
    resources: [persistentvolumes, persistentvolumeclaims, nodes, events]
    verbs: [get, list, watch, create, delete, patch, update]
  - apiGroups: [storage.k8s.io]
    resources: [storageclasses, csinodes, volumeattachments, volumeattachments/status]
    verbs: [get, list, watch, create, delete, patch, update]
  - apiGroups: [snapshot.storage.k8s.io]
    resources: [volumesnapshots, volumesnapshotcontents, volumesnapshotclasses, volumesnapshots/status, volumesnapshotcontents/status]
    verbs: [get, list, watch, create, delete, patch, update]
  - apiGroups: [coordination.k8s.io]
    resources: [leases]
    verbs: [get, list, watch, create, delete, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: latticeve-csi-controller
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: latticeve-csi-controller
subjects:
  - kind: ServiceAccount
    name: latticeve-csi-controller
    namespace: kube-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: latticeve-csi-controller
  namespace: kube-system
  labels:
    app: latticeve-csi-controller
spec:
  replicas: 1
  selector:
    matchLabels:
      app: latticeve-csi-controller
  template:
    metadata:
      labels:
        app: latticeve-csi-controller
    spec:
      serviceAccountName: latticeve-csi-controller
      containers:
        - name: latticeve-csi
          image: %q
          args:
            - --mode=controller
            - --endpoint=unix:///csi/csi.sock
          env:
%s            - name: LATTICEVE_API_KEY
              valueFrom:
                secretKeyRef:
                  name: latticeve-csi-credentials
                  key: api-key
          volumeMounts:
            - name: socket-dir
              mountPath: /csi
        - name: csi-provisioner
          image: registry.k8s.io/sig-storage/csi-provisioner:v5.2.0
          args: [--csi-address=/csi/csi.sock, --feature-gates=Topology=true, --default-fstype=ext4]
          volumeMounts:
            - name: socket-dir
              mountPath: /csi
        - name: csi-attacher
          image: registry.k8s.io/sig-storage/csi-attacher:v4.8.0
          args: [--csi-address=/csi/csi.sock]
          volumeMounts:
            - name: socket-dir
              mountPath: /csi
        - name: csi-resizer
          image: registry.k8s.io/sig-storage/csi-resizer:v1.13.2
          args: [--csi-address=/csi/csi.sock]
          volumeMounts:
            - name: socket-dir
              mountPath: /csi
        - name: csi-snapshotter
          image: registry.k8s.io/sig-storage/csi-snapshotter:v8.2.1
          args: [--csi-address=/csi/csi.sock]
          volumeMounts:
            - name: socket-dir
              mountPath: /csi
      volumes:
        - name: socket-dir
          emptyDir: {}
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: latticeve-csi-node
  namespace: kube-system
  labels:
    app: latticeve-csi-node
spec:
  selector:
    matchLabels:
      app: latticeve-csi-node
  template:
    metadata:
      labels:
        app: latticeve-csi-node
    spec:
      serviceAccountName: latticeve-csi-node
      hostNetwork: true
      containers:
        - name: latticeve-csi
          image: %q
          securityContext:
            privileged: true
            capabilities:
              add: [SYS_ADMIN]
          args:
            - --mode=node
            - --endpoint=unix:///csi/csi.sock
          env:
            - name: NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
          volumeMounts:
            - name: kubelet-dir
              mountPath: /var/lib/kubelet
              mountPropagation: Bidirectional
            - name: plugin-dir
              mountPath: /csi
            - name: device-dir
              mountPath: /dev
        - name: csi-node-driver-registrar
          image: registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.13.0
          args:
            - --csi-address=/csi/csi.sock
            - --kubelet-registration-path=/var/lib/kubelet/plugins/csi.latticeve.io/csi.sock
          volumeMounts:
            - name: plugin-dir
              mountPath: /csi
            - name: registration-dir
              mountPath: /registration
      volumes:
        - name: kubelet-dir
          hostPath:
            path: /var/lib/kubelet
            type: Directory
        - name: plugin-dir
          hostPath:
            path: /var/lib/kubelet/plugins/csi.latticeve.io
            type: DirectoryOrCreate
        - name: registration-dir
          hostPath:
            path: /var/lib/kubelet/plugins_registry
            type: Directory
        - name: device-dir
          hostPath:
            path: /dev
            type: Directory
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: latticeve-block
  annotations:
    storageclass.kubernetes.io/is-default-class: %q
provisioner: csi.latticeve.io
volumeBindingMode: WaitForFirstConsumer
allowVolumeExpansion: true
reclaimPolicy: Delete
parameters:
%s`, image, envLines.String(), image, isDefault, scParams), nil
}
