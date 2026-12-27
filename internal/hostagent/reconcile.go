package hostagent

import (
	"context"
	"strings"
)

type HostVMReconciler struct {
	Libvirt     *LibvirtManager
	Firecracker *FirecrackerManager
	Runner      CmdRunner
	Logf        func(string, ...any)
}

func (r *HostVMReconciler) runner() CmdRunner {
	if r != nil && r.Runner != nil {
		return r.Runner
	}
	return SystemCmdRunner{}
}

func (r *HostVMReconciler) log(format string, args ...any) {
	if r != nil && r.Logf != nil {
		r.Logf(format, args...)
	}
}

func parsePrefixedUUIDLines(out []byte, prefix, suffix string) []string {
	var ids []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if !strings.HasPrefix(name, prefix) || (suffix != "" && !strings.HasSuffix(name, suffix)) {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
		id = strings.ToLower(id)
		if !validUUID(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

func (r *HostVMReconciler) DiscoverLocalVMs(ctx context.Context, runningOnly bool) (libvirtIDs []string, firecrackerIDs []string) {
	if r.Libvirt != nil {
		args := []string{"list", "--all", "--name"}
		if runningOnly {
			args = []string{"list", "--name", "--state-running"}
		}
		if out, err := r.runner().Run(ctx, "virsh", args...); err == nil {
			libvirtIDs = parsePrefixedUUIDLines(out, "latticeve-", "")
		}
	}
	if r.Firecracker != nil {
		if out, err := r.runner().Run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "latticeve-fc-*.service"); err == nil {
			firecrackerIDs = parsePrefixedUUIDLines(out, "latticeve-fc-", ".service")
		}
	}
	return libvirtIDs, firecrackerIDs
}

func (r *HostVMReconciler) ReconcileAssigned(ctx context.Context, assignedVMIDs []string) []string {
	assigned := make(map[string]struct{}, len(assignedVMIDs))
	for _, id := range assignedVMIDs {
		assigned[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
	}
	libvirtIDs, fcIDs := r.DiscoverLocalVMs(ctx, false)
	var stopped []string
	for _, id := range libvirtIDs {
		if _, ok := assigned[id]; ok {
			continue
		}
		r.log("stopping orphaned libvirt VM %s no longer assigned to this host", id)
		if err := r.Libvirt.UndefineDomain(ctx, id); err != nil {
			r.log("failed to clean up orphaned libvirt VM %s: %v", id, err)
			continue
		}
		stopped = append(stopped, id)
	}
	for _, id := range fcIDs {
		if _, ok := assigned[id]; ok {
			continue
		}
		r.log("stopping orphaned Firecracker microVM %s no longer assigned to this host", id)
		if err := r.Firecracker.StopMicroVM(ctx, id, nil); err != nil {
			r.log("failed to stop orphaned Firecracker microVM %s: %v", id, err)
			continue
		}
		stopped = append(stopped, id)
	}
	return stopped
}

func (r *HostVMReconciler) FenceAllRunning(ctx context.Context) []string {
	libvirtIDs, fcIDs := r.DiscoverLocalVMs(ctx, true)
	var stopped []string
	for _, id := range libvirtIDs {
		r.log("self-fencing running libvirt VM %s after sustained controller heartbeat loss", id)
		if _, err := r.runner().Run(ctx, "virsh", "destroy", "latticeve-"+id); err != nil {
			r.log("self-fence destroy libvirt VM %s failed: %v", id, err)
			continue
		}
		stopped = append(stopped, id)
	}
	for _, id := range fcIDs {
		r.log("self-fencing running Firecracker microVM %s after sustained controller heartbeat loss", id)
		if err := r.Firecracker.StopMicroVM(ctx, id, nil); err != nil {
			r.log("self-fence stop Firecracker microVM %s failed: %v", id, err)
			continue
		}
		stopped = append(stopped, id)
	}
	return stopped
}
