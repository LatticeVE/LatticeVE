export function consoleUnavailable(vm: { runtime?: string; state?: string; host_id?: string }): string {
  if (vm.runtime !== 'libvirt' && vm.runtime !== 'firecracker') {
    return 'The console is only available for libvirt and Firecracker VMs.';
  }
  if (vm.state !== 'running') return 'The VM must be running to open the console.';
  if (!vm.host_id) return 'The VM has no assigned host.';
  return '';
}
