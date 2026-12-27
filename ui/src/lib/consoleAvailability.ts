export function consoleUnavailable(vm: { runtime?: string; state?: string; host_id?: string }): string {
  if (vm.runtime === 'firecracker') return 'Firecracker VMs do not support a graphical console.';
  if (vm.runtime !== 'libvirt') return 'The graphical console is only available for libvirt VMs.';
  if (vm.state !== 'running') return 'The VM must be running to open the console.';
  if (!vm.host_id) return 'The VM has no assigned host.';
  return '';
}
