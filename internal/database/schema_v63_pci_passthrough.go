package database

// pciPassthroughSchemaV63 tracks host IOMMU capability and PCI/GPU devices
// available for VFIO passthrough to KVM (libvirt) virtual machines.
const pciPassthroughSchemaV63 = `
ALTER TABLE latticeve.hosts
	ADD COLUMN IF NOT EXISTS iommu_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS latticeve.host_pci_devices (
	id uuid PRIMARY KEY,
	host_id uuid NOT NULL REFERENCES latticeve.hosts(id) ON DELETE CASCADE,
	pci_address text NOT NULL CHECK (char_length(pci_address) = 12),
	vendor_id text NOT NULL CHECK (char_length(vendor_id) = 4),
	device_id text NOT NULL CHECK (char_length(device_id) = 4),
	pci_class text NOT NULL CHECK (char_length(pci_class) = 6),
	device_type text NOT NULL CHECK (device_type IN ('gpu', 'audio', 'nic', 'storage', 'usb', 'accelerator', 'other')),
	vendor_name text NOT NULL DEFAULT '',
	device_name text NOT NULL DEFAULT '',
	iommu_group integer NOT NULL DEFAULT -1 CHECK (iommu_group >= -1),
	driver text NOT NULL DEFAULT '',
	vfio_bound boolean NOT NULL DEFAULT false,
	passthrough_enabled boolean NOT NULL DEFAULT false,
	attached_vm_id uuid REFERENCES latticeve.virtual_machines(id) ON DELETE SET NULL,
	attached_project_id uuid REFERENCES latticeve.projects(id) ON DELETE SET NULL,
	present boolean NOT NULL DEFAULT true,
	last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	UNIQUE (host_id, pci_address)
);

CREATE INDEX IF NOT EXISTS idx_host_pci_devices_host_iommu
	ON latticeve.host_pci_devices (host_id, iommu_group);
CREATE INDEX IF NOT EXISTS idx_host_pci_devices_attached_vm
	ON latticeve.host_pci_devices (attached_vm_id) WHERE attached_vm_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_host_pci_devices_available
	ON latticeve.host_pci_devices (passthrough_enabled, present) WHERE passthrough_enabled = true AND present = true;
`
