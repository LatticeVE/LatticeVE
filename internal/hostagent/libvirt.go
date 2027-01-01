package hostagent

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type LibvirtRunner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

type SystemLibvirtRunner struct{}

func (SystemLibvirtRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "virsh", append([]string{"--connect", "qemu:///system"}, args...)...)
	return cmd.CombinedOutput()
}

type DomainInterface struct {
	Bridge     string
	MACAddress string
	OVNPort    string
}

type DomainDataDisk struct {
	Path       string
	DeviceName string
	Format     string
	Serial     string
}

func volumeSerial(volumeID string) string {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(volumeID), "-", ""))
	if len(s) > 20 {
		s = s[:20]
	}
	return s
}

type DomainPCIDevice struct {
	Address string
}

type DomainSpec struct {
	VMID         string
	Name         string
	Architecture string
	Firmware     string
	TPMEnabled   bool
	CPUs         int
	MemoryBytes  int64
	DiskPath     string
	BootISOPath  string
	BootFromISO  bool
	CloudInitISO string
	DataDisks    []DomainDataDisk
	Interfaces   []DomainInterface
	PCIDevices   []DomainPCIDevice
}

type LibvirtManager struct {
	runner LibvirtRunner
}

func NewLibvirtManager(runner LibvirtRunner) *LibvirtManager {
	if runner == nil {
		runner = SystemLibvirtRunner{}
	}
	return &LibvirtManager{runner: runner}
}

func RenderDomainXML(spec DomainSpec) ([]byte, error) {
	if !validUUID(spec.VMID) || strings.TrimSpace(spec.Name) == "" || strings.ContainsRune(spec.Name, '\x00') ||
		spec.CPUs < 1 || spec.MemoryBytes < 1<<20 || !filepath.IsAbs(spec.DiskPath) {
		return nil, errors.New("invalid libvirt domain specification")
	}
	if spec.CloudInitISO != "" && !filepath.IsAbs(spec.CloudInitISO) {
		return nil, errors.New("cloud-init ISO path must be absolute")
	}
	if spec.BootISOPath != "" && !filepath.IsAbs(spec.BootISOPath) {
		return nil, errors.New("boot ISO path must be absolute")
	}
	for _, d := range spec.DataDisks {
		if !filepath.IsAbs(d.Path) || len(d.DeviceName) != 3 || !strings.HasPrefix(d.DeviceName, "vd") || d.DeviceName == "vda" || (d.Format != "raw" && d.Format != "qcow2") {
			return nil, errors.New("invalid libvirt data disk specification")
		}
		if d.Serial != "" && (len(d.Serial) > 20 || strings.ContainsAny(d.Serial, " \t\r\n\x00<>\"'&")) {
			return nil, errors.New("invalid libvirt data disk serial")
		}
	}
	for _, iface := range spec.Interfaces {
		mac, err := net.ParseMAC(iface.MACAddress)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 ||
			strings.TrimSpace(iface.Bridge) == "" || strings.ContainsAny(iface.Bridge, " \t\r\n\x00") ||
			!validUUID(iface.OVNPort) {
			return nil, errors.New("invalid libvirt OVS interface specification")
		}
	}
	firmware := strings.ToLower(strings.TrimSpace(spec.Firmware))
	if firmware == "" {
		firmware = "bios"
	}
	if firmware != "bios" && firmware != "uefi" && firmware != "uefi_secure" {
		return nil, fmt.Errorf("unsupported domain firmware %q", spec.Firmware)
	}
	arch, machine, videoModelType := "x86_64", "q35", "vga"
	switch spec.Architecture {
	case "amd64", "x86_64":
		arch, machine = "x86_64", "q35"
	case "arm64", "aarch64":
		arch, machine, videoModelType = "aarch64", "virt", "virtio"
	default:
		return nil, fmt.Errorf("unsupported domain architecture %q", spec.Architecture)
	}
	memKiB := spec.MemoryBytes / 1024

	type osType struct {
		Arch    string `xml:"arch,attr"`
		Machine string `xml:"machine,attr"`
		Value   string `xml:",chardata"`
	}
	type memory struct {
		Unit  string `xml:"unit,attr"`
		Value int64  `xml:",chardata"`
	}
	type diskDriver struct {
		Name  string `xml:"name,attr"`
		Type  string `xml:"type,attr"`
		Cache string `xml:"cache,attr,omitempty"`
	}
	type diskSource struct {
		File string `xml:"file,attr"`
	}
	type diskTarget struct {
		Dev string `xml:"dev,attr"`
		Bus string `xml:"bus,attr"`
	}
	type disk struct {
		Type     string     `xml:"type,attr"`
		Device   string     `xml:"device,attr"`
		Driver   diskDriver `xml:"driver"`
		Source   diskSource `xml:"source"`
		Target   diskTarget `xml:"target"`
		Serial   string     `xml:"serial,omitempty"`
		ReadOnly *struct{}  `xml:"readonly"`
	}
	type ifaceMAC struct {
		Address string `xml:"address,attr"`
	}
	type ifaceSource struct {
		Bridge string `xml:"bridge,attr"`
	}
	type ifaceVirtualPortParams struct {
		InterfaceID string `xml:"interfaceid,attr"`
	}
	type ifaceVirtualPort struct {
		Type       string                 `xml:"type,attr"`
		Parameters ifaceVirtualPortParams `xml:"parameters"`
	}
	type ifaceModel struct {
		Type string `xml:"type,attr"`
	}
	type domainInterface struct {
		Type        string           `xml:"type,attr"`
		MAC         ifaceMAC         `xml:"mac"`
		Source      ifaceSource      `xml:"source"`
		VirtualPort ifaceVirtualPort `xml:"virtualport"`
		Model       ifaceModel       `xml:"model"`
	}
	type serialTarget struct {
		Port string `xml:"port,attr"`
	}
	type serial struct {
		Type   string       `xml:"type,attr"`
		Target serialTarget `xml:"target"`
	}
	type consoleTarget struct {
		Type string `xml:"type,attr"`
		Port string `xml:"port,attr"`
	}
	type console struct {
		Type   string        `xml:"type,attr"`
		Target consoleTarget `xml:"target"`
	}
	type rngBackend struct {
		Model string `xml:"model,attr"`
		Value string `xml:",chardata"`
	}
	type rng struct {
		Model   string     `xml:"model,attr"`
		Backend rngBackend `xml:"backend"`
	}
	type graphics struct {
		Type     string `xml:"type,attr"`
		Port     string `xml:"port,attr,omitempty"`
		AutoPort string `xml:"autoport,attr,omitempty"`
		Listen   string `xml:"listen,attr,omitempty"`
	}
	type videoModel struct {
		Type string `xml:"type,attr"`
	}
	type video struct {
		Model videoModel `xml:"model"`
	}
	type tpmBackend struct {
		Type    string `xml:"type,attr"`
		Version string `xml:"version,attr"`
	}
	type tpmDevice struct {
		Model   string     `xml:"model,attr"`
		Backend tpmBackend `xml:"backend"`
	}
	type hostdevAddress struct {
		Domain   string `xml:"domain,attr"`
		Bus      string `xml:"bus,attr"`
		Slot     string `xml:"slot,attr"`
		Function string `xml:"function,attr"`
	}
	type hostdevSource struct {
		Address hostdevAddress `xml:"address"`
	}
	type hostdev struct {
		Mode    string        `xml:"mode,attr"`
		Type    string        `xml:"type,attr"`
		Managed string        `xml:"managed,attr"`
		Source  hostdevSource `xml:"source"`
	}
	type devices struct {
		Disks      []disk            `xml:"disk"`
		Interfaces []domainInterface `xml:"interface"`
		Serials    []serial          `xml:"serial"`
		Consoles   []console         `xml:"console"`
		Graphics   []graphics        `xml:"graphics"`
		Videos     []video           `xml:"video"`
		RNGs       []rng             `xml:"rng"`
		TPMs       []tpmDevice       `xml:"tpm,omitempty"`
		HostDevs   []hostdev         `xml:"hostdev,omitempty"`
	}
	type domainCPU struct {
		Mode string `xml:"mode,attr"`
	}
	type osBoot struct {
		Dev string `xml:"dev,attr"`
	}
	type osFirmwareFeature struct {
		Enabled string `xml:"enabled,attr"`
		Name    string `xml:"name,attr"`
	}
	type osFirmware struct {
		Features []osFirmwareFeature `xml:"feature"`
	}
	type smmFeature struct {
		State string `xml:"state,attr"`
	}
	type domain struct {
		XMLName xml.Name  `xml:"domain"`
		Type    string    `xml:"type,attr"`
		Name    string    `xml:"name"`
		UUID    string    `xml:"uuid"`
		Memory  memory    `xml:"memory"`
		VCPU    int       `xml:"vcpu"`
		CPU     domainCPU `xml:"cpu"`
		OS      struct {
			FirmwareAttr string      `xml:"firmware,attr,omitempty"`
			Type         osType      `xml:"type"`
			Firmware     *osFirmware `xml:"firmware,omitempty"`
			Boot         []osBoot    `xml:"boot"`
		} `xml:"os"`
		Features struct {
			ACPI *struct{}   `xml:"acpi"`
			APIC *struct{}   `xml:"apic"`
			SMM  *smmFeature `xml:"smm,omitempty"`
		} `xml:"features"`
		Devices devices `xml:"devices"`
	}

	disks := []disk{{
		Type:   "file",
		Device: "disk",
		Driver: diskDriver{Name: "qemu", Type: "qcow2", Cache: "none"},
		Source: diskSource{File: spec.DiskPath},
		Target: diskTarget{Dev: "vda", Bus: "virtio"},
	}}
	for _, d := range spec.DataDisks {
		disks = append(disks, disk{
			Type:   "file",
			Device: "disk",
			Driver: diskDriver{Name: "qemu", Type: d.Format, Cache: "none"},
			Source: diskSource{File: d.Path},
			Target: diskTarget{Dev: d.DeviceName, Bus: "virtio"},
			Serial: d.Serial,
		})
	}
	cdBus := "sata"
	if arch == "aarch64" {
		cdBus = "scsi"
	}
	nextCD := "sda"
	if spec.BootISOPath != "" {
		disks = append(disks, disk{
			Type:     "file",
			Device:   "cdrom",
			Driver:   diskDriver{Name: "qemu", Type: "raw"},
			Source:   diskSource{File: spec.BootISOPath},
			Target:   diskTarget{Dev: nextCD, Bus: cdBus},
			ReadOnly: &struct{}{},
		})
		nextCD = "sdb"
	}
	if spec.CloudInitISO != "" {
		disks = append(disks, disk{
			Type:     "file",
			Device:   "cdrom",
			Driver:   diskDriver{Name: "qemu", Type: "raw"},
			Source:   diskSource{File: spec.CloudInitISO},
			Target:   diskTarget{Dev: nextCD, Bus: cdBus},
			ReadOnly: &struct{}{},
		})
	}
	ifaces := make([]domainInterface, 0, len(spec.Interfaces))
	for _, iface := range spec.Interfaces {
		ifaces = append(ifaces, domainInterface{
			Type:        "bridge",
			MAC:         ifaceMAC{Address: strings.ToLower(iface.MACAddress)},
			Source:      ifaceSource{Bridge: iface.Bridge},
			VirtualPort: ifaceVirtualPort{Type: "openvswitch", Parameters: ifaceVirtualPortParams{InterfaceID: iface.OVNPort}},
			Model:       ifaceModel{Type: "virtio"},
		})
	}

	doc := domain{
		Type:   "kvm",
		Name:   "latticeve-" + strings.ToLower(spec.VMID),
		UUID:   strings.ToLower(spec.VMID),
		Memory: memory{Unit: "KiB", Value: memKiB},
		VCPU:   spec.CPUs,
		CPU:    domainCPU{Mode: "host-passthrough"},
		Devices: devices{
			Disks:      disks,
			Interfaces: ifaces,
			Serials: []serial{{
				Type:   "pty",
				Target: serialTarget{Port: "0"},
			}},
			Consoles: []console{{
				Type:   "pty",
				Target: consoleTarget{Type: "serial", Port: "0"},
			}},
			Graphics: []graphics{{
				Type:     "vnc",
				Port:     "-1",
				AutoPort: "yes",
				Listen:   "127.0.0.1",
			}},
			Videos: []video{{
				Model: videoModel{Type: videoModelType},
			}},
			RNGs: []rng{{
				Model:   "virtio",
				Backend: rngBackend{Model: "random", Value: "/dev/urandom"},
			}},
		},
	}
	doc.OS.Type = osType{Arch: arch, Machine: machine, Value: "hvm"}
	if firmware == "uefi" || firmware == "uefi_secure" {
		doc.OS.FirmwareAttr = "efi"
		if firmware == "uefi_secure" {
			doc.OS.Firmware = &osFirmware{
				Features: []osFirmwareFeature{
					{Enabled: "yes", Name: "enrolled-keys"},
					{Enabled: "yes", Name: "secure-boot"},
				},
			}
			if arch == "x86_64" {
				doc.Features.SMM = &smmFeature{State: "on"}
			}
		}
	}
	if spec.TPMEnabled {
		doc.Devices.TPMs = []tpmDevice{{
			Model:   "tpm-crb",
			Backend: tpmBackend{Type: "emulator", Version: "2.0"},
		}}
	}
	for _, dev := range spec.PCIDevices {
		dom, bus, slot, fn, err := ParsePCIAddress(dev.Address)
		if err != nil {
			return nil, fmt.Errorf("invalid libvirt PCI passthrough device: %w", err)
		}
		doc.Devices.HostDevs = append(doc.Devices.HostDevs, hostdev{
			Mode:    "subsystem",
			Type:    "pci",
			Managed: "yes",
			Source: hostdevSource{
				Address: hostdevAddress{
					Domain:   dom,
					Bus:      bus,
					Slot:     slot,
					Function: fn,
				},
			},
		})
	}
	if spec.BootISOPath != "" && spec.BootFromISO {
		doc.OS.Boot = []osBoot{{Dev: "cdrom"}, {Dev: "hd"}}
	} else {
		doc.OS.Boot = []osBoot{{Dev: "hd"}}
	}
	if arch == "x86_64" {
		doc.Features.ACPI = &struct{}{}
		doc.Features.APIC = &struct{}{}
	}
	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func (m *LibvirtManager) DomainState(ctx context.Context, vmID string) (string, error) {
	if !validUUID(vmID) {
		return "", errors.New("invalid VM UUID")
	}
	out, err := m.runner.Run(ctx, "domstate", strings.ToLower(vmID))
	if err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "domain not found") || strings.Contains(msg, "failed to get domain") {
			return "missing", nil
		}
		return "", fmt.Errorf("virsh domstate: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (m *LibvirtManager) DefineDomain(ctx context.Context, xmlDoc []byte) error {
	file, err := os.CreateTemp("", "latticeve-domain-*.xml")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(xmlDoc); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if out, err := m.runner.Run(ctx, "define", name); err != nil {
		return fmt.Errorf("virsh define: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) StartDomain(ctx context.Context, vmID string) error {
	state, err := m.DomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state == "running" {
		return nil
	}
	if state == "paused" {
		return m.ResumeDomain(ctx, vmID)
	}
	if out, err := m.runner.Run(ctx, "start", strings.ToLower(vmID)); err != nil {
		return fmt.Errorf("virsh start: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) StopDomain(ctx context.Context, vmID string, gracefulWait time.Duration) error {
	state, err := m.DomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state == "missing" || state == "shut off" {
		return nil
	}
	id := strings.ToLower(vmID)
	if _, err := m.runner.Run(ctx, "shutdown", id); err == nil && gracefulWait > 0 {
		deadline := time.NewTimer(gracefulWait)
		defer deadline.Stop()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			state, err := m.DomainState(ctx, id)
			if err != nil {
				return err
			}
			if state == "shut off" || state == "missing" {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-deadline.C:
				goto forceDestroy
			case <-ticker.C:
			}
		}
	}
forceDestroy:
	if out, err := m.runner.Run(ctx, "destroy", id); err != nil {
		state, stateErr := m.DomainState(ctx, id)
		if stateErr == nil && (state == "shut off" || state == "missing") {
			return nil
		}
		return fmt.Errorf("virsh destroy: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) SuspendDomain(ctx context.Context, vmID string) error {
	if !validUUID(vmID) {
		return errors.New("invalid VM UUID")
	}
	id := strings.ToLower(vmID)
	state, err := m.DomainState(ctx, id)
	if err != nil {
		return err
	}
	if state == "paused" {
		return nil
	}
	if state != "running" {
		return fmt.Errorf("cannot suspend domain %s in state %q", vmID, state)
	}
	if out, err := m.runner.Run(ctx, "suspend", id); err != nil {
		return fmt.Errorf("virsh suspend: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) ResumeDomain(ctx context.Context, vmID string) error {
	if !validUUID(vmID) {
		return errors.New("invalid VM UUID")
	}
	id := strings.ToLower(vmID)
	state, err := m.DomainState(ctx, id)
	if err != nil {
		return err
	}
	if state == "running" {
		return nil
	}
	if state != "paused" {
		return fmt.Errorf("cannot resume domain %s in state %q", vmID, state)
	}
	if out, err := m.runner.Run(ctx, "resume", id); err != nil {
		return fmt.Errorf("virsh resume: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) AttachDisk(ctx context.Context, vmID, diskPath, deviceName, format string) error {
	if !validUUID(vmID) || !filepath.IsAbs(diskPath) || !validDataDeviceName(deviceName) || (format != "raw" && format != "qcow2") {
		return errors.New("invalid libvirt disk attach request")
	}
	out, err := m.runner.Run(ctx, "attach-disk", strings.ToLower(vmID), diskPath, deviceName,
		"--live", "--config", "--driver", "qemu", "--subdriver", format, "--targetbus", "virtio")
	if err != nil {
		return fmt.Errorf("virsh attach-disk: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) DetachDisk(ctx context.Context, vmID, deviceName string) error {
	if !validUUID(vmID) || !validDataDeviceName(deviceName) {
		return errors.New("invalid libvirt disk detach request")
	}
	out, err := m.runner.Run(ctx, "detach-disk", strings.ToLower(vmID), deviceName, "--live", "--config")
	if err != nil {
		return fmt.Errorf("virsh detach-disk: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) BlockResize(ctx context.Context, vmID, deviceName string, sizeBytes int64) error {
	if !validUUID(vmID) || !validDataDeviceName(deviceName) || sizeBytes <= 0 {
		return errors.New("invalid libvirt block resize request")
	}
	out, err := m.runner.Run(ctx, "blockresize", strings.ToLower(vmID), deviceName, strconv.FormatInt(sizeBytes, 10))
	if err != nil {
		return fmt.Errorf("virsh blockresize: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) FreezeFS(ctx context.Context, vmID string) error {
	if !validUUID(vmID) {
		return errors.New("invalid VM UUID")
	}
	out, err := m.runner.Run(ctx, "domfsfreeze", strings.ToLower(vmID))
	if err != nil {
		return fmt.Errorf("virsh domfsfreeze: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *LibvirtManager) ThawFS(ctx context.Context, vmID string) error {
	if !validUUID(vmID) {
		return errors.New("invalid VM UUID")
	}
	out, err := m.runner.Run(ctx, "domfsthaw", strings.ToLower(vmID))
	if err != nil {
		return fmt.Errorf("virsh domfsthaw: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func validDataDeviceName(deviceName string) bool {
	if len(deviceName) != 3 || !strings.HasPrefix(deviceName, "vd") {
		return false
	}
	c := deviceName[2]
	return c >= 'b' && c <= 'z'
}

func (m *LibvirtManager) UndefineDomain(ctx context.Context, vmID string) error {
	state, err := m.DomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state == "missing" {
		return nil
	}
	id := strings.ToLower(vmID)
	if state != "shut off" {
		if _, err := m.runner.Run(ctx, "destroy", id); err != nil {
			s2, err2 := m.DomainState(ctx, id)
			if err2 == nil && s2 != "shut off" && s2 != "missing" {
				return fmt.Errorf("virsh destroy before undefine: %w", err)
			}
		}
	}
	if out, err := m.runner.Run(ctx, "undefine", id); err != nil {
		if strings.Contains(strings.ToLower(string(out)), "nvram") {
			if out2, err2 := m.runner.Run(ctx, "undefine", id, "--nvram"); err2 == nil {
				return nil
			} else {
				s2, err3 := m.DomainState(ctx, id)
				if err3 == nil && s2 == "missing" {
					return nil
				}
				return fmt.Errorf("virsh undefine --nvram: %w (%s)", err2, strings.TrimSpace(string(out2)))
			}
		}
		s2, err2 := m.DomainState(ctx, id)
		if err2 == nil && s2 == "missing" {
			return nil
		}
		return fmt.Errorf("virsh undefine: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func validMigrateTarget(target string) bool {
	if _, err := netip.ParseAddr(target); err == nil {
		return true
	}
	if len(target) == 0 || len(target) > 253 {
		return false
	}
	if strings.ContainsAny(target, "/?#@%: \t\r\n\x00") {
		return false
	}
	labels := strings.Split(target, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if !isAlphaNum && ch != '-' {
				return false
			}
		}
	}
	return true
}

func validateMigrateURITemplate(tmpl string) error {
	if strings.ContainsAny(tmpl, " \t\r\n\x00") {
		return errors.New("invalid migration URI template")
	}
	if strings.Count(tmpl, "%s") != 1 {
		return errors.New("migration URI template must contain exactly one %s placeholder")
	}
	if !strings.HasPrefix(tmpl, "qemu+tls://") && !strings.HasPrefix(tmpl, "qemu+ssh://") && !strings.HasPrefix(tmpl, "qemu+tcp://") {
		return errors.New("migration URI template must use qemu+tls://, qemu+ssh://, or qemu+tcp://")
	}
	return nil
}

func (m *LibvirtManager) MigrateDomain(ctx context.Context, vmID, targetAddress string, live bool) error {
	targetAddress = strings.TrimSpace(targetAddress)
	if !catalog.ValidUUID(vmID) || !validMigrateTarget(targetAddress) {
		return errors.New("invalid migration target")
	}
	tmpl := strings.TrimSpace(os.Getenv("LATTICEVE_LIBVIRT_MIGRATE_URI_TEMPLATE"))
	if tmpl == "" {
		tmpl = "qemu+tcp://%s/system"
	}
	if err := validateMigrateURITemplate(tmpl); err != nil {
		return err
	}
	destURI := fmt.Sprintf(tmpl, targetAddress)
	args := []string{"migrate"}
	if live {
		args = append(args, "--live")
	}
	if strings.HasPrefix(tmpl, "qemu+tls://") {
		args = append(args, "--tls")
	}
	unsafe := !strings.EqualFold(strings.TrimSpace(os.Getenv("LATTICEVE_LIBVIRT_MIGRATE_UNSAFE")), "false")
	migrateHost := targetAddress
	if strings.Contains(migrateHost, ":") && !strings.HasPrefix(migrateHost, "[") {
		migrateHost = "[" + migrateHost + "]"
	}
	args = append(args, "--persistent", "--undefinesource")
	if unsafe {
		args = append(args, "--unsafe")
	}
	args = append(args, "--migrateuri", "tcp://"+migrateHost, strings.ToLower(vmID), destURI)
	if out, err := m.runner.Run(ctx, args...); err != nil {
		return fmt.Errorf("virsh migrate: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
