package hostagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type SystemCmdRunner struct{}

func (SystemCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

type FirecrackerDrive struct {
	DriveID  string
	HostPath string
	ReadOnly bool
}

type FirecrackerSpec struct {
	VMID        string
	CPUs        int
	MemoryBytes int64
	RootfsPath  string
	BootArgs    string
	MMDSJSON    string
	DataDrives  []FirecrackerDrive
	Interfaces  []DomainInterface
}

type FirecrackerManager struct {
	BinaryPath         string
	JailerPath         string
	ChrootBaseDir      string
	KernelPath         string
	RunDir             string
	ConsoleWrapperPath string
	Runner             CmdRunner
	AcquireLock        func(string) (*os.File, error)
	HTTPClientFactory  func(sockPath string) *http.Client
	WaitForSocket      func(ctx context.Context, sockPath string) error
	PrepareJail        func(ctx context.Context, spec FirecrackerSpec, uid, gid int) error
	CleanupJail        func(ctx context.Context, vmID string) error
}

func NewFirecrackerManager(binaryPath, kernelPath, runDir string) *FirecrackerManager {
	if strings.TrimSpace(binaryPath) == "" {
		binaryPath = "firecracker"
	}
	if strings.TrimSpace(runDir) == "" {
		runDir = "/run/latticeve/firecracker"
	}
	return &FirecrackerManager{
		BinaryPath: binaryPath,
		KernelPath: kernelPath,
		RunDir:     runDir,
		Runner:     SystemCmdRunner{},
		HTTPClientFactory: func(sockPath string) *http.Client {
			return &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
					},
				},
			}
		},
		WaitForSocket: defaultWaitForSocket,
	}
}

func defaultWaitForSocket(ctx context.Context, sockPath string) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for firecracker socket %s", sockPath)
}

func TAPName(portID string) string {
	// Linux interface names are limited to 15 characters (IFNAMSIZ-1).
	// Use 12 hex characters so UUID-backed port IDs retain 48 bits of
	// uniqueness while staying within that limit.
	clean := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(portID)), "-", "")
	hexOnly := len(clean) >= 12
	if hexOnly {
		for _, r := range clean[:12] {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				hexOnly = false
				break
			}
		}
	}
	if hexOnly {
		return "tap" + clean[:12]
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(portID))))
	return "tap" + hex.EncodeToString(sum[:6])
}

func FirecrackerUnitName(vmID string) string {
	return "latticeve-fc-" + strings.ToLower(vmID)
}

func DeterministicJailUID(vmID string) (int, int) {
	// Keep jailer UIDs in a high, otherwise-unused range and spread them over
	// a much larger space than the old 100k modulus to make collisions between
	// concurrent microVMs negligible. Stay below 2^31-1 for portability.
	sum := sha256.Sum256([]byte(strings.ToLower(vmID)))
	uid := 300000 + int(binary.BigEndian.Uint32(sum[:4])%2_000_000_000)
	return uid, uid
}

func (m *FirecrackerManager) UseJailer() bool {
	return m != nil && strings.TrimSpace(m.JailerPath) != ""
}

func (m *FirecrackerManager) chrootBaseDir() string {
	if m != nil && strings.TrimSpace(m.ChrootBaseDir) != "" {
		return strings.TrimSpace(m.ChrootBaseDir)
	}
	return "/srv/jailer"
}

func (m *FirecrackerManager) JailDir(vmID string) string {
	binName := "firecracker"
	if m != nil && strings.TrimSpace(m.BinaryPath) != "" {
		binName = filepath.Base(strings.TrimSpace(m.BinaryPath))
	}
	return filepath.Join(m.chrootBaseDir(), binName, strings.ToLower(vmID))
}

func (m *FirecrackerManager) JailRoot(vmID string) string {
	return filepath.Join(m.JailDir(vmID), "root")
}

func (m *FirecrackerManager) SocketPath(vmID string) string {
	if m.UseJailer() {
		return filepath.Join(m.JailRoot(vmID), "firecracker.socket")
	}
	return filepath.Join(m.RunDir, strings.ToLower(vmID)+".sock")
}

func (m *FirecrackerManager) VMLockPath(rootfsPath string) string {
	return filepath.Join(filepath.Dir(rootfsPath), "vm.lock")
}

func (m *FirecrackerManager) HasRunningUnit(ctx context.Context, vmID string) bool {
	if m == nil || !validUUID(vmID) {
		return false
	}
	if _, err := os.Stat(m.SocketPath(vmID)); err == nil {
		return true
	}
	if m.Runner != nil {
		if _, err := m.Runner.Run(ctx, "systemctl", "is-active", "--quiet", FirecrackerUnitName(vmID)); err == nil {
			return true
		}
	}
	return false
}

func (m *FirecrackerManager) EnsureOVSTAP(ctx context.Context, iface DomainInterface) (string, error) {
	return m.EnsureOVSTAPForUID(ctx, iface, 0, 0)
}

func (m *FirecrackerManager) EnsureOVSTAPForUID(ctx context.Context, iface DomainInterface, uid, gid int) (string, error) {
	tap := TAPName(iface.OVNPort)
	checkOwner := func() error {
		out, err := m.Runner.Run(ctx, "ovs-vsctl", "--if-exists", "get", "Interface", tap, "external_ids:iface-id")
		if err != nil {
			return nil
		}
		owner := strings.Trim(strings.TrimSpace(string(out)), `"`)
		if owner != "" && !strings.EqualFold(owner, iface.OVNPort) {
			return fmt.Errorf("tap %s is already assigned to OVN port %s", tap, owner)
		}
		return nil
	}
	if uid > 0 {
		if _, err := m.Runner.Run(ctx, "ip", "link", "show", tap); err == nil {
			if err := checkOwner(); err != nil {
				return "", err
			}
			_, _ = m.Runner.Run(ctx, "ovs-vsctl", "--if-exists", "del-port", iface.Bridge, tap)
			_, _ = m.Runner.Run(ctx, "ip", "link", "del", tap)
		}
		if out, err := m.Runner.Run(ctx, "ip", "tuntap", "add", "dev", tap, "mode", "tap",
			"user", strconv.Itoa(uid), "group", strconv.Itoa(gid)); err != nil {
			return "", fmt.Errorf("create tap %s: %w (%s)", tap, err, strings.TrimSpace(string(out)))
		}
	} else {
		if _, err := m.Runner.Run(ctx, "ip", "link", "show", tap); err != nil {
			if out, err := m.Runner.Run(ctx, "ip", "tuntap", "add", "dev", tap, "mode", "tap"); err != nil {
				return "", fmt.Errorf("create tap %s: %w (%s)", tap, err, strings.TrimSpace(string(out)))
			}
		} else if err := checkOwner(); err != nil {
			return "", err
		}
	}
	if out, err := m.Runner.Run(ctx, "ip", "link", "set", tap, "up"); err != nil {
		return "", fmt.Errorf("bring up tap %s: %w (%s)", tap, err, strings.TrimSpace(string(out)))
	}
	if out, err := m.Runner.Run(ctx, "ovs-vsctl", "--may-exist", "add-port", iface.Bridge, tap,
		"--", "set", "Interface", tap,
		"external_ids:iface-id="+iface.OVNPort,
		"external_ids:attached-mac="+strings.ToLower(iface.MACAddress),
		"external_ids:iface-status=active"); err != nil {
		return "", fmt.Errorf("attach tap %s to OVS %s: %w (%s)", tap, iface.Bridge, err, strings.TrimSpace(string(out)))
	}
	return tap, nil
}

func (m *FirecrackerManager) DeleteOVSTAP(ctx context.Context, iface DomainInterface) error {
	tap := TAPName(iface.OVNPort)
	_, _ = m.Runner.Run(ctx, "ovs-vsctl", "--if-exists", "del-port", iface.Bridge, tap)
	_, _ = m.Runner.Run(ctx, "ip", "link", "del", tap)
	return nil
}

func (m *FirecrackerManager) prepareJail(ctx context.Context, spec FirecrackerSpec, uid, gid int) error {
	if m.PrepareJail != nil {
		return m.PrepareJail(ctx, spec, uid, gid)
	}
	return m.defaultPrepareJail(ctx, spec, uid, gid)
}

func (m *FirecrackerManager) cleanupJail(ctx context.Context, vmID string) error {
	if m.CleanupJail != nil {
		return m.CleanupJail(ctx, vmID)
	}
	return m.defaultCleanupJail(ctx, vmID)
}

func (m *FirecrackerManager) defaultPrepareJail(ctx context.Context, spec FirecrackerSpec, uid, gid int) error {
	_ = m.cleanupJail(ctx, spec.VMID)
	jailRoot := m.JailRoot(spec.VMID)
	if err := os.MkdirAll(jailRoot, 0o755); err != nil {
		return err
	}
	kernelDst := filepath.Join(jailRoot, "vmlinux")
	src, err := os.Open(m.KernelPath)
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(kernelDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o444)
	if err != nil {
		_ = src.Close()
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeSrcErr := src.Close()
	closeDstErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeSrcErr != nil {
		return closeSrcErr
	}
	if closeDstErr != nil {
		return closeDstErr
	}
	if err := os.Chown(kernelDst, uid, gid); err != nil {
		return err
	}
	if err := os.Chown(spec.RootfsPath, uid, gid); err != nil {
		return err
	}
	rootfsMount := filepath.Join(jailRoot, "rootfs.ext4")
	mf, err := os.OpenFile(rootfsMount, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := mf.Close(); err != nil {
		return err
	}
	if err := os.Chown(rootfsMount, uid, gid); err != nil {
		return err
	}
	if out, err := m.Runner.Run(ctx, "mount", "--bind", spec.RootfsPath, rootfsMount); err != nil {
		return fmt.Errorf("bind mount rootfs into jail: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, d := range spec.DataDrives {
		if err := os.Chown(d.HostPath, uid, gid); err != nil {
			return err
		}
		driveMount := filepath.Join(jailRoot, "drive-"+d.DriveID+".raw")
		df, err := os.OpenFile(driveMount, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := df.Close(); err != nil {
			return err
		}
		if err := os.Chown(driveMount, uid, gid); err != nil {
			return err
		}
		if out, err := m.Runner.Run(ctx, "mount", "--bind", d.HostPath, driveMount); err != nil {
			return fmt.Errorf("bind mount data drive %s into jail: %w (%s)", d.DriveID, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (m *FirecrackerManager) defaultCleanupJail(ctx context.Context, vmID string) error {
	jailRoot := m.JailRoot(vmID)
	_, _ = m.Runner.Run(ctx, "umount", filepath.Join(jailRoot, "rootfs.ext4"))
	if matches, err := filepath.Glob(filepath.Join(jailRoot, "drive-*.raw")); err == nil {
		for _, p := range matches {
			_, _ = m.Runner.Run(ctx, "umount", p)
		}
	}
	return os.RemoveAll(m.JailDir(vmID))
}

func (m *FirecrackerManager) StartMicroVM(ctx context.Context, spec FirecrackerSpec) error {
	if m == nil || !validUUID(spec.VMID) || spec.CPUs < 1 || spec.MemoryBytes < 1<<20 ||
		!filepath.IsAbs(spec.RootfsPath) || strings.TrimSpace(m.KernelPath) == "" {
		return errors.New("invalid firecracker microVM specification")
	}
	unit := FirecrackerUnitName(spec.VMID)
	if _, err := m.Runner.Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
		return nil
	}

	lockPath := m.VMLockPath(spec.RootfsPath)
	if m.AcquireLock != nil {
		f, err := m.AcquireLock(lockPath)
		if err != nil {
			return err
		}
		if f != nil {
			_ = f.Close()
		}
	} else if _, statErr := os.Stat(filepath.Dir(spec.RootfsPath)); statErr == nil {
		f, err := AcquireExclusiveVMLock(lockPath)
		if err != nil {
			return err
		}
		_ = f.Close()
	}

	jailed := m.UseJailer()
	uid, gid := 0, 0
	if jailed {
		uid, gid = DeterministicJailUID(spec.VMID)
	}
	if !jailed || strings.TrimSpace(m.ConsoleWrapperPath) != "" {
		if err := os.MkdirAll(m.RunDir, 0755); err != nil {
			return err
		}
	}
	sockPath := m.SocketPath(spec.VMID)
	_ = os.Remove(sockPath)
	_ = os.Remove(m.ConsoleSocketPath(spec.VMID))

	tapNames := make([]string, 0, len(spec.Interfaces))
	createdIfaces := make([]DomainInterface, 0, len(spec.Interfaces))
	for _, iface := range spec.Interfaces {
		tap, err := m.EnsureOVSTAPForUID(ctx, iface, uid, gid)
		if err != nil {
			for _, prev := range createdIfaces {
				_ = m.DeleteOVSTAP(ctx, prev)
			}
			return err
		}
		tapNames = append(tapNames, tap)
		createdIfaces = append(createdIfaces, iface)
	}

	cleanupOnErr := func() {
		_, _ = m.Runner.Run(ctx, "systemctl", "stop", unit)
		for _, iface := range createdIfaces {
			_ = m.DeleteOVSTAP(ctx, iface)
		}
		if jailed {
			_ = m.cleanupJail(ctx, spec.VMID)
		}
	}

	kernelImagePath := m.KernelPath
	drivePath := spec.RootfsPath
	var childCmd []string
	if jailed {
		if err := m.prepareJail(ctx, spec, uid, gid); err != nil {
			cleanupOnErr()
			return err
		}
		kernelImagePath = "/vmlinux"
		drivePath = "/rootfs.ext4"
		childCmd = []string{
			m.JailerPath,
			"--id", strings.ToLower(spec.VMID),
			"--exec-file", m.BinaryPath,
			"--uid", strconv.Itoa(uid),
			"--gid", strconv.Itoa(gid),
			"--chroot-base-dir", m.chrootBaseDir(),
			"--", "--api-sock", "/firecracker.socket",
		}
	} else {
		childCmd = []string{m.BinaryPath, "--api-sock", sockPath}
	}
	if wrapper := strings.TrimSpace(m.ConsoleWrapperPath); wrapper != "" {
		childCmd = append([]string{wrapper, "fc-console", "--socket", m.ConsoleSocketPath(spec.VMID), "--lock", lockPath, "--"}, childCmd...)
	}
	runArgs := append([]string{
		"--unit=" + unit,
		"--description=LatticeVE Firecracker " + strings.ToLower(spec.VMID),
		"--collect",
		"--property=KillMode=control-group",
	}, childCmd...)
	if out, err := m.Runner.Run(ctx, "systemd-run", runArgs...); err != nil {
		if jailed {
			_ = m.cleanupJail(ctx, spec.VMID)
		}
		return fmt.Errorf("start firecracker unit %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}

	waitFn := m.WaitForSocket
	if waitFn == nil {
		waitFn = defaultWaitForSocket
	}
	if err := waitFn(ctx, sockPath); err != nil {
		cleanupOnErr()
		return err
	}

	client := m.HTTPClientFactory(sockPath)
	memMiB := spec.MemoryBytes >> 20
	if memMiB < 128 {
		memMiB = 128
	}
	if err := fcPutJSON(ctx, client, "/machine-config", map[string]any{
		"vcpu_count":   spec.CPUs,
		"mem_size_mib": memMiB,
	}); err != nil {
		cleanupOnErr()
		return err
	}
	bootArgs := strings.TrimSpace(spec.BootArgs)
	if bootArgs == "" {
		bootArgs = "console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init root=/dev/vda rw"
	}
	if err := fcPutJSON(ctx, client, "/boot-source", map[string]any{
		"kernel_image_path": kernelImagePath,
		"boot_args":         bootArgs,
	}); err != nil {
		cleanupOnErr()
		return err
	}
	if err := fcPutJSON(ctx, client, "/drives/rootfs", map[string]any{
		"drive_id":       "rootfs",
		"path_on_host":   drivePath,
		"is_root_device": true,
		"is_read_only":   false,
	}); err != nil {
		cleanupOnErr()
		return err
	}
	for _, d := range spec.DataDrives {
		dPath := d.HostPath
		if jailed {
			dPath = "/drive-" + d.DriveID + ".raw"
		}
		if err := fcPutJSON(ctx, client, "/drives/"+d.DriveID, map[string]any{
			"drive_id":       d.DriveID,
			"path_on_host":   dPath,
			"is_root_device": false,
			"is_read_only":   d.ReadOnly,
		}); err != nil {
			cleanupOnErr()
			return err
		}
	}
	var mmdsIfaces []string
	for i, iface := range spec.Interfaces {
		ifaceID := fmt.Sprintf("eth%d", i)
		mmdsIfaces = append(mmdsIfaces, ifaceID)
		if err := fcPutJSON(ctx, client, "/network-interfaces/"+ifaceID, map[string]any{
			"iface_id":      ifaceID,
			"host_dev_name": tapNames[i],
			"guest_mac":     strings.ToLower(iface.MACAddress),
		}); err != nil {
			cleanupOnErr()
			return err
		}
	}
	if strings.TrimSpace(spec.MMDSJSON) != "" && len(mmdsIfaces) > 0 {
		if err := fcPutJSON(ctx, client, "/mmds/config", map[string]any{
			"version":            "V2",
			"network_interfaces": mmdsIfaces,
		}); err != nil {
			cleanupOnErr()
			return err
		}
		if err := fcPutRaw(ctx, client, "/mmds", []byte(spec.MMDSJSON)); err != nil {
			cleanupOnErr()
			return err
		}
	}
	if err := fcPutJSON(ctx, client, "/actions", map[string]any{
		"action_type": "InstanceStart",
	}); err != nil {
		cleanupOnErr()
		return err
	}
	return nil
}

func (m *FirecrackerManager) StopMicroVM(ctx context.Context, vmID string, interfaces []DomainInterface) error {
	if m == nil || !validUUID(vmID) {
		return errors.New("invalid firecracker VM ID")
	}
	sockPath := m.SocketPath(vmID)
	legacySockPath := filepath.Join(m.RunDir, strings.ToLower(vmID)+".sock")
	if _, err := os.Stat(sockPath); err == nil && m.HTTPClientFactory != nil {
		client := m.HTTPClientFactory(sockPath)
		_ = fcPutJSON(ctx, client, "/actions", map[string]any{"action_type": "SendCtrlAltDel"})
	} else if m.UseJailer() {
		if _, err := os.Stat(legacySockPath); err == nil && m.HTTPClientFactory != nil {
			client := m.HTTPClientFactory(legacySockPath)
			_ = fcPutJSON(ctx, client, "/actions", map[string]any{"action_type": "SendCtrlAltDel"})
		}
	}
	unit := FirecrackerUnitName(vmID)
	_, _ = m.Runner.Run(ctx, "systemctl", "stop", unit)
	_ = os.Remove(sockPath)
	_ = os.Remove(m.ConsoleSocketPath(vmID))
	if m.UseJailer() {
		_ = os.Remove(legacySockPath)
	}
	for _, iface := range interfaces {
		_ = m.DeleteOVSTAP(ctx, iface)
	}
	if m.UseJailer() {
		_ = m.cleanupJail(ctx, vmID)
	}
	return nil
}

func (m *FirecrackerManager) PauseMicroVM(ctx context.Context, vmID string) error {
	if m == nil || !validUUID(vmID) {
		return errors.New("invalid firecracker VM ID")
	}
	client := m.HTTPClientFactory(m.SocketPath(vmID))
	return fcRequestJSON(ctx, client, http.MethodPatch, "/vm", map[string]any{"state": "Paused"})
}

func (m *FirecrackerManager) ResumeMicroVM(ctx context.Context, vmID string) error {
	if m == nil || !validUUID(vmID) {
		return errors.New("invalid firecracker VM ID")
	}
	client := m.HTTPClientFactory(m.SocketPath(vmID))
	return fcRequestJSON(ctx, client, http.MethodPatch, "/vm", map[string]any{"state": "Resumed"})
}

func (m *FirecrackerManager) AddDrive(ctx context.Context, vmID, driveID, hostPath string) error {
	if m == nil || !validUUID(vmID) || !validDataDeviceName(driveID) || !filepath.IsAbs(hostPath) {
		return errors.New("invalid firecracker drive request")
	}
	if m.UseJailer() {
		return errors.New("firecracker online drive attach is not supported with jailer enabled; stop the microVM and restart it to attach the volume")
	}
	client := m.HTTPClientFactory(m.SocketPath(vmID))
	return fcRequestJSON(ctx, client, http.MethodPut, "/drives/"+driveID, map[string]any{
		"drive_id":       driveID,
		"path_on_host":   hostPath,
		"is_root_device": false,
		"is_read_only":   false,
	})
}

func fcRequestJSON(ctx context.Context, client *http.Client, method, path string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return fcRequestRaw(ctx, client, method, path, payload)
}

func fcRequestRaw(ctx context.Context, client *http.Client, method, path string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("firecracker %s %s returned %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

func fcPutJSON(ctx context.Context, client *http.Client, path string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return fcPutRaw(ctx, client, path, payload)
}

func fcPutRaw(ctx context.Context, client *http.Client, path string, payload []byte) error {
	return fcRequestRaw(ctx, client, http.MethodPut, path, payload)
}

func InspectExt4RootDisk(pool *os.Root, expected DiskIdentity) (DiskArtifactState, error) {
	if pool == nil || !validDiskIdentity(expected) {
		return "", errors.New("invalid ext4 root disk inspection request")
	}
	name := strings.ToLower(expected.DiskID)
	info, err := pool.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return DiskMissing, nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return DiskConflict, nil
	}
	dir, err := pool.OpenRoot(name)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	metadata, err := dir.Lstat("owner.json")
	if errors.Is(err, fs.ErrNotExist) || err != nil || !metadata.Mode().IsRegular() {
		return DiskConflict, nil
	}
	file, err := dir.Open("owner.json")
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return DiskConflict, nil
	}
	var manifest diskManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil || decoder.Decode(new(any)) != io.EOF ||
		manifest.Version != 1 || !validDiskIdentity(manifest.DiskIdentity) ||
		!sameDiskIdentity(manifest.DiskIdentity, expected) {
		return DiskConflict, nil
	}
	artifact, err := dir.Lstat("rootfs.ext4")
	if errors.Is(err, fs.ErrNotExist) {
		return DiskPartial, nil
	}
	if err != nil {
		return "", err
	}
	if !artifact.Mode().IsRegular() {
		return DiskConflict, nil
	}
	if artifact.Size() != expected.SizeBytes {
		return DiskPartial, nil
	}
	return DiskPresent, nil
}

func StageExt4RootDisk(ctx context.Context, pool *os.Root, identity DiskIdentity, source io.Reader, sourceBytes int64, digest [sha256.Size]byte) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("ext4 template staging requires a deadline")
	}
	if pool == nil || !validDiskIdentity(identity) || source == nil || sourceBytes <= 0 || sourceBytes > identity.SizeBytes {
		return errors.New("invalid ext4 root disk staging request")
	}
	return WithLocalDiskLock(pool, identity.DiskID, func() error {
		state, err := initializeRootDiskLocked(pool, identity)
		if err != nil {
			return err
		}
		if state != DiskPartial && state != DiskMissing {
			return fmt.Errorf("unexpected root disk state %s", state)
		}
		name := strings.ToLower(identity.DiskID)
		dir, err := pool.OpenRoot(name)
		if err != nil {
			return err
		}
		defer dir.Close()
		if _, err := dir.Lstat("rootfs.ext4"); err == nil {
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}

		tmpName := ".ext4-tmp-" + rand.Text()
		file, err := dir.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer dir.Remove(tmpName)
		defer file.Close()

		if err := copyVerifiedRawTemplate(ctx, file, source, sourceBytes, digest); err != nil {
			return err
		}
		if err := file.Truncate(identity.SizeBytes); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		if err := dir.Link(tmpName, "rootfs.ext4"); err != nil {
			return err
		}
		return syncDiskDirectory(dir)
	})
}

func (e *VMExecutor) executeFirecracker(ctx context.Context, pool *os.Root, poolPath string, identity DiskIdentity, task catalog.HostVMTask) error {
	if e.Firecracker == nil {
		return errors.New("firecracker runtime is not configured on this host")
	}
	rootfsPath := filepath.Join(poolPath, strings.ToLower(task.DiskID), "rootfs.ext4")
	ifaces := make([]DomainInterface, 0, len(task.Interfaces))
	for _, iface := range task.Interfaces {
		ifaces = append(ifaces, DomainInterface{
			Bridge:     iface.Bridge,
			MACAddress: iface.MACAddress,
			OVNPort:    iface.OVNPort,
		})
	}
	switch task.Action {
	case "create":
		state, err := InspectExt4RootDisk(pool, identity)
		if err != nil {
			return err
		}
		if state == DiskPresent {
			return nil
		}
		if state == DiskConflict || state == DiskInvalidImage {
			return fmt.Errorf("cannot provision ext4 root disk %s in state %s", identity.DiskID, state)
		}
		if e.Templates == nil || task.TemplateID == "" || task.RawSizeBytes <= 0 {
			return errors.New("firecracker create requires ext4 template metadata and downloader")
		}
		digestBytes, err := hex.DecodeString(task.RawSHA256)
		if err != nil || len(digestBytes) != sha256.Size {
			return errors.New("invalid template SHA-256 digest")
		}
		var digest [sha256.Size]byte
		copy(digest[:], digestBytes)
		importCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		rc, err := e.Templates.OpenRawTemplate(importCtx, task.TemplateID)
		if err != nil {
			return err
		}
		defer rc.Close()
		return StageExt4RootDisk(importCtx, pool, identity, rc, task.RawSizeBytes, digest)
	case "start":
		state, err := InspectExt4RootDisk(pool, identity)
		if err != nil {
			return err
		}
		if state != DiskPresent {
			return fmt.Errorf("ext4 root disk %s is not ready (state=%s)", task.DiskID, state)
		}
		dataDrives := make([]FirecrackerDrive, 0, len(task.DataVolumes))
		for _, vol := range task.DataVolumes {
			if vol.Format != "" && vol.Format != "raw" {
				return fmt.Errorf("firecracker data volume %s must use raw format (got %s)", vol.VolumeID, vol.Format)
			}
			volPath, err := e.ensureDataVolume(ctx, task.ProjectID, vol)
			if err != nil {
				return err
			}
			dataDrives = append(dataDrives, FirecrackerDrive{
				DriveID:  vol.DeviceName,
				HostPath: volPath,
				ReadOnly: false,
			})
		}
		return e.Firecracker.StartMicroVM(ctx, FirecrackerSpec{
			VMID:        task.VMID,
			CPUs:        task.CPUs,
			MemoryBytes: task.MemoryBytes,
			RootfsPath:  rootfsPath,
			BootArgs:    task.BootArgs,
			MMDSJSON:    task.MMDSJSON,
			DataDrives:  dataDrives,
			Interfaces:  ifaces,
		})
	case "stop":
		return e.Firecracker.StopMicroVM(ctx, task.VMID, ifaces)
	case "delete":
		if err := e.Firecracker.StopMicroVM(ctx, task.VMID, ifaces); err != nil {
			return err
		}
		return WithLocalDiskLock(pool, identity.DiskID, func() error {
			state, err := InspectExt4RootDisk(pool, identity)
			if err != nil {
				return err
			}
			if state == DiskMissing {
				return nil
			}
			if state == DiskConflict {
				return ErrDiskOwnershipConflict
			}
			name := strings.ToLower(identity.DiskID)
			dir, err := pool.OpenRoot(name)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			_ = dir.Remove("rootfs.ext4")
			_ = dir.Remove("owner.json")
			_ = dir.Remove("vm.lock")
			_ = dir.Close()
			if err := pool.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return syncDiskDirectory(pool)
		})
	default:
		return fmt.Errorf("unsupported VM action %q", task.Action)
	}
}
