package hostagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	VMID         string
	Architecture string
	CPUs         int
	MemoryBytes  int64
	RootfsPath   string
	KernelPath   string
	BootArgs     string
	MMDSJSON     string
	DataDrives   []FirecrackerDrive
	Interfaces   []DomainInterface
}

func defaultFirecrackerBootArgs(arch string) string {
	if strings.EqualFold(strings.TrimSpace(arch), "arm64") {
		return "console=ttyAMA0 panic=1 init=/sbin/init root=/dev/vda rw"
	}
	return "console=ttyS0 reboot=k panic=1 pci=off init=/sbin/init root=/dev/vda rw"
}

func (m *FirecrackerManager) effectiveKernelPath(spec FirecrackerSpec) string {
	if p := strings.TrimSpace(spec.KernelPath); p != "" {
		return p
	}
	return strings.TrimSpace(m.KernelPath)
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
	WaitForLockReady   func(ctx context.Context, lockReadyPath string) error
	WaitForSocket      func(ctx context.Context, sockPath string) error
	PrepareJail             func(ctx context.Context, spec FirecrackerSpec, uid, gid int) error
	CleanupJail             func(ctx context.Context, vmID string) error
	CheckHostMountNamespace func() error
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
		WaitForLockReady: defaultWaitForLockReady,
		WaitForSocket:    defaultWaitForSocket,
	}
}

func defaultWaitForLockReady(ctx context.Context, path string) error {
	return waitForLockReady(ctx, path, 5*time.Second)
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

const firecrackerCleanupTimeout = 10 * time.Second

func (m *FirecrackerManager) cmdRunner() CmdRunner {
	if m != nil && m.Runner != nil {
		return m.Runner
	}
	return SystemCmdRunner{}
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

func (m *FirecrackerManager) interfaceStatePath(vmID string) string {
	return filepath.Join(m.RunDir, strings.ToLower(vmID)+".interfaces.json")
}

func (m *FirecrackerManager) saveInterfaceState(vmID string, interfaces []DomainInterface) error {
	if m == nil || !validUUID(vmID) {
		return errors.New("invalid firecracker VM ID")
	}
	if strings.TrimSpace(m.RunDir) == "" {
		return errors.New("firecracker run directory is not configured")
	}
	if err := os.MkdirAll(m.RunDir, 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(interfaces)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.RunDir, "."+strings.ToLower(vmID)+".interfaces-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, m.interfaceStatePath(vmID)); err != nil {
		return err
	}
	return syncDirPath(m.RunDir)
}

func (m *FirecrackerManager) loadInterfaceState(vmID string) ([]DomainInterface, error) {
	if m == nil || strings.TrimSpace(m.RunDir) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(m.interfaceStatePath(vmID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var interfaces []DomainInterface
	if err := json.Unmarshal(data, &interfaces); err != nil {
		return nil, err
	}
	return interfaces, nil
}

func (m *FirecrackerManager) removeInterfaceState(vmID string) {
	if m != nil && strings.TrimSpace(m.RunDir) != "" {
		_ = os.Remove(m.interfaceStatePath(vmID))
	}
}

func (m *FirecrackerManager) markOVSTAPOwner(ctx context.Context, vmID string, iface DomainInterface) error {
	tap := TAPName(iface.OVNPort)
	args := []string{"set", "Interface", tap, "external_ids:latticeve-vm-id=" + strings.ToLower(vmID)}
	if strings.TrimSpace(iface.Bridge) != "" {
		args = append(args, "external_ids:latticeve-bridge="+iface.Bridge)
	}
	if out, err := m.cmdRunner().Run(ctx, "ovs-vsctl", args...); err != nil {
		return fmt.Errorf("mark tap %s ownership: %w (%s)", tap, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseOVSExternalIDs(raw any) map[string]string {
	values := make(map[string]string)
	outer, ok := raw.([]any)
	if !ok || len(outer) != 2 {
		return values
	}
	if kind, _ := outer[0].(string); kind != "map" {
		return values
	}
	entries, ok := outer[1].([]any)
	if !ok {
		return values
	}
	for _, entry := range entries {
		pair, ok := entry.([]any)
		if !ok || len(pair) != 2 {
			continue
		}
		key, _ := pair[0].(string)
		value, _ := pair[1].(string)
		if key != "" {
			values[key] = value
		}
	}
	return values
}

func (m *FirecrackerManager) discoverVMInterfaces(ctx context.Context, vmID string) []DomainInterface {
	out, err := m.cmdRunner().Run(ctx, "ovs-vsctl", "--format=json", "--columns=name,external_ids", "list", "Interface")
	if err != nil {
		return nil
	}
	var table struct {
		Headings []string `json:"headings"`
		Data     [][]any  `json:"data"`
	}
	if err := json.Unmarshal(out, &table); err != nil {
		return nil
	}
	nameIdx, extIdx := -1, -1
	for i, h := range table.Headings {
		switch h {
		case "name":
			nameIdx = i
		case "external_ids":
			extIdx = i
		}
	}
	if nameIdx < 0 || extIdx < 0 {
		return nil
	}
	var interfaces []DomainInterface
	for _, row := range table.Data {
		if len(row) <= nameIdx || len(row) <= extIdx {
			continue
		}
		rowName, _ := row[nameIdx].(string)
		ids := parseOVSExternalIDs(row[extIdx])
		if !strings.EqualFold(ids["latticeve-vm-id"], vmID) {
			continue
		}
		iface := DomainInterface{
			Bridge:     ids["latticeve-bridge"],
			MACAddress: ids["attached-mac"],
			OVNPort:    ids["iface-id"],
		}
		if strings.TrimSpace(iface.OVNPort) == "" || TAPName(iface.OVNPort) != rowName {
			continue
		}
		interfaces = append(interfaces, iface)
	}
	return interfaces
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
	args := []string{"--if-exists", "del-port"}
	if strings.TrimSpace(iface.Bridge) != "" {
		args = append(args, iface.Bridge)
	}
	args = append(args, tap)
	_, _ = m.cmdRunner().Run(ctx, "ovs-vsctl", args...)
	_, _ = m.cmdRunner().Run(ctx, "ip", "link", "del", tap)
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

func checkMountNamespaceIDs(selfNS, pid1NS string) error {
	if selfNS == "" || pid1NS == "" || selfNS == pid1NS {
		return nil
	}
	return fmt.Errorf("firecracker jailer requires host mount namespace (agent %s != PID 1 %s): remove mount-namespace sandboxing directives such as ProtectHome, ProtectKernelModules, and ProtectKernelLogs from latticeve-agent.service", selfNS, pid1NS)
}

func defaultCheckHostMountNamespace() error {
	selfNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return nil
	}
	pid1NS, err := os.Readlink("/proc/1/ns/mnt")
	if err != nil {
		return nil
	}
	return checkMountNamespaceIDs(selfNS, pid1NS)
}

func (m *FirecrackerManager) defaultPrepareJail(ctx context.Context, spec FirecrackerSpec, uid, gid int) error {
	checkMountNS := m.CheckHostMountNamespace
	if checkMountNS == nil {
		checkMountNS = defaultCheckHostMountNamespace
	}
	if err := checkMountNS(); err != nil {
		return err
	}
	if err := m.cleanupJail(ctx, spec.VMID); err != nil {
		return fmt.Errorf("clean previous firecracker jail: %w", err)
	}
	jailDir := m.JailDir(spec.VMID)
	if _, err := os.Lstat(jailDir); err == nil {
		return fmt.Errorf("firecracker jail directory %s still exists after cleanup", jailDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	jailRoot := m.JailRoot(spec.VMID)
	if err := os.MkdirAll(jailRoot, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(jailRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	src, err := os.Open(m.effectiveKernelPath(spec))
	if err != nil {
		return err
	}
	dst, err := root.OpenFile("vmlinux", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		_ = src.Close()
		return err
	}
	_, copyErr := io.Copy(dst, src)
	chownErr := dst.Chown(uid, gid)
	closeSrcErr := src.Close()
	closeDstErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if chownErr != nil {
		return chownErr
	}
	if closeSrcErr != nil {
		return closeSrcErr
	}
	if closeDstErr != nil {
		return closeDstErr
	}
	if err := os.Chown(spec.RootfsPath, uid, gid); err != nil {
		return err
	}
	mf, err := root.OpenFile("rootfs.ext4", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	mfChownErr := mf.Chown(uid, gid)
	mfCloseErr := mf.Close()
	if mfChownErr != nil {
		return mfChownErr
	}
	if mfCloseErr != nil {
		return mfCloseErr
	}
	rootfsMount := filepath.Join(jailRoot, "rootfs.ext4")
	if out, err := m.cmdRunner().Run(ctx, "mount", "--bind", spec.RootfsPath, rootfsMount); err != nil {
		return fmt.Errorf("bind mount rootfs into jail: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, d := range spec.DataDrives {
		if !validDataDeviceName(d.DriveID) || !filepath.IsAbs(d.HostPath) {
			return fmt.Errorf("invalid firecracker data drive %q", d.DriveID)
		}
		if err := os.Chown(d.HostPath, uid, gid); err != nil {
			return err
		}
		driveName := "drive-" + d.DriveID + ".raw"
		df, err := root.OpenFile(driveName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		dfChownErr := df.Chown(uid, gid)
		dfCloseErr := df.Close()
		if dfChownErr != nil {
			return dfChownErr
		}
		if dfCloseErr != nil {
			return dfCloseErr
		}
		driveMount := filepath.Join(jailRoot, driveName)
		if out, err := m.cmdRunner().Run(ctx, "mount", "--bind", d.HostPath, driveMount); err != nil {
			return fmt.Errorf("bind mount data drive %s into jail: %w (%s)", d.DriveID, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func isUmountIgnorableError(out []byte, err error) bool {
	if err == nil {
		return true
	}
	lower := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(lower, "not mounted") ||
		strings.Contains(lower, "no mount point specified") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "does not exist")
}

func (m *FirecrackerManager) defaultCleanupJail(ctx context.Context, vmID string) error {
	jailRoot := m.JailRoot(vmID)
	rootfsMount := filepath.Join(jailRoot, "rootfs.ext4")
	if _, statErr := os.Lstat(rootfsMount); statErr == nil {
		if out, err := m.cmdRunner().Run(ctx, "umount", rootfsMount); !isUmountIgnorableError(out, err) {
			return fmt.Errorf("umount %s: %w (%s)", rootfsMount, err, strings.TrimSpace(string(out)))
		}
	}
	if matches, err := filepath.Glob(filepath.Join(jailRoot, "drive-*.raw")); err == nil {
		for _, p := range matches {
			if out, err := m.cmdRunner().Run(ctx, "umount", p); !isUmountIgnorableError(out, err) {
				return fmt.Errorf("umount %s: %w (%s)", p, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return os.RemoveAll(m.JailDir(vmID))
}

func (m *FirecrackerManager) StartMicroVM(ctx context.Context, spec FirecrackerSpec) error {
	if m == nil || !validUUID(spec.VMID) || spec.CPUs < 1 || spec.MemoryBytes < 1<<20 ||
		!filepath.IsAbs(spec.RootfsPath) || m.effectiveKernelPath(spec) == "" {
		return errors.New("invalid firecracker microVM specification")
	}
	for _, d := range spec.DataDrives {
		if !validDataDeviceName(d.DriveID) || !filepath.IsAbs(d.HostPath) {
			return fmt.Errorf("invalid firecracker data drive %q", d.DriveID)
		}
	}
	unit := FirecrackerUnitName(spec.VMID)
	if _, err := m.cmdRunner().Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
		if err := m.verifyRunningConfig(ctx, spec); err == nil {
			return nil
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), firecrackerCleanupTimeout)
		stopErr := m.stopMicroVM(cleanupCtx, spec.VMID, nil)
		cancel()
		if stopErr != nil {
			return fmt.Errorf("firecracker unit %s is active with incomplete or mismatched configuration and could not be stopped: %w", unit, stopErr)
		}
	}

	if strings.TrimSpace(m.ConsoleWrapperPath) == "" {
		return errors.New("firecracker console wrapper path is required to hold exclusive VM disk lock")
	}
	lockPath := m.VMLockPath(spec.RootfsPath)
	var startLockFile *os.File
	if _, statErr := os.Stat(filepath.Dir(spec.RootfsPath)); statErr == nil {
		sf, err := AcquireExclusiveVMLock(lockPath + ".start")
		if err != nil {
			return err
		}
		startLockFile = sf
		defer startLockFile.Close()
	}
	var lockFile *os.File
	releaseLock := func() {
		if lockFile != nil {
			_ = lockFile.Close()
			lockFile = nil
		}
	}
	if m.AcquireLock != nil {
		f, err := m.AcquireLock(lockPath)
		if err != nil {
			return err
		}
		lockFile = f
	} else if _, statErr := os.Stat(filepath.Dir(spec.RootfsPath)); statErr == nil {
		f, err := AcquireExclusiveVMLock(lockPath)
		if err != nil {
			return err
		}
		lockFile = f
	}
	defer releaseLock()

	jailed := m.UseJailer()
	uid, gid := 0, 0
	if jailed {
		uid, gid = DeterministicJailUID(spec.VMID)
	}
	if err := os.MkdirAll(m.RunDir, 0o700); err != nil {
		return err
	}
	sockPath := m.SocketPath(spec.VMID)
	_ = os.Remove(sockPath)
	_ = os.Remove(m.ConsoleSocketPath(spec.VMID))

	rollbackTAPs := func(ifaces []DomainInterface) {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), firecrackerCleanupTimeout)
		defer rbCancel()
		for _, prev := range ifaces {
			_ = m.DeleteOVSTAP(rbCtx, prev)
		}
	}
	tapNames := make([]string, 0, len(spec.Interfaces))
	createdIfaces := make([]DomainInterface, 0, len(spec.Interfaces))
	for _, iface := range spec.Interfaces {
		tap, err := m.EnsureOVSTAPForUID(ctx, iface, uid, gid)
		if err != nil {
			rollbackTAPs(createdIfaces)
			return err
		}
		if err := m.markOVSTAPOwner(ctx, spec.VMID, iface); err != nil {
			rollbackTAPs(append(createdIfaces, iface))
			return err
		}
		tapNames = append(tapNames, tap)
		createdIfaces = append(createdIfaces, iface)
	}
	if err := m.saveInterfaceState(spec.VMID, createdIfaces); err != nil {
		rollbackTAPs(createdIfaces)
		if jailed {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), firecrackerCleanupTimeout)
			_ = m.cleanupJail(rbCtx, spec.VMID)
			rbCancel()
		}
		return fmt.Errorf("persist firecracker interface state: %w", err)
	}

	cleanupOnErr := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = m.stopMicroVM(cleanupCtx, spec.VMID, createdIfaces)
	}

	kernelImagePath, drivePath := m.vmImagePaths(spec)
	var childCmd []string
	if jailed {
		if err := m.prepareJail(ctx, spec, uid, gid); err != nil {
			cleanupOnErr()
			return err
		}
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
	lockReadyPath := m.LockReadyPath(spec.VMID)
	_ = os.Remove(lockReadyPath)
	if wrapper := strings.TrimSpace(m.ConsoleWrapperPath); wrapper != "" {
		childCmd = append([]string{wrapper, "fc-console", "--socket", m.ConsoleSocketPath(spec.VMID), "--lock", lockPath, "--lock-ready", lockReadyPath, "--"}, childCmd...)
	}
	runArgs := append([]string{
		"--unit=" + unit,
		"--description=LatticeVE Firecracker " + strings.ToLower(spec.VMID),
		"--collect",
		"--property=KillMode=control-group",
	}, childCmd...)
	if out, err := m.cmdRunner().Run(ctx, "systemd-run", runArgs...); err != nil {
		releaseLock()
		cleanupOnErr()
		return fmt.Errorf("start firecracker unit %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	// Release the parent setup lock so the fc-console wrapper can immediately
	// acquire it; startLockFile remains held until lock acquisition is confirmed.
	releaseLock()

	lockReadyFn := m.WaitForLockReady
	if lockReadyFn == nil {
		lockReadyFn = defaultWaitForLockReady
	}
	if err := lockReadyFn(ctx, lockReadyPath); err != nil {
		cleanupOnErr()
		return fmt.Errorf("firecracker console wrapper did not confirm VM lock acquisition: %w", err)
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
		bootArgs = defaultFirecrackerBootArgs(spec.Architecture)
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
	timeout := 30 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > timeout {
			timeout = rem
		}
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	return m.stopMicroVM(cleanupCtx, vmID, interfaces)
}

func (m *FirecrackerManager) unitInactive(ctx context.Context, unit string) (bool, error) {
	runner := m.cmdRunner()
	if _, err := runner.Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
		return false, nil
	}
	out, err := runner.Run(ctx, "systemctl", "show", "--property=ActiveState", "--value", unit)
	if err != nil {
		return false, fmt.Errorf("systemctl show %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	switch strings.ToLower(strings.TrimSpace(string(out))) {
	case "", "inactive", "failed", "unknown":
		return true, nil
	default:
		return false, nil
	}
}

func (m *FirecrackerManager) stopMicroVM(ctx context.Context, vmID string, interfaces []DomainInterface) error {
	runner := m.cmdRunner()
	sockPath := m.SocketPath(vmID)
	legacySockPath := filepath.Join(m.RunDir, strings.ToLower(vmID)+".sock")
	if m.HTTPClientFactory != nil {
		cadCtx, cadCancel := context.WithTimeout(ctx, 2*time.Second)
		if _, err := os.Stat(sockPath); err == nil {
			client := m.HTTPClientFactory(sockPath)
			_ = fcPutJSON(cadCtx, client, "/actions", map[string]any{"action_type": "SendCtrlAltDel"})
		} else if m.UseJailer() {
			if _, err := os.Stat(legacySockPath); err == nil {
				client := m.HTTPClientFactory(legacySockPath)
				_ = fcPutJSON(cadCtx, client, "/actions", map[string]any{"action_type": "SendCtrlAltDel"})
			}
		}
		cadCancel()
	}
	if persisted, err := m.loadInterfaceState(vmID); err == nil && len(persisted) > 0 {
		seen := make(map[string]bool, len(interfaces)+len(persisted))
		merged := make([]DomainInterface, 0, len(interfaces)+len(persisted))
		for _, iface := range interfaces {
			tap := TAPName(iface.OVNPort)
			if !seen[tap] {
				seen[tap] = true
				merged = append(merged, iface)
			}
		}
		for _, iface := range persisted {
			tap := TAPName(iface.OVNPort)
			if !seen[tap] {
				seen[tap] = true
				merged = append(merged, iface)
			}
		}
		interfaces = merged
	} else if len(interfaces) == 0 {
		interfaces = m.discoverVMInterfaces(ctx, vmID)
	}
	unit := FirecrackerUnitName(vmID)
	out, stopErr := runner.Run(ctx, "systemctl", "stop", unit)
	inactive, verifyErr := m.unitInactive(ctx, unit)
	if !inactive {
		if stopErr != nil {
			return fmt.Errorf("stop firecracker unit %s: %w (%s)", unit, stopErr, strings.TrimSpace(string(out)))
		}
		if verifyErr != nil {
			return fmt.Errorf("verify firecracker unit %s stopped: %w", unit, verifyErr)
		}
		return fmt.Errorf("firecracker unit %s is still active after stop", unit)
	}
	_ = os.Remove(sockPath)
	_ = os.Remove(m.ConsoleSocketPath(vmID))
	_ = os.Remove(m.LockReadyPath(vmID))
	if m.UseJailer() {
		_ = os.Remove(legacySockPath)
	}
	for _, iface := range interfaces {
		_ = m.DeleteOVSTAP(ctx, iface)
	}
	if m.UseJailer() {
		_ = m.cleanupJail(ctx, vmID)
	}
	m.removeInterfaceState(vmID)
	return nil
}

func (m *FirecrackerManager) verifyRunningConfig(ctx context.Context, spec FirecrackerSpec) error {
	if m.HTTPClientFactory == nil {
		return errors.New("firecracker API client is not configured")
	}
	sockPath := m.SocketPath(spec.VMID)
	if _, err := os.Stat(sockPath); err != nil {
		return fmt.Errorf("firecracker socket %s is not available: %w", sockPath, err)
	}
	client := m.HTTPClientFactory(sockPath)
	infoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	if err != nil {
		return err
	}
	infoResp, err := client.Do(infoReq)
	if err != nil {
		return err
	}
	infoBody, infoReadErr := io.ReadAll(io.LimitReader(infoResp.Body, 64*1024))
	_ = infoResp.Body.Close()
	if infoResp.StatusCode < 200 || infoResp.StatusCode >= 300 {
		return fmt.Errorf("firecracker GET / returned %s: %s", infoResp.Status, strings.TrimSpace(string(infoBody)))
	}
	if infoReadErr != nil {
		return infoReadErr
	}
	var instInfo struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(infoBody, &instInfo); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/vm/config", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("firecracker GET /vm/config returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("firecracker vm config response too large")
	}
	var cfg struct {
		BootSource *struct {
			KernelImagePath string `json:"kernel_image_path"`
			BootArgs        string `json:"boot_args"`
		} `json:"boot-source"`
		MachineConfig *struct {
			VCPUCount  int `json:"vcpu_count"`
			MemSizeMib int `json:"mem_size_mib"`
		} `json:"machine-config"`
		Drives []struct {
			DriveID      string `json:"drive_id"`
			PathOnHost   string `json:"path_on_host"`
			IsRootDevice bool   `json:"is_root_device"`
			IsReadOnly   bool   `json:"is_read_only"`
		} `json:"drives"`
		NetworkInterfaces []struct {
			IfaceID     string `json:"iface_id"`
			HostDevName string `json:"host_dev_name"`
			GuestMAC    string `json:"guest_mac"`
		} `json:"network-interfaces"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	kernelImagePath, drivePath := m.vmImagePaths(spec)
	memMiB := spec.MemoryBytes >> 20
	if memMiB < 128 {
		memMiB = 128
	}
	expectedBootArgs := strings.TrimSpace(spec.BootArgs)
	if expectedBootArgs == "" {
		expectedBootArgs = defaultFirecrackerBootArgs(spec.Architecture)
	}
	if cfg.BootSource == nil || cfg.BootSource.KernelImagePath != kernelImagePath {
		return errors.New("firecracker boot source does not match requested configuration")
	}
	if cfg.BootSource.BootArgs != "" && cfg.BootSource.BootArgs != expectedBootArgs {
		return errors.New("firecracker boot_args do not match requested configuration")
	}
	if cfg.MachineConfig == nil || cfg.MachineConfig.VCPUCount != spec.CPUs || int64(cfg.MachineConfig.MemSizeMib) != memMiB {
		return errors.New("firecracker machine configuration does not match requested configuration")
	}
	if len(cfg.Drives) != 1+len(spec.DataDrives) {
		return errors.New("firecracker drive count does not match requested configuration")
	}
	rootFound := false
	for _, d := range cfg.Drives {
		if d.DriveID == "rootfs" {
			if !d.IsRootDevice || d.PathOnHost != drivePath || d.IsReadOnly {
				return errors.New("firecracker root drive does not match requested configuration")
			}
			rootFound = true
		}
	}
	if !rootFound {
		return errors.New("firecracker root drive is not configured")
	}
	for _, expected := range spec.DataDrives {
		found := false
		expectedPath := expected.HostPath
		if m.UseJailer() {
			expectedPath = "/drive-" + expected.DriveID + ".raw"
		}
		for _, d := range cfg.Drives {
			if d.DriveID == expected.DriveID {
				found = d.PathOnHost == expectedPath && d.IsReadOnly == expected.ReadOnly && !d.IsRootDevice
				break
			}
		}
		if !found {
			return fmt.Errorf("firecracker data drive %s does not match requested configuration", expected.DriveID)
		}
	}
	if len(cfg.NetworkInterfaces) != len(spec.Interfaces) {
		return errors.New("firecracker network interfaces do not match requested configuration")
	}
	for i, iface := range spec.Interfaces {
		expected := cfg.NetworkInterfaces[i]
		if expected.IfaceID != fmt.Sprintf("eth%d", i) || expected.HostDevName != TAPName(iface.OVNPort) ||
			!strings.EqualFold(expected.GuestMAC, iface.MACAddress) {
			return fmt.Errorf("firecracker network interface %d does not match requested configuration", i)
		}
	}
	switch instInfo.State {
	case "Running":
		return nil
	case "Paused":
		return fcRequestJSON(ctx, client, http.MethodPatch, "/vm", map[string]any{"state": "Resumed"})
	default:
		return fmt.Errorf("firecracker instance state is %q, want Running", instInfo.State)
	}
}

func (m *FirecrackerManager) vmImagePaths(spec FirecrackerSpec) (kernelImagePath, drivePath string) {
	if m.UseJailer() {
		return "/vmlinux", "/rootfs.ext4"
	}
	return m.effectiveKernelPath(spec), spec.RootfsPath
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
		if _, err := initializeRootDiskLocked(pool, identity); err != nil {
			return err
		}
		ext4State, err := InspectExt4RootDisk(pool, identity)
		if err != nil {
			return err
		}
		name := strings.ToLower(identity.DiskID)
		dir, err := pool.OpenRoot(name)
		if err != nil {
			return err
		}
		defer dir.Close()
		switch ext4State {
		case DiskPresent:
			return nil
		case DiskPartial:
			if err := dir.Remove("rootfs.ext4"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err := syncDiskDirectory(dir); err != nil {
				return err
			}
		case DiskMissing:
		default:
			return fmt.Errorf("cannot stage ext4 root disk %s in state %s", identity.DiskID, ext4State)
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
	if (task.Firmware != "" && task.Firmware != "bios") || task.TPMEnabled {
		return errors.New("UEFI firmware and vTPM are only supported for KVM (libvirt) VMs, not Firecracker")
	}
	if len(task.PCIDevices) > 0 {
		return errors.New("PCI/GPU passthrough is only supported for KVM (libvirt) VMs, not Firecracker")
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
			if _, err := e.ensureFirecrackerKernel(ctx, task); err != nil {
				return err
			}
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
		if err := StageExt4RootDisk(importCtx, pool, identity, rc, task.RawSizeBytes, digest); err != nil {
			return err
		}
		_, err = e.ensureFirecrackerKernel(importCtx, task)
		return err
	case "start":
		state, err := InspectExt4RootDisk(pool, identity)
		if err != nil {
			return err
		}
		if state != DiskPresent {
			return fmt.Errorf("ext4 root disk %s is not ready (state=%s)", task.DiskID, state)
		}
		kernelPath, err := e.ensureFirecrackerKernel(ctx, task)
		if err != nil {
			return err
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
			VMID:         task.VMID,
			Architecture: task.Architecture,
			CPUs:         task.CPUs,
			MemoryBytes:  task.MemoryBytes,
			RootfsPath:   rootfsPath,
			KernelPath:   kernelPath,
			BootArgs:     task.BootArgs,
			MMDSJSON:     task.MMDSJSON,
			DataDrives:   dataDrives,
			Interfaces:   ifaces,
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
			_ = dir.Remove("vm.lock.start")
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

const maxAgentKernelBytes = 256 << 20

func (e *VMExecutor) kernelCacheDir() string {
	if d := strings.TrimSpace(e.KernelCacheDir); d != "" {
		return d
	}
	if e.Firecracker != nil {
		if kp := strings.TrimSpace(e.Firecracker.KernelPath); kp != "" {
			return filepath.Join(filepath.Dir(kp), "kernels")
		}
	}
	return "/var/lib/latticeve/firecracker/kernels"
}

// ensureFirecrackerKernel guarantees the template's Firecracker guest kernel
// (x86_64 vmlinux or arm64 Image) is cached locally and SHA-256 verified before
// launching a microVM. Returns "" when the task does not specify a template
// kernel, causing FirecrackerManager to fall back to LATTICEVE_FIRECRACKER_KERNEL.
func (e *VMExecutor) ensureFirecrackerKernel(ctx context.Context, task catalog.HostVMTask) (string, error) {
	shaHex := strings.ToLower(strings.TrimSpace(task.KernelSHA256))
	if shaHex == "" {
		return "", nil
	}
	expectedBytes, err := hex.DecodeString(shaHex)
	if err != nil || len(expectedBytes) != sha256.Size {
		return "", errors.New("invalid template kernel SHA-256 digest")
	}
	cacheDir := e.kernelCacheDir()
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", fmt.Errorf("create firecracker kernel cache directory: %w", err)
	}
	lockFile, err := AcquireExclusiveVMLock(filepath.Join(cacheDir, shaHex+".lock"))
	if err != nil {
		return "", fmt.Errorf("lock firecracker kernel cache %s: %w", shaHex, err)
	}
	defer lockFile.Close()

	root, err := os.OpenRoot(cacheDir)
	if err != nil {
		return "", fmt.Errorf("open firecracker kernel cache: %w", err)
	}
	defer root.Close()

	finalName := shaHex + ".vmlinux"
	sidecarName := shaHex + ".sha256"
	fullPath := filepath.Join(cacheDir, finalName)

	if info, statErr := root.Stat(finalName); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
		if kernelSidecarMatches(root, sidecarName, shaHex, info) {
			return fullPath, nil
		}
		if verifyCachedKernelDigest(root, finalName, expectedBytes) {
			_ = writeKernelSidecar(root, sidecarName, shaHex, info)
			return fullPath, nil
		}
		_ = root.Remove(finalName)
		_ = root.Remove(sidecarName)
	}

	kd, ok := e.Templates.(KernelDownloader)
	if !ok || !catalog.ValidUUID(task.TemplateID) {
		return "", errors.New("template kernel downloader is not configured")
	}
	dlCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	rc, err := kd.OpenTemplateKernel(dlCtx, task.TemplateID)
	if err != nil {
		return "", err
	}
	defer rc.Close()

	tmpName := ".kernel-" + rand.Text()
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o644)
	if err != nil {
		return "", err
	}
	defer root.Remove(tmpName)
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(rc, maxAgentKernelBytes+1))
	if err != nil {
		_ = f.Close()
		return "", err
	}
	if n == 0 || n > maxAgentKernelBytes {
		_ = f.Close()
		return "", fmt.Errorf("template kernel size %d is invalid", n)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare(hasher.Sum(nil), expectedBytes) != 1 {
		return "", errors.New("downloaded template kernel SHA-256 mismatch")
	}
	if err := root.Rename(tmpName, finalName); err != nil {
		return "", err
	}
	_ = syncDiskDirectory(root)
	if info, statErr := root.Stat(finalName); statErr == nil {
		_ = writeKernelSidecar(root, sidecarName, shaHex, info)
	}
	return fullPath, nil
}

func kernelSidecarMatches(root *os.Root, sidecarName, expectedHex string, info fs.FileInfo) bool {
	raw, err := root.ReadFile(sidecarName)
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		return false
	}
	return strings.EqualFold(fields[0], expectedHex) &&
		fields[1] == strconv.FormatInt(info.Size(), 10) &&
		fields[2] == strconv.FormatInt(info.ModTime().UnixNano(), 10)
}

func verifyCachedKernelDigest(root *os.Root, name string, expected []byte) bool {
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(h.Sum(nil), expected) == 1
}

func writeKernelSidecar(root *os.Root, sidecarName, shaHex string, info fs.FileInfo) error {
	content := fmt.Sprintf("%s %d %d\n", shaHex, info.Size(), info.ModTime().UnixNano())
	tmp := ".sidecar-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, sidecarName); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}
