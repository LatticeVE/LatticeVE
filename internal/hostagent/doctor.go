package hostagent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type DoctorStatus string

const (
	DoctorStatusOK   DoctorStatus = "ok"
	DoctorStatusWarn DoctorStatus = "warn"
	DoctorStatusFail DoctorStatus = "fail"
)

type DoctorCheck struct {
	ID     string       `json:"id"`
	Status DoctorStatus `json:"status"`
	Detail string       `json:"detail"`
}

// DoctorOptions configures host preflight checks. Dependency fields are
// optional and default to host OS behavior; tests inject them for determinism.
type DoctorOptions struct {
	StoragePools      string
	FirecrackerKernel string
	FirecrackerBin    string
	FirecrackerJailer string

	ControllerURL    string
	ControllerCAFile string
	AgentCAFile      string
	CertificateFile  string
	KeyFile          string

	SkipStorage     bool
	SkipFirecracker bool

	GOOS       string
	GOARCH     string
	LookPath   func(string) (string, error)
	RunCommand func(context.Context, string, ...string) ([]byte, error)
	KVMProbe   func() error
	IOMMUProbe func() bool
	Stat       func(string) (os.FileInfo, error)
	ReadFile   func(string) ([]byte, error)
	WriteProbe func(string) error
}

func RunDoctor(ctx context.Context, opts DoctorOptions) []DoctorCheck {
	if ctx == nil {
		ctx = context.Background()
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	runCommand := opts.RunCommand
	if runCommand == nil {
		runCommand = defaultRunCommand
	}
	kvmProbe := opts.KVMProbe
	if kvmProbe == nil {
		kvmProbe = defaultKVMProbe
	}
	iommuProbe := opts.IOMMUProbe
	if iommuProbe == nil {
		iommuProbe = func() bool { return hasIOMMUGroups("/sys") }
	}
	stat := opts.Stat
	if stat == nil {
		stat = os.Stat
	}
	readFile := opts.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	writeProbe := opts.WriteProbe
	if writeProbe == nil {
		writeProbe = defaultWriteProbe
	}

	checks := make([]DoctorCheck, 0, 24)
	add := func(id string, status DoctorStatus, detail string) {
		checks = append(checks, DoctorCheck{ID: id, Status: status, Detail: detail})
	}

	if goos == "linux" && (goarch == "amd64" || goarch == "arm64") {
		add("os.platform", DoctorStatusOK, fmt.Sprintf("%s/%s is supported", goos, goarch))
	} else {
		add("os.platform", DoctorStatusFail, fmt.Sprintf("unsupported platform %s/%s; require linux/amd64 or linux/arm64", goos, goarch))
	}

	if err := kvmProbe(); err != nil {
		add("kvm", DoctorStatusFail, fmt.Sprintf("/dev/kvm is not accessible: %v", err))
	} else {
		add("kvm", DoctorStatusOK, "/dev/kvm is accessible")
	}

	if iommuProbe() {
		add("iommu", DoctorStatusOK, "IOMMU groups detected for PCIe/GPU passthrough")
	} else {
		add("iommu", DoctorStatusWarn, "IOMMU groups not detected; enable intel_iommu=on or amd_iommu=on for GPU/PCIe passthrough")
	}

	if _, err := runCommand(ctx, "virsh", "-c", "qemu:///system", "version"); err != nil {
		add("libvirt", DoctorStatusFail, fmt.Sprintf("libvirtd is not reachable via qemu:///system: %v", err))
	} else {
		add("libvirt", DoctorStatusOK, "libvirtd is reachable via qemu:///system")
	}

	for _, command := range []struct {
		id   string
		name string
	}{
		{"binary.qemu-img", "qemu-img"},
		{"binary.ovs-vsctl", "ovs-vsctl"},
		{"binary.systemctl", "systemctl"},
		{"binary.systemd-run", "systemd-run"},
		{"binary.ovn-controller", "ovn-controller"},
	} {
		if path, err := lookPath(command.name); err != nil {
			add(command.id, DoctorStatusFail, fmt.Sprintf("%s was not found in PATH", command.name))
		} else {
			add(command.id, DoctorStatusOK, fmt.Sprintf("%s found at %s", command.name, path))
		}
	}

	foundISOTools := make([]string, 0, 3)
	for _, name := range []string{"xorriso", "genisoimage", "mkisofs"} {
		if path, err := lookPath(name); err == nil {
			foundISOTools = append(foundISOTools, name+"="+path)
		}
	}
	if len(foundISOTools) == 0 {
		add("binary.iso-tool", DoctorStatusFail, "none of xorriso, genisoimage, or mkisofs was found in PATH")
	} else {
		add("binary.iso-tool", DoctorStatusOK, strings.Join(foundISOTools, ", "))
	}

	if _, err := runCommand(ctx, "ovs-vsctl", "br-exists", "br-int"); err != nil {
		add("ovn.br-int", DoctorStatusFail, fmt.Sprintf("OVS bridge br-int is unavailable: %v", err))
	} else {
		add("ovn.br-int", DoctorStatusOK, "OVS bridge br-int exists")
	}

	if _, err := runCommand(ctx, "systemctl", "is-active", "--quiet", "ovn-controller"); err != nil {
		add("ovn.ovn-controller", DoctorStatusFail, fmt.Sprintf("ovn-controller service is not active: %v", err))
	} else {
		add("ovn.ovn-controller", DoctorStatusOK, "ovn-controller service is active")
	}

	if !opts.SkipFirecracker {
		kernel := strings.TrimSpace(opts.FirecrackerKernel)
		if kernel != "" {
			if info, err := stat(kernel); err != nil {
				add("firecracker.kernel", DoctorStatusFail, fmt.Sprintf("Firecracker kernel %s: %v", kernel, err))
			} else if !info.Mode().IsRegular() {
				add("firecracker.kernel", DoctorStatusFail, fmt.Sprintf("Firecracker kernel %s is not a regular file", kernel))
			} else if info.Size() <= 0 {
				add("firecracker.kernel", DoctorStatusFail, fmt.Sprintf("Firecracker kernel %s is empty", kernel))
			} else {
				add("firecracker.kernel", DoctorStatusOK, fmt.Sprintf("Firecracker kernel %s is present", kernel))
			}

			firecrackerBin := strings.TrimSpace(opts.FirecrackerBin)
			if firecrackerBin == "" {
				firecrackerBin = "firecracker"
			}
			if resolved, err := resolveDoctorExecutable(firecrackerBin, lookPath, stat); err != nil {
				add("firecracker.bin", DoctorStatusFail, fmt.Sprintf("Firecracker binary %s: %v", firecrackerBin, err))
			} else {
				add("firecracker.bin", DoctorStatusOK, fmt.Sprintf("Firecracker binary found at %s", resolved))
			}

			if jailer := strings.TrimSpace(opts.FirecrackerJailer); jailer != "" {
				if resolved, err := resolveDoctorExecutable(jailer, lookPath, stat); err != nil {
					add("firecracker.jailer", DoctorStatusFail, fmt.Sprintf("Firecracker jailer %s: %v", jailer, err))
				} else {
					add("firecracker.jailer", DoctorStatusOK, fmt.Sprintf("Firecracker jailer found at %s", resolved))
				}
			}
		}
	}

	if !opts.SkipStorage {
		pools, err := ParseStoragePools(opts.StoragePools)
		if err != nil {
			add("storage.config", DoctorStatusFail, fmt.Sprintf("LATTICEVE_AGENT_STORAGE_POOLS is invalid: %v", err))
		} else {
			for _, pool := range pools {
				id := "storage." + pool.PoolID
				info, err := stat(pool.LocalPath)
				if err != nil {
					add(id, DoctorStatusFail, fmt.Sprintf("storage pool path %s: %v", pool.LocalPath, err))
					continue
				}
				if !info.IsDir() {
					add(id, DoctorStatusFail, fmt.Sprintf("storage pool path %s is not a directory", pool.LocalPath))
					continue
				}
				if err := writeProbe(pool.LocalPath); err != nil {
					add(id, DoctorStatusFail, fmt.Sprintf("storage pool path %s is not writable: %v", pool.LocalPath, err))
					continue
				}
				add(id, DoctorStatusOK, fmt.Sprintf("storage pool path %s is a writable directory", pool.LocalPath))
			}
		}
	}

	if strings.TrimSpace(opts.ControllerURL) != "" {
		status, detail := doctorControllerConfig(opts, readFile)
		add("controller.config", status, detail)
	}

	return checks
}

func doctorControllerConfig(opts DoctorOptions, readFile func(string) ([]byte, error)) (DoctorStatus, string) {
	if _, err := parseControllerBaseURL(strings.TrimSpace(opts.ControllerURL)); err != nil {
		return DoctorStatusFail, fmt.Sprintf("controller URL %q is invalid", opts.ControllerURL)
	}
	controllerCAFile := strings.TrimSpace(opts.ControllerCAFile)
	if controllerCAFile == "" {
		return DoctorStatusFail, "controller CA file is not configured"
	}
	if data, err := readFile(controllerCAFile); err != nil {
		return DoctorStatusFail, fmt.Sprintf("controller CA file %s: %v", controllerCAFile, err)
	} else if _, err := parseCertificatePEMCerts(data); err != nil {
		return DoctorStatusFail, fmt.Sprintf("controller CA file %s is invalid: %v", controllerCAFile, err)
	}
	agentCAFile := strings.TrimSpace(opts.AgentCAFile)
	if agentCAFile == "" {
		return DoctorStatusFail, "agent CA file is not configured"
	}
	if data, err := readFile(agentCAFile); err != nil {
		return DoctorStatusFail, fmt.Sprintf("agent CA file %s: %v", agentCAFile, err)
	} else if _, err := ParseCABundle(data); err != nil {
		return DoctorStatusFail, fmt.Sprintf("agent CA file %s is invalid: %v", agentCAFile, err)
	}
	certificateFile := strings.TrimSpace(opts.CertificateFile)
	keyFile := strings.TrimSpace(opts.KeyFile)
	if certificateFile == "" || keyFile == "" {
		return DoctorStatusFail, "agent certificate and key files are not configured"
	}
	certificatePEM, err := readFile(certificateFile)
	if err != nil {
		return DoctorStatusFail, fmt.Sprintf("agent certificate file %s: %v", certificateFile, err)
	}
	keyPEM, err := readFile(keyFile)
	if err != nil {
		return DoctorStatusFail, fmt.Sprintf("agent key file %s: %v", keyFile, err)
	}
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return DoctorStatusFail, "agent certificate/key pair is invalid"
	}
	return DoctorStatusOK, "controller URL, CA bundles, and agent certificate/key are valid"
}

func resolveDoctorExecutable(name string, lookPath func(string) (string, error), stat func(string) (os.FileInfo, error)) (string, error) {
	resolved := name
	if !strings.ContainsRune(name, filepath.Separator) {
		path, err := lookPath(name)
		if err != nil {
			return "", errors.New("not found in PATH")
		}
		resolved = path
	}
	info, err := stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if info.Mode().Perm()&0111 == 0 {
		return "", errors.New("not executable")
	}
	return resolved, nil
}

func defaultKVMProbe() error {
	file, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return file.Close()
}

func defaultWriteProbe(dir string) error {
	file, err := os.CreateTemp(dir, ".latticeve-doctor-*")
	if err != nil {
		return err
	}
	name := file.Name()
	if _, err := file.Write([]byte("ok")); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(name)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

func defaultRunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	output, err := command.CombinedOutput()
	if err != nil {
		trimmed := strings.TrimSpace(string(output))
		if trimmed != "" {
			if len(trimmed) > 512 {
				trimmed = trimmed[:512] + "..."
			}
			return output, fmt.Errorf("%w: %s", err, trimmed)
		}
		return output, err
	}
	return output, nil
}
