package hostagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

type CloudInitBuilder interface {
	BuildNoCloudISO(ctx context.Context, destPath string, cfg catalog.HostVMCloudInit) error
}

type SystemCloudInitBuilder struct{}

func (SystemCloudInitBuilder) BuildNoCloudISO(ctx context.Context, destPath string, cfg catalog.HostVMCloudInit) error {
	if !filepath.IsAbs(destPath) || strings.TrimSpace(cfg.InstanceID) == "" {
		return errors.New("invalid cloud-init ISO destination or instance ID")
	}
	hostname := strings.TrimSpace(cfg.Hostname)
	if hostname == "" {
		hostname = "latticeve-vm"
	}
	tmpDir, err := os.MkdirTemp("", "latticeve-cidata-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", cfg.InstanceID, hostname)
	if err := os.WriteFile(filepath.Join(tmpDir, "meta-data"), []byte(metaData), 0600); err != nil {
		return err
	}
	userData := cfg.UserData
	if strings.TrimSpace(userData) == "" {
		userData = "#cloud-config\n"
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "user-data"), []byte(userData), 0600); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.NetworkConfig) != "" {
		if err := os.WriteFile(filepath.Join(tmpDir, "network-config"), []byte(cfg.NetworkConfig), 0600); err != nil {
			return err
		}
	}

	destDir := filepath.Dir(destPath)
	tmpFile, err := os.CreateTemp(destDir, ".cidata-*.iso")
	if err != nil {
		return err
	}
	tmpISO := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(tmpISO)
	defer os.Remove(tmpISO)

	var cmd *exec.Cmd
	if bin, err := exec.LookPath("xorriso"); err == nil {
		cmd = exec.CommandContext(ctx, bin, "-as", "mkisofs", "-quiet", "-output", tmpISO, "-volid", "cidata", "-joliet", "-rock", tmpDir)
	} else if bin, err := exec.LookPath("genisoimage"); err == nil {
		cmd = exec.CommandContext(ctx, bin, "-quiet", "-output", tmpISO, "-volid", "cidata", "-joliet", "-rock", tmpDir)
	} else if bin, err := exec.LookPath("mkisofs"); err == nil {
		cmd = exec.CommandContext(ctx, bin, "-quiet", "-output", tmpISO, "-volid", "cidata", "-joliet", "-rock", tmpDir)
	} else {
		return errors.New("xorriso, genisoimage, or mkisofs is required to build cloud-init ISO")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build cloud-init ISO: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := restrictCloudInitISO(tmpISO); err != nil {
		return err
	}
	return os.Rename(tmpISO, destPath)
}

// restrictCloudInitISO keeps cloud-init metadata readable by the libvirt QEMU
// user without exposing user-data (which may contain credentials) to every
// local account. When running as root, hand the ISO to the QEMU user or its
// group so the domain can still attach it.
func restrictCloudInitISO(path string) error {
	if err := os.Chmod(path, 0640); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return nil
	}
	for _, name := range []string{"libvirt-qemu", "qemu"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		uid, uidErr := strconv.Atoi(u.Uid)
		gid, gidErr := strconv.Atoi(u.Gid)
		if uidErr != nil || gidErr != nil {
			continue
		}
		return os.Chown(path, uid, gid)
	}
	for _, name := range []string{"kvm", "libvirt"} {
		g, err := user.LookupGroup(name)
		if err != nil {
			continue
		}
		gid, gidErr := strconv.Atoi(g.Gid)
		if gidErr != nil {
			continue
		}
		return os.Chown(path, -1, gid)
	}
	return nil
}
