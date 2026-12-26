package hostagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	if err := os.Chmod(tmpISO, 0644); err != nil {
		return err
	}
	return os.Rename(tmpISO, destPath)
}
