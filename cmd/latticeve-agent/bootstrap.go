package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
	buildversion "github.com/latticeve/latticeve/internal/version"
)

var runBootstrap = hostagent.RunBootstrap

type stringListFlag []string

func (f *stringListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringListFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

func envValueOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func runBootstrapCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	flags.SetOutput(stderr)
	controller := flags.String("controller", envValueOr("LATTICEVE_CONTROLLER_URL", ""), "controller HTTPS URL")
	token := flags.String("token", os.Getenv("LATTICEVE_AGENT_ENROLLMENT_TOKEN"), "one-time enrollment token")
	controllerCAFile := flags.String("controller-ca-file", envValueOr("LATTICEVE_CONTROLLER_CA_FILE", "/etc/latticeve/pki/controller-ca.crt"), "controller CA bundle path")
	controllerCAPEM := flags.String("controller-ca-pem", "", "inline controller CA PEM bundle")
	controllerCAFingerprint := flags.String("controller-ca-fingerprint", envValueOr("LATTICEVE_CONTROLLER_CA_FINGERPRINT", ""), "pinned SHA-256 controller certificate fingerprint")
	agentCAPEM := flags.String("agent-ca-pem", "", "inline agent CA PEM bundle")
	agentCAFile := flags.String("agent-ca-file", envValueOr("LATTICEVE_AGENT_CA_CERT_FILE", "/etc/latticeve/pki/host-agent-ca.crt"), "agent CA bundle path")
	certificateFile := flags.String("cert-file", envValueOr("LATTICEVE_AGENT_CERT_FILE", "/etc/latticeve/pki/agent.crt"), "host agent certificate path")
	keyFile := flags.String("key-file", envValueOr("LATTICEVE_AGENT_KEY_FILE", "/etc/latticeve/pki/agent.key"), "host agent private key path")
	envFile := flags.String("env-file", "/etc/latticeve/agent.env", "host agent environment file")
	var storagePools stringListFlag
	flags.Var(&storagePools, "storage-pool", "storage pool mapping <pool-uuid>=<abs-path> (repeatable)")
	version := flags.String("version", envValueOr("LATTICEVE_AGENT_VERSION", buildversion.Version), "reported agent version")
	defaultHeartbeat := time.Duration(0)
	if raw := strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_HEARTBEAT_INTERVAL")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil {
			defaultHeartbeat = parsed
		}
	}
	heartbeatInterval := flags.Duration("heartbeat-interval", defaultHeartbeat, "heartbeat interval (5s-1m)")
	firecrackerKernel := flags.String("firecracker-kernel", envValueOr("LATTICEVE_FIRECRACKER_KERNEL", ""), "Firecracker kernel path")
	firecrackerBin := flags.String("firecracker-bin", envValueOr("LATTICEVE_FIRECRACKER_BIN", ""), "Firecracker binary path")
	firecrackerJailer := flags.String("firecracker-jailer", envValueOr("LATTICEVE_FIRECRACKER_JAILER_BIN", ""), "Firecracker jailer path")
	firecrackerChrootBase := flags.String("firecracker-chroot-base", envValueOr("LATTICEVE_FIRECRACKER_CHROOT_BASE", ""), "Firecracker jailer chroot base")
	ovnBridgeMapping := flags.String("ovn-bridge-mapping", "", "OVN bridge mapping (physnet:bridge)")
	skipChecks := flags.Bool("skip-checks", false, "skip host doctor preflight checks")
	skipSystemd := flags.Bool("skip-systemd", false, "skip all systemctl operations")
	skipService := flags.Bool("skip-service", false, "do not enable or start latticeve-agent.service")
	printEnv := flags.Bool("print-env", false, "print the merged environment file after bootstrap")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("usage: latticeve-agent bootstrap [flags]")
	}
	optionPools := strings.Join(storagePools, ",")
	storagePoolsRaw := hostagent.MergeStoragePools(os.Getenv("LATTICEVE_AGENT_STORAGE_POOLS"), optionPools)
	opts := hostagent.BootstrapOptions{
		ControllerURL:           *controller,
		Token:                   *token,
		ControllerCAPEM:         *controllerCAPEM,
		ControllerCAFile:        *controllerCAFile,
		ControllerCAFingerprint: *controllerCAFingerprint,
		AgentCAPEM:              *agentCAPEM,
		AgentCAFile:             *agentCAFile,
		CertificateFile:         *certificateFile,
		KeyFile:                 *keyFile,
		EnvFile:                 *envFile,
		StoragePools:            storagePoolsRaw,
		Version:                 *version,
		HeartbeatInterval:       *heartbeatInterval,
		FirecrackerKernel:       *firecrackerKernel,
		FirecrackerBin:          *firecrackerBin,
		FirecrackerJailer:       *firecrackerJailer,
		FirecrackerChrootBase:   *firecrackerChrootBase,
		OVNBridgeMapping:        *ovnBridgeMapping,
		SkipChecks:              *skipChecks,
		SkipSystemd:             *skipSystemd,
		SkipService:             *skipService,
		Stdout:                  stdout,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := runBootstrap(ctx, opts); err != nil {
		return err
	}
	if *printEnv {
		contents, err := os.ReadFile(*envFile)
		if err != nil {
			return fmt.Errorf("read environment file: %w", err)
		}
		_, err = stdout.Write(contents)
		return err
	}
	fmt.Fprintf(stdout, "bootstrap complete\ncertificate: %s\nenvironment: %s\n", *certificateFile, *envFile)
	if *skipSystemd || *skipService {
		fmt.Fprintln(stdout, "service management skipped; start latticeve-agent manually")
	} else {
		fmt.Fprintln(stdout, "next steps:\n  systemctl status latticeve-agent.service\n  journalctl -u latticeve-agent.service -f")
	}
	return nil
}
