package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/telemetry"
	buildversion "github.com/latticeve/latticeve/internal/version"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

const agentUsage = "usage: latticeve-agent [version | enroll [--controller <url>] [--token <token>] ... | doctor [--json] | bootstrap [flags] | fc-console --socket <path> [--lock <path>] -- <cmd...>]"

func main() {
	if len(os.Args) == 1 {
		if err := run(); err != nil {
			log.Print(err)
			os.Exit(1)
		}
		return
	}
	if err := runCLI(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func runCLI(args []string, stdout, stderr io.Writer) error {
	switch args[0] {
	case "version", "--version", "-v":
		_, err := fmt.Fprintln(stdout, buildversion.Format("latticeve-agent"))
		return err
	case "enroll":
		if len(args) == 1 {
			return enroll()
		}
		return runEnrollCommand(args[1:], stdout, stderr)
	case "doctor":
		return runDoctorCommand(args[1:], stdout, stderr)
	case "bootstrap":
		return runBootstrapCommand(args[1:], stdout, stderr)
	case "fc-console":
		sub := args[1:]
		var sockPath, lockPath, lockReadyPath string
		i := 0
		for i < len(sub) && sub[i] != "--" {
			if i+1 >= len(sub) {
				return errors.New(agentUsage)
			}
			switch sub[i] {
			case "--socket":
				sockPath = sub[i+1]
			case "--lock":
				lockPath = sub[i+1]
			case "--lock-ready":
				lockReadyPath = sub[i+1]
			default:
				return errors.New(agentUsage)
			}
			i += 2
		}
		if sockPath == "" || i >= len(sub) || sub[i] != "--" || i+1 >= len(sub) {
			return errors.New(agentUsage)
		}
		return runFCConsole(sockPath, lockPath, lockReadyPath, sub[i+1:])
	default:
		return errors.New(agentUsage)
	}
}

func runFCConsole(sockPath, lockPath, lockReadyPath string, command []string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return hostagent.RunFirecrackerConsoleWrapperWithLockReady(ctx, sockPath, lockPath, lockReadyPath, command)
}

func enroll() error {
	controllerURL := os.Getenv("LATTICEVE_CONTROLLER_URL")
	controllerCAFile := os.Getenv("LATTICEVE_CONTROLLER_CA_FILE")
	agentCAFile := os.Getenv("LATTICEVE_AGENT_CA_CERT_FILE")
	token := os.Getenv("LATTICEVE_AGENT_ENROLLMENT_TOKEN")
	certificateFile := os.Getenv("LATTICEVE_AGENT_CERT_FILE")
	keyFile := os.Getenv("LATTICEVE_AGENT_KEY_FILE")
	if controllerURL == "" || controllerCAFile == "" || agentCAFile == "" || token == "" || certificateFile == "" || keyFile == "" {
		return errors.New("controller URL/CA, agent CA, enrollment token, certificate path, and key path are required for enrollment")
	}
	controllerRoots, err := loadCertificateRoots(controllerCAFile)
	if err != nil {
		return fmt.Errorf("load controller CA: %w", err)
	}
	agentRoots, err := loadCertificateRoots(agentCAFile)
	if err != nil {
		return fmt.Errorf("load agent CA: %w", err)
	}
	client, err := hostagent.NewEnrollmentClient(controllerURL, controllerRoots)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return client.Enroll(ctx, token, certificateFile, keyFile, agentRoots)
}

func loadCertificateRoots(path string) (*x509.CertPool, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(contents) {
		return nil, errors.New("CA file contains no certificates")
	}
	return roots, nil
}

func run() error {
	controllerURL := os.Getenv("LATTICEVE_CONTROLLER_URL")
	certificateFile := os.Getenv("LATTICEVE_AGENT_CERT_FILE")
	keyFile := os.Getenv("LATTICEVE_AGENT_KEY_FILE")
	caFile := os.Getenv("LATTICEVE_CONTROLLER_CA_FILE")
	agentCAFile := os.Getenv("LATTICEVE_AGENT_CA_CERT_FILE")
	version := os.Getenv("LATTICEVE_AGENT_VERSION")
	if version == "" && buildversion.Version != "" && buildversion.Version != "dev" {
		version = buildversion.Version
	}
	if controllerURL == "" || certificateFile == "" || keyFile == "" || caFile == "" || agentCAFile == "" || version == "" {
		return errors.New("controller URL, controller CA, agent CA, agent certificate/key, and agent version are required")
	}
	interval := 30 * time.Second
	if raw := os.Getenv("LATTICEVE_AGENT_HEARTBEAT_INTERVAL"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 5*time.Second || parsed > time.Minute {
			return errors.New("LATTICEVE_AGENT_HEARTBEAT_INTERVAL must be between 5s and 1m")
		}
		interval = parsed
	}
	libvirtProbeTimeout, err := hostagent.ParseLibvirtProbeTimeout(os.Getenv("LATTICEVE_AGENT_LIBVIRT_PROBE_TIMEOUT"))
	if err != nil {
		return err
	}
	hostagent.SetLibvirtProbeTimeout(libvirtProbeTimeout)
	certificate, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		return fmt.Errorf("load host-agent certificate: %w", err)
	}
	roots, err := loadCertificateRoots(caFile)
	if err != nil {
		return fmt.Errorf("load controller CA: %w", err)
	}
	agentRoots, err := loadCertificateRoots(agentCAFile)
	if err != nil {
		return fmt.Errorf("load agent CA: %w", err)
	}
	client, err := hostagent.NewHeartbeatClient(controllerURL, certificate, roots)
	if err != nil {
		return err
	}
	privateKey, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("host-agent private key cannot create certificate requests")
	}
	defer client.CloseIdleConnections()

	configuredPools, err := hostagent.ParseStoragePools(os.Getenv("LATTICEVE_AGENT_STORAGE_POOLS"))
	if err != nil {
		return err
	}
	poolRoots := make(map[string]*os.Root, len(configuredPools))
	poolPaths := make(map[string]string, len(configuredPools))
	for _, p := range configuredPools {
		if err := os.MkdirAll(p.LocalPath, 0711); err != nil {
			return fmt.Errorf("create storage pool directory %s: %w", p.LocalPath, err)
		}
		if err := os.Chmod(p.LocalPath, 0711); err != nil {
			return fmt.Errorf("chmod storage pool directory %s: %w", p.LocalPath, err)
		}
		root, err := os.OpenRoot(p.LocalPath)
		if err != nil {
			return fmt.Errorf("open storage pool root %s: %w", p.LocalPath, err)
		}
		defer root.Close()
		poolRoots[p.PoolID] = root
		poolPaths[p.PoolID] = p.LocalPath
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	telemetry.ConfigureLogging(os.Stderr)
	telProvider, err := telemetry.Setup(ctx, telemetry.ConfigFromEnv("latticeve-agent", "agent", version, buildversion.Commit))
	if err != nil {
		return fmt.Errorf("initialize telemetry: %w", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := telProvider.Shutdown(shutdownCtx); err != nil {
			log.Printf("telemetry shutdown error: %v", err)
		}
	}()
	agentMetrics := telemetry.NewAgentMetrics(telProvider.Meter("latticeve/agent"), client.HostID(), version, buildversion.Commit)
	if metricsAddr := strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_METRICS_ADDR")); metricsAddr != "" {
		boundAddr, metricsDone, metricsErr := telemetry.StartAgentMetricsServer(ctx, metricsAddr, strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_METRICS_TOKEN")), agentMetrics, log.Printf)
		if metricsErr != nil {
			return fmt.Errorf("start agent metrics server: %w", metricsErr)
		}
		log.Printf("agent metrics listening on %s", boundAddr)
		defer func() {
			cancel()
			<-metricsDone
		}()
	}

	selfFenceExplicit := false
	selfFenceAfter := 270 * time.Second
	if raw := strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_SELF_FENCE_AFTER")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 0 {
			return errors.New("LATTICEVE_AGENT_SELF_FENCE_AFTER must be a non-negative duration")
		}
		selfFenceExplicit = true
		selfFenceAfter = parsed
	}

	metricsCollector := hostagent.NewVMMetricsCollector()
	storagePoolProber := hostagent.NewStoragePoolProber()
	storagePoolProber.Logf = log.Printf
	var wg sync.WaitGroup
	var fcMgr *hostagent.FirecrackerManager
	var libvirtMgr *hostagent.LibvirtManager
	var vmReconciler *hostagent.HostVMReconciler
	if len(configuredPools) > 0 {
		taskClient, err := hostagent.NewTaskClient(client)
		if err != nil {
			return err
		}
		taskClient.ClaimWait = 20 * time.Second
		if fcKernel := os.Getenv("LATTICEVE_FIRECRACKER_KERNEL"); fcKernel != "" {
			fcMgr = hostagent.NewFirecrackerManager(os.Getenv("LATTICEVE_FIRECRACKER_BIN"), fcKernel, "")
			fcMgr.JailerPath = strings.TrimSpace(os.Getenv("LATTICEVE_FIRECRACKER_JAILER_BIN"))
			fcMgr.ChrootBaseDir = strings.TrimSpace(os.Getenv("LATTICEVE_FIRECRACKER_CHROOT_BASE"))
			if exe, exeErr := os.Executable(); exeErr == nil {
				fcMgr.ConsoleWrapperPath = exe
			}
		}
		libvirtMgr = hostagent.NewLibvirtManager(nil)
		vmReconciler = &hostagent.HostVMReconciler{
			Libvirt:     libvirtMgr,
			Firecracker: fcMgr,
			Logf:        log.Printf,
		}
		isoCacheDir := strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_ISO_CACHE_DIR"))
		if isoCacheDir == "" {
			isoCacheDir = "/var/lib/latticeve/iso-cache"
		}
		executor := &hostagent.VMExecutor{
			HostID:              client.HostID(),
			Pools:               poolRoots,
			PoolPaths:           poolPaths,
			Libvirt:             libvirtMgr,
			Firecracker:         fcMgr,
			SecondaryStorageDir: strings.TrimSpace(os.Getenv("LATTICEVE_AGENT_SECONDARY_STORAGE_DIR")),
			ISOCacheDir:         isoCacheDir,
			Templates:           taskClient,
		}
		if err := executor.CleanupStaleBackupStaging(); err != nil {
			log.Printf("cleanup stale backup staging dirs: %v", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = hostagent.RunTaskLoopWithMetrics(ctx, taskClient, executor, 60*time.Second, 5*time.Second, agentMetrics, func(err error) {
				log.Printf("host task loop error: %v", err)
			})
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			opener := &hostagent.CompositeConsoleOpener{Firecracker: fcMgr, Libvirt: libvirtMgr}
			hostagent.RunConsoleLoop(ctx, client, opener, func(format string, args ...any) {
				log.Printf(format, args...)
			})
		}()
	}

	lastHeartbeatOK := time.Now()
	var fenced bool
	var warnedFenceDelay bool
	var lastFencibleVMIDs *[]string
	for {
		hbStart := time.Now()
		hbCycleCtx, hbSpan := telProvider.Tracer("latticeve/agent").Start(ctx, "hostagent.heartbeat")
		var forceRenew bool
		bundleCtx, bundleStop := context.WithTimeout(hbCycleCtx, 5*time.Second)
		bundle, bundleErr := client.FetchCABundle(bundleCtx)
		bundleStop()
		if bundleErr == nil {
			if updatedRoots, persistErr := hostagent.PersistCABundle(agentCAFile, []byte(bundle.BundlePEM)); persistErr == nil {
				agentRoots = updatedRoots
			}
			if len(certificate.Certificate) > 0 {
				if leaf, parseErr := x509.ParseCertificate(certificate.Certificate[0]); parseErr == nil {
					forceRenew = hostagent.NeedsCARotationRenewal(leaf, bundle)
				}
			}
		}
		var renewErr error
		certificate, renewErr = maybeRenewCertificate(hbCycleCtx, client, certificate, certificateFile, keyFile, privateKey, agentRoots, forceRenew)
		if renewErr != nil && ctx.Err() == nil {
			log.Printf("host certificate renewal failed: %v", renewErr)
		}
		if len(certificate.Certificate) > 0 {
			if leaf, parseErr := x509.ParseCertificate(certificate.Certificate[0]); parseErr == nil {
				agentMetrics.SetCertExpiry(time.Until(leaf.NotAfter))
			}
		}
		probeCtx, stop := context.WithTimeout(hbCycleCtx, libvirtProbeTimeout+3*time.Second)
		capabilities, probeErr := hostagent.ProbeCapabilities(probeCtx)
		stop()
		vmCount := 0
		if probeErr == nil {
			if len(configuredPools) > 0 {
				storageCtx, storageStop := context.WithTimeout(hbCycleCtx, 5*time.Second)
				capabilities.StoragePools = storagePoolProber.Probe(storageCtx, configuredPools)
				storageStop()
			}
			metricsCtx, metricsStop := context.WithTimeout(hbCycleCtx, 5*time.Second)
			capabilities.VMMetrics = metricsCollector.Collect(metricsCtx)
			metricsStop()
			vmCount = len(capabilities.VMMetrics)
			if vmReconciler != nil {
				discoverCtx, discoverStop := context.WithTimeout(hbCycleCtx, libvirtProbeTimeout+5*time.Second)
				runningIDs, discoverErr := vmReconciler.DiscoverRunningVMs(discoverCtx)
				discoverStop()
				if discoverErr != nil {
					log.Printf("discover running VMs failed: %v", discoverErr)
				} else {
					capabilities.RunningVMIDs = &runningIDs
				}
			}
			heartbeatCtx, stop := context.WithTimeout(hbCycleCtx, 12*time.Second)
			resp, hbErr := client.SendWithResponse(heartbeatCtx, version, capabilities)
			stop()
			probeErr = hbErr
			if hbErr == nil {
				lastHeartbeatOK = time.Now()
				fenced = false
				agentMetrics.SetFenced(false)
				lastFencibleVMIDs = resp.FencibleVMIDs
				if !selfFenceExplicit && resp.FailoverDelaySeconds > 0 {
					selfFenceAfter = deriveSelfFenceAfter(resp.FailoverDelaySeconds)
				}
				if selfFenceExplicit && selfFenceAfter > 0 && resp.FailoverDelaySeconds > 0 && selfFenceAfter >= time.Duration(resp.FailoverDelaySeconds)*time.Second && !warnedFenceDelay {
					log.Printf("warning: LATTICEVE_AGENT_SELF_FENCE_AFTER (%s) is >= controller failover_delay_seconds (%ds)", selfFenceAfter, resp.FailoverDelaySeconds)
					warnedFenceDelay = true
				}
				if vmReconciler != nil && resp.AssignedVMIDs != nil {
					reconcileCtx, reconcileStop := context.WithTimeout(hbCycleCtx, 15*time.Second)
					vmReconciler.ReconcileAssigned(reconcileCtx, resp.AssignedVMIDs)
					reconcileStop()
				}
			}
		}
		agentMetrics.RecordHeartbeat(hbCycleCtx, time.Since(hbStart), probeErr, vmCount)
		hbSpan.SetAttributes(attribute.Int("latticeve.vms_monitored", vmCount))
		if probeErr != nil {
			hbSpan.RecordError(probeErr)
			hbSpan.SetStatus(codes.Error, probeErr.Error())
		}
		hbSpan.End()
		if probeErr != nil && ctx.Err() == nil {
			log.Printf("host heartbeat failed: %v", probeErr)
			if vmReconciler != nil && selfFenceAfter > 0 && !fenced && time.Since(lastHeartbeatOK) >= selfFenceAfter {
				log.Printf("controller heartbeat lost for %s; self-fencing local VMs", time.Since(lastHeartbeatOK).Round(time.Second))
				fenceCtx, fenceStop := context.WithTimeout(ctx, 20*time.Second)
				var allStopped bool
				if lastFencibleVMIDs != nil {
					_, allStopped = vmReconciler.FenceVMs(fenceCtx, *lastFencibleVMIDs)
				} else {
					_, allStopped = vmReconciler.FenceAllRunning(fenceCtx)
				}
				fenceStop()
				if allStopped {
					fenced = true
					agentMetrics.SetFenced(true)
				} else {
					log.Printf("self-fence did not stop all target VMs; will retry on next heartbeat failure")
				}
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			wg.Wait()
			return nil
		case <-timer.C:
		}
	}
}

func deriveSelfFenceAfter(failoverDelaySeconds int) time.Duration {
	delay := time.Duration(failoverDelaySeconds) * time.Second
	margin := 30 * time.Second
	if delay <= 15*time.Second {
		return delay
	}
	if delay <= margin {
		return delay - 10*time.Second
	}
	return delay - margin
}

type certificateRenewer interface {
	Renew(context.Context, string, crypto.Signer, *x509.CertPool) error
}

func maybeRenewCertificate(ctx context.Context, renewer certificateRenewer, current tls.Certificate, certificateFile, keyFile string, privateKey crypto.Signer, agentRoots *x509.CertPool, force bool) (tls.Certificate, error) {
	if len(current.Certificate) == 0 {
		return current, errors.New("host-agent certificate is missing")
	}
	leaf, err := x509.ParseCertificate(current.Certificate[0])
	if err != nil || (!force && time.Until(leaf.NotAfter) > 30*24*time.Hour) {
		return current, nil
	}
	renewCtx, stop := context.WithTimeout(ctx, 12*time.Second)
	err = renewer.Renew(renewCtx, certificateFile, privateKey, agentRoots)
	stop()
	if err != nil {
		return current, err
	}
	reloaded, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		return current, err
	}
	return reloaded, nil
}
