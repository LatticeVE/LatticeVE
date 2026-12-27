package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 1:
		err = run()
	case len(os.Args) == 2 && os.Args[1] == "enroll":
		err = enroll()
	default:
		err = errors.New("usage: latticeve-agent [enroll]")
	}
	if err != nil {
		log.Print(err)
		os.Exit(1)
	}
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

	metricsCollector := hostagent.NewVMMetricsCollector()
	var wg sync.WaitGroup
	if len(configuredPools) > 0 {
		taskClient, err := hostagent.NewTaskClient(client)
		if err != nil {
			return err
		}
		var fcMgr *hostagent.FirecrackerManager
		if fcKernel := os.Getenv("LATTICEVE_FIRECRACKER_KERNEL"); fcKernel != "" {
			fcMgr = hostagent.NewFirecrackerManager(os.Getenv("LATTICEVE_FIRECRACKER_BIN"), fcKernel, "")
			fcMgr.JailerPath = strings.TrimSpace(os.Getenv("LATTICEVE_FIRECRACKER_JAILER_BIN"))
			fcMgr.ChrootBaseDir = strings.TrimSpace(os.Getenv("LATTICEVE_FIRECRACKER_CHROOT_BASE"))
		}
		libvirtMgr := hostagent.NewLibvirtManager(nil)
		executor := &hostagent.VMExecutor{
			HostID:      client.HostID(),
			Pools:       poolRoots,
			PoolPaths:   poolPaths,
			Libvirt:     libvirtMgr,
			Firecracker: fcMgr,
			Templates:   taskClient,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = hostagent.RunTaskLoop(ctx, taskClient, executor, 60*time.Second, 5*time.Second, func(err error) {
				log.Printf("host task loop error: %v", err)
			})
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			hostagent.RunConsoleLoop(ctx, client, libvirtMgr, func(format string, args ...any) {
				log.Printf(format, args...)
			})
		}()
	}

	for {
		var forceRenew bool
		bundleCtx, bundleStop := context.WithTimeout(ctx, 5*time.Second)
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
		certificate, renewErr = maybeRenewCertificate(ctx, client, certificate, certificateFile, keyFile, privateKey, agentRoots, forceRenew)
		if renewErr != nil && ctx.Err() == nil {
			log.Printf("host certificate renewal failed: %v", renewErr)
		}
		probeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		capabilities, probeErr := hostagent.ProbeCapabilities(probeCtx)
		stop()
		if probeErr == nil {
			if len(configuredPools) > 0 {
				capabilities.StoragePools = hostagent.ProbeStoragePools(configuredPools)
			}
			metricsCtx, metricsStop := context.WithTimeout(ctx, 5*time.Second)
			capabilities.VMMetrics = metricsCollector.Collect(metricsCtx)
			metricsStop()
			heartbeatCtx, stop := context.WithTimeout(ctx, 12*time.Second)
			probeErr = client.Send(heartbeatCtx, version, capabilities)
			stop()
		}
		if probeErr != nil && ctx.Err() == nil {
			log.Printf("host heartbeat failed: %v", probeErr)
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
