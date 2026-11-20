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
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for {
		if leaf, err := x509.ParseCertificate(certificate.Certificate[0]); err == nil && time.Until(leaf.NotAfter) <= 30*24*time.Hour {
			renewCtx, stop := context.WithTimeout(ctx, 12*time.Second)
			err = client.Renew(renewCtx, certificateFile, privateKey, agentRoots)
			stop()
			if err == nil {
				certificate, err = tls.LoadX509KeyPair(certificateFile, keyFile)
			}
			if err != nil && ctx.Err() == nil {
				log.Printf("host certificate renewal failed: %v", err)
			}
		}
		probeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		capabilities, probeErr := hostagent.ProbeCapabilities(probeCtx)
		stop()
		if probeErr == nil {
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
			return nil
		case <-timer.C:
		}
	}
}
