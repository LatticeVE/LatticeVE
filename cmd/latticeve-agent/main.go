package main

import (
	"context"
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
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	controllerURL := os.Getenv("LATTICEVE_CONTROLLER_URL")
	certificateFile := os.Getenv("LATTICEVE_AGENT_CERT_FILE")
	keyFile := os.Getenv("LATTICEVE_AGENT_KEY_FILE")
	caFile := os.Getenv("LATTICEVE_CONTROLLER_CA_FILE")
	version := os.Getenv("LATTICEVE_AGENT_VERSION")
	if controllerURL == "" || certificateFile == "" || keyFile == "" || caFile == "" || version == "" {
		return errors.New("LATTICEVE_CONTROLLER_URL, LATTICEVE_AGENT_CERT_FILE, LATTICEVE_AGENT_KEY_FILE, LATTICEVE_CONTROLLER_CA_FILE, and LATTICEVE_AGENT_VERSION are required")
	}
	interval := 30 * time.Second
	if raw := os.Getenv("LATTICEVE_AGENT_HEARTBEAT_INTERVAL"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 5*time.Second || parsed > 5*time.Minute {
			return errors.New("LATTICEVE_AGENT_HEARTBEAT_INTERVAL must be between 5s and 5m")
		}
		interval = parsed
	}
	certificate, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		return fmt.Errorf("load host-agent certificate: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("load controller CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("controller CA file contains no certificates")
	}
	client, err := hostagent.NewHeartbeatClient(controllerURL, certificate, roots)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for {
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
