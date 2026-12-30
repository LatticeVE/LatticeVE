package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
)

func runEnrollCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(stderr)
	controller := flags.String("controller", envValueOr("LATTICEVE_CONTROLLER_URL", ""), "controller HTTPS URL")
	token := flags.String("token", os.Getenv("LATTICEVE_AGENT_ENROLLMENT_TOKEN"), "one-time enrollment token")
	controllerCAFile := flags.String("controller-ca-file", envValueOr("LATTICEVE_CONTROLLER_CA_FILE", "/etc/latticeve/pki/controller-ca.crt"), "controller CA bundle path")
	controllerCAPEM := flags.String("controller-ca-pem", "", "inline controller CA PEM bundle")
	controllerCAFingerprint := flags.String("controller-ca-fingerprint", envValueOr("LATTICEVE_CONTROLLER_CA_FINGERPRINT", ""), "pinned SHA-256 controller certificate fingerprint")
	agentCAFile := flags.String("agent-ca-file", envValueOr("LATTICEVE_AGENT_CA_CERT_FILE", "/etc/latticeve/pki/host-agent-ca.crt"), "agent CA bundle path")
	certificateFile := flags.String("cert-file", envValueOr("LATTICEVE_AGENT_CERT_FILE", "/etc/latticeve/pki/agent.crt"), "host agent certificate path")
	keyFile := flags.String("key-file", envValueOr("LATTICEVE_AGENT_KEY_FILE", "/etc/latticeve/pki/agent.key"), "host agent private key path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: latticeve-agent enroll [--controller <url>] [--token <token>] [flags]")
	}
	controllerURL := strings.TrimSpace(*controller)
	enrollmentToken := *token
	controllerCAPath := strings.TrimSpace(*controllerCAFile)
	agentCAPath := strings.TrimSpace(*agentCAFile)
	certPath := strings.TrimSpace(*certificateFile)
	keyPath := strings.TrimSpace(*keyFile)
	if controllerURL == "" || strings.TrimSpace(enrollmentToken) == "" || controllerCAPath == "" || agentCAPath == "" || certPath == "" || keyPath == "" {
		return errors.New("controller URL, enrollment token, controller CA file, agent CA file, certificate path, and key path are required for enrollment")
	}
	if filepath.Clean(certPath) == filepath.Clean(keyPath) {
		return errors.New("certificate and key files must be different paths")
	}
	for _, directory := range []string{filepath.Dir(controllerCAPath), filepath.Dir(agentCAPath), filepath.Dir(certPath), filepath.Dir(keyPath)} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("prepare directory %s: %w", directory, err)
		}
	}
	fingerprint, hasFingerprint, err := parseCLIFingerprint(*controllerCAFingerprint)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var controllerRoots *x509.CertPool
	if inline := strings.TrimSpace(*controllerCAPEM); inline != "" {
		if hasFingerprint {
			if err := hostagent.VerifyControllerCAFingerprint([]byte(*controllerCAPEM), fingerprint); err != nil {
				return fmt.Errorf("provided controller CA PEM failed fingerprint pin: %w", err)
			}
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(*controllerCAPEM)) {
			return errors.New("provided controller CA PEM contains no certificates")
		}
		if err := writeCLIFileAtomic(controllerCAPath, []byte(*controllerCAPEM), 0644); err != nil {
			return fmt.Errorf("write controller CA file: %w", err)
		}
		controllerRoots = roots
	} else if contents, err := os.ReadFile(controllerCAPath); err == nil {
		if hasFingerprint {
			if err := hostagent.VerifyControllerCAFingerprint(contents, fingerprint); err != nil {
				return fmt.Errorf("controller CA file failed fingerprint pin: %w", err)
			}
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(contents) {
			return errors.New("controller CA file contains no certificates")
		}
		controllerRoots = roots
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read controller CA file: %w", err)
	}

	var fetchedAgentCAPEM []byte
	if controllerRoots == nil {
		fetched, err := hostagent.FetchEnrollmentCA(ctx, hostagent.EnrollmentOptions{
			ControllerURL:  controllerURL,
			Fingerprint:    fingerprint,
			HasFingerprint: hasFingerprint,
			Timeout:        20 * time.Second,
		})
		if err != nil {
			return fmt.Errorf("fetch controller CA: %w", err)
		}
		if err := writeCLIFileAtomic(controllerCAPath, []byte(fetched.ControllerCAPEM), 0644); err != nil {
			return fmt.Errorf("write controller CA file: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(fetched.ControllerCAPEM)) {
			return errors.New("controller returned an invalid controller CA bundle")
		}
		controllerRoots = roots
		fetchedAgentCAPEM = []byte(fetched.AgentCAPEM)
	}

	var agentRoots *x509.CertPool
	var agentCAPEMToWrite []byte
	haveExistingAgentCA := false
	if contents, err := os.ReadFile(agentCAPath); err == nil {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(contents) {
			return errors.New("agent CA file contains no certificates")
		}
		agentRoots = roots
		haveExistingAgentCA = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read agent CA file: %w", err)
	}
	if agentRoots == nil && len(fetchedAgentCAPEM) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(fetchedAgentCAPEM) {
			return errors.New("controller returned an invalid agent CA bundle")
		}
		agentRoots = roots
		agentCAPEMToWrite = fetchedAgentCAPEM
	}

	client, err := hostagent.NewEnrollmentClientWithOptions(hostagent.EnrollmentOptions{ControllerURL: controllerURL, Roots: controllerRoots, Timeout: 20 * time.Second})
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	returnedAgentCAPEM, err := client.EnrollWithAgentCA(ctx, enrollmentToken, certPath, keyPath, agentRoots)
	if err != nil {
		return err
	}
	if len(agentCAPEMToWrite) == 0 && !haveExistingAgentCA {
		if strings.TrimSpace(string(returnedAgentCAPEM)) == "" {
			return errors.New("controller did not return an agent CA bundle")
		}
		agentCAPEMToWrite = returnedAgentCAPEM
	}
	if len(agentCAPEMToWrite) > 0 {
		if err := writeCLIFileAtomic(agentCAPath, agentCAPEMToWrite, 0644); err != nil {
			return fmt.Errorf("write agent CA file: %w", err)
		}
	}
	_ = os.Chmod(certPath, 0600)
	_ = os.Chmod(keyPath, 0600)
	fmt.Fprintf(stdout, "enrolled host agent\ncertificate: %s\n", certPath)
	return nil
}

func parseCLIFingerprint(raw string) ([32]byte, bool, error) {
	var fingerprint [32]byte
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fingerprint, false, nil
	}
	if len(raw) != 64 {
		return fingerprint, false, errors.New("controller CA fingerprint must be 64 hex characters")
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return fingerprint, false, errors.New("controller CA fingerprint must be 64 hex characters")
	}
	copy(fingerprint[:], decoded)
	return fingerprint, true, nil
}

func writeCLIFileAtomic(path string, contents []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".latticeve-agent-*")
	if err != nil {
		return err
	}
	name := file.Name()
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(name)
	}
	if err := file.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
