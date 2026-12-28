package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/latticeve/latticeve/internal/hostagent"
)

var runDoctor = hostagent.RunDoctor

func runDoctorCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	jsonOutput := flags.Bool("json", false, "output checks as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("usage: latticeve-agent doctor [--json]")
	}
	opts := hostagent.DoctorOptions{
		StoragePools:      os.Getenv("LATTICEVE_AGENT_STORAGE_POOLS"),
		FirecrackerKernel: os.Getenv("LATTICEVE_FIRECRACKER_KERNEL"),
		FirecrackerBin:    os.Getenv("LATTICEVE_FIRECRACKER_BIN"),
		FirecrackerJailer: os.Getenv("LATTICEVE_FIRECRACKER_JAILER_BIN"),
		ControllerURL:     os.Getenv("LATTICEVE_CONTROLLER_URL"),
		ControllerCAFile:  os.Getenv("LATTICEVE_CONTROLLER_CA_FILE"),
		AgentCAFile:       os.Getenv("LATTICEVE_AGENT_CA_CERT_FILE"),
		CertificateFile:   os.Getenv("LATTICEVE_AGENT_CERT_FILE"),
		KeyFile:           os.Getenv("LATTICEVE_AGENT_KEY_FILE"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	checks := runDoctor(ctx, opts)
	failed := 0
	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(checks); err != nil {
			return err
		}
	} else {
		for _, check := range checks {
			fmt.Fprintf(stdout, "[%s] %s: %s\n", check.Status, check.ID, check.Detail)
		}
	}
	for _, check := range checks {
		if check.Status == hostagent.DoctorStatusFail {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("doctor found %d failed check(s)", failed)
	}
	return nil
}
