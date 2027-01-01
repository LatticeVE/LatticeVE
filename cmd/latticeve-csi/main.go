package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/latticeve/latticeve/internal/csi"
	"github.com/latticeve/latticeve/internal/version"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	endpoint := flag.String("endpoint", envOr("LATTICEVE_CSI_ENDPOINT", "unix:///csi/csi.sock"), "CSI gRPC socket endpoint (unix:// or tcp://)")
	mode := flag.String("mode", envOr("LATTICEVE_CSI_MODE", "all"), "Driver mode: all, controller, or node")
	nodeID := flag.String("node-id", envOr("LATTICEVE_CSI_NODE_ID", envOr("NODE_NAME", "")), "Kubernetes node name / LatticeVE VM identifier")
	controllerURL := flag.String("controller-url", envOr("LATTICEVE_ENDPOINT", ""), "LatticeVE controller base URL")
	apiKey := flag.String("api-key", envOr("LATTICEVE_API_KEY", ""), "LatticeVE API key (prefer LATTICEVE_API_KEY env var)")
	projectID := flag.String("project-id", envOr("LATTICEVE_PROJECT_ID", ""), "LatticeVE project UUID")
	clusterID := flag.String("cluster-id", envOr("LATTICEVE_CLUSTER_ID", ""), "Optional K3s cluster UUID for node name resolution")
	zoneID := flag.String("zone-id", envOr("LATTICEVE_ZONE_ID", ""), "Default LatticeVE zone UUID for new volumes")
	storagePoolID := flag.String("storage-pool-id", envOr("LATTICEVE_STORAGE_POOL_ID", ""), "Default LatticeVE storage pool UUID for new volumes")
	caFile := flag.String("ca-file", envOr("LATTICEVE_CA_FILE", ""), "Optional PEM CA bundle for controller TLS")
	insecure := flag.Bool("insecure", strings.EqualFold(os.Getenv("LATTICEVE_INSECURE"), "true"), "Skip TLS verification for controller")
	allowHTTP := flag.Bool("allow-http", strings.EqualFold(os.Getenv("LATTICEVE_ALLOW_HTTP"), "true"), "Allow plaintext HTTP to non-loopback controller")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Format("latticeve-csi"))
		return
	}

	var api csi.API
	if *mode == "all" || *mode == "controller" {
		client, err := csi.NewHTTPClient(csi.ClientConfig{
			Endpoint:  *controllerURL,
			APIKey:    *apiKey,
			ProjectID: *projectID,
			ClusterID: *clusterID,
			CAFile:    *caFile,
			Insecure:  *insecure,
			AllowHTTP: *allowHTTP,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "latticeve-csi: %v\n", err)
			os.Exit(1)
		}
		api = client
	}

	drv, err := csi.NewDriver(csi.Config{
		Endpoint:             *endpoint,
		Mode:                 *mode,
		NodeID:               *nodeID,
		DefaultZoneID:        *zoneID,
		DefaultStoragePoolID: *storagePoolID,
	}, api, csi.NewMounter())
	if err != nil {
		fmt.Fprintf(os.Stderr, "latticeve-csi: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := drv.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "latticeve-csi: %v\n", err)
		os.Exit(1)
	}
}
