package backup

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

// TestTarget verifies reachability and credentials for an S3 or NFS backup target.
func TestTarget(ctx context.Context, creds catalog.BackupTargetCredentials) (ok bool, message string, latencyMs int64) {
	start := time.Now()
	defer func() {
		latencyMs = time.Since(start).Milliseconds()
	}()

	t := creds.Target
	switch t.Kind {
	case "s3":
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		client, err := NewS3Client(S3Config{
			Endpoint:           t.S3Endpoint,
			Region:             t.S3Region,
			Bucket:             t.S3Bucket,
			Prefix:             t.S3Prefix,
			AccessKeyID:        t.S3AccessKeyID,
			SecretAccessKey:    creds.S3SecretAccessKey,
			ForcePathStyle:     t.S3ForcePathStyle,
			InsecureSkipVerify: t.S3InsecureSkipVerify,
			CACertPEM:          creds.S3CACertPEM,
			Timeout:            10 * time.Second,
		})
		if err != nil {
			return false, err.Error(), 0
		}
		if _, err := client.ListObjectsV2(probeCtx, t.S3Prefix, 1); err != nil {
			return false, fmt.Sprintf("S3 check failed: %v", err), 0
		}
		if t.S3Prefix != "" {
			return true, fmt.Sprintf("Connected to s3://%s/%s", t.S3Bucket, t.S3Prefix), 0
		}
		return true, fmt.Sprintf("Connected to s3://%s", t.S3Bucket), 0

	case "nfs":
		if local := strings.TrimSpace(t.NFSLocalPath); local != "" {
			info, err := os.Stat(local)
			if err != nil {
				return false, fmt.Sprintf("NFS local path check failed: %v", err), 0
			}
			if !info.IsDir() {
				return false, fmt.Sprintf("NFS local path %q is not a directory", local), 0
			}
			f, err := os.CreateTemp(local, ".latticeve-probe-*")
			if err != nil {
				return false, fmt.Sprintf("NFS local path is not writable: %v", err), 0
			}
			name := f.Name()
			_ = f.Close()
			if err := os.Remove(name); err != nil {
				return false, fmt.Sprintf("NFS probe cleanup failed: %v", err), 0
			}
			return true, fmt.Sprintf("Verified writable NFS mount at %s", local), 0
		}
		dialer := net.Dialer{Timeout: 5 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(t.NFSServer, "2049"))
		if err != nil {
			return false, fmt.Sprintf("NFS server %s:2049 unreachable: %v", t.NFSServer, err), 0
		}
		_ = conn.Close()
		return true, fmt.Sprintf("NFS server reachable at %s:2049 (%s)", t.NFSServer, t.NFSExportPath), 0

	default:
		return false, fmt.Sprintf("unsupported backup target kind %q", t.Kind), 0
	}
}
