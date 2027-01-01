package backup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

func TestNewS3ClientDoesNotSetDefaultTotalTimeout(t *testing.T) {
	prev := allowLoopbackForTest
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = prev }()
	client, err := NewS3Client(S3Config{
		Endpoint:        "https://127.0.0.1:9000",
		Bucket:          "latticeve-backups",
		AccessKeyID:     "access",
		SecretAccessKey: "secret",
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	if client.httpClient.Timeout != 0 {
		t.Fatalf("default S3 client total timeout = %v, want 0 for streamed transfers", client.httpClient.Timeout)
	}
	tr, ok := client.httpClient.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout <= 0 {
		t.Fatalf("S3 transport must bound response headers, got %#v", client.httpClient.Transport)
	}
}

func TestS3ClientSigV4AndOperations(t *testing.T) {
	prev := allowLoopbackForTest
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = prev }()

	var gotAuth, gotDate, gotHash, gotPath, gotQuery string
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("x-amz-date")
		gotHash = r.Header.Get("x-amz-content-sha256")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery

		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				if r.URL.Path == "/forbidden" {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
					return
				}
				if r.URL.Path == "/missing" {
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`<Error><Code>NoSuchBucket</Code><Message>Bucket does not exist</Message></Error>`))
					return
				}
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>backups/a.qcow2</Key><Size>123</Size><ETag>"abc"</ETag></Contents></ListBucketResult>`))
				return
			}
			data, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodPut:
			buf := make([]byte, r.ContentLength)
			_, _ = r.Body.Read(buf)
			objects[r.URL.Path] = buf
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			if _, ok := objects[r.URL.Path]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	client, err := NewS3Client(S3Config{
		Endpoint:        srv.URL,
		Region:          "us-west-2",
		Bucket:          "lab-backups",
		Prefix:          "backups",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "secret-key",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	client.now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }

	ctx := context.Background()
	list, err := client.ListObjectsV2(ctx, "backups", 1)
	if err != nil {
		t.Fatalf("ListObjectsV2: %v", err)
	}
	if len(list) != 1 || list[0].Key != "backups/a.qcow2" || list[0].Size != 123 {
		t.Fatalf("unexpected list result: %+v", list)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20270101/us-west-2/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotDate != "20270101T000000Z" || gotHash != emptyPayloadSHA256 {
		t.Fatalf("unexpected date/hash headers: %q %q", gotDate, gotHash)
	}
	if gotPath != "/lab-backups" || !strings.Contains(gotQuery, "list-type=2") || !strings.Contains(gotQuery, "prefix=backups") {
		t.Fatalf("unexpected path/query: %q %q", gotPath, gotQuery)
	}

	if err := client.PutObject(ctx, "backups/test.bin", []byte("hello"), ""); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	exists, _, err := client.HeadObject(ctx, "backups/test.bin")
	if err != nil || !exists {
		t.Fatalf("HeadObject: exists=%v err=%v", exists, err)
	}
	data, err := client.GetObject(ctx, "backups/test.bin", 1024)
	if err != nil || string(data) != "hello" {
		t.Fatalf("GetObject: data=%q err=%v", string(data), err)
	}
	if err := client.DeleteObject(ctx, "backups/test.bin"); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}

	// Test virtual-host URL construction.
	vh, err := NewS3Client(S3Config{
		Endpoint:        "https://s3.example.com",
		Region:          "us-east-1",
		Bucket:          "my-bucket",
		AccessKeyID:     "AKIA",
		SecretAccessKey: "SEC",
		ForcePathStyle:  false,
	})
	if err != nil {
		t.Fatalf("virtual-host client: %v", err)
	}
	u, host := vh.objectURL("backups/snap.raw", nil)
	if host != "my-bucket.s3.example.com" || u.Path != "/backups/snap.raw" {
		t.Fatalf("unexpected virtual-host url=%q host=%q", u.String(), host)
	}

	// TestTarget error cases (403, 404).
	for _, tc := range []struct {
		bucket string
		want   string
	}{
		{"lab-backups", "Connected to s3://lab-backups/backups"},
		{"forbidden", "AccessDenied"},
		{"missing", "NoSuchBucket"},
	} {
		ok, msg, _ := TestTarget(ctx, catalog.BackupTargetCredentials{
			Target: catalog.BackupTarget{
				Kind:             "s3",
				S3Endpoint:       srv.URL,
				S3Region:         "us-west-2",
				S3Bucket:         tc.bucket,
				S3Prefix:         "backups",
				S3AccessKeyID:    "AKIAEXAMPLE",
				S3ForcePathStyle: true,
			},
			S3SecretAccessKey: "secret-key",
		})
		if (tc.bucket == "lab-backups") != ok || !strings.Contains(msg, tc.want) {
			t.Fatalf("bucket %s: ok=%v msg=%q (want %q)", tc.bucket, ok, msg, tc.want)
		}
	}
}

func TestS3ClientRejectsMetadataAndInvalidEndpoints(t *testing.T) {
	for _, ep := range []string{
		"http://169.254.169.254",
		"http://100.100.100.200",
		"https://metadata.google.internal",
		"https://user:pass@s3.example.com",
		"https://s3.example.com?foo=bar",
		"ftp://s3.example.com",
	} {
		if _, err := NewS3Client(S3Config{
			Endpoint:        ep,
			Bucket:          "b",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
		}); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", ep)
		}
	}
}

func TestNFSTargetLocalAndTCPProbe(t *testing.T) {
	dir := t.TempDir()
	ok, msg, _ := TestTarget(context.Background(), catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{
			Kind:          "nfs",
			NFSServer:     "192.168.1.50",
			NFSExportPath: "/export/backups",
			NFSLocalPath:  dir,
		},
	})
	if !ok || !strings.Contains(msg, "writable") {
		t.Fatalf("expected writable local dir probe ok, got ok=%v msg=%q", ok, msg)
	}

	missing := filepath.Join(dir, "does-not-exist")
	ok, _, _ = TestTarget(context.Background(), catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{
			Kind:          "nfs",
			NFSServer:     "192.168.1.50",
			NFSExportPath: "/export/backups",
			NFSLocalPath:  missing,
		},
	})
	if ok {
		t.Fatal("expected missing local path probe to fail")
	}

	// File instead of directory should fail.
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok, _, _ = TestTarget(context.Background(), catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{
			Kind:          "nfs",
			NFSServer:     "192.168.1.50",
			NFSExportPath: "/export/backups",
			NFSLocalPath:  f,
		},
	})
	if ok {
		t.Fatal("expected file local path probe to fail")
	}
}
