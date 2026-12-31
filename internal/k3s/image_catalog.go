package k3s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/netguard"
	"github.com/latticeve/latticeve/internal/templates"
)

const (
	DefaultImageCatalogURL = "https://github.com/LatticeVE/LatticeVE-k3s-images/releases/latest/download/index.json"
	maxImageManifestBytes  = 1 << 20
)

var kernelVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9]+)*$`)

type ImageArtifact struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
}

type ImageKernel struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
}

type ImageManifestEntry struct {
	K3sVersion         string        `json:"k3s_version"`
	Arch               string        `json:"arch"`
	Format             string        `json:"format"`
	Name               string        `json:"name"`
	OSType             string        `json:"os_type"`
	MinimumCPUs        int           `json:"minimum_cpus"`
	MinimumMemoryBytes int64         `json:"minimum_memory_bytes"`
	Rootfs             ImageArtifact `json:"rootfs"`
	Kernel             ImageKernel   `json:"kernel"`
	CiliumVersion      string        `json:"cilium_version,omitempty"`
	HelmVersion        string        `json:"helm_version,omitempty"`
}

type ImageManifest struct {
	Schema int                  `json:"schema"`
	Images []ImageManifestEntry `json:"images"`
}

func imageVersionTag(version string) string {
	return strings.ReplaceAll(version, "+", "-")
}

// ParseImageManifest validates and normalizes the catalog manifest published by
// LatticeVE-k3s-images.
func ParseImageManifest(body []byte) (ImageManifest, error) {
	var manifest ImageManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return ImageManifest{}, fmt.Errorf("decode image manifest: %w", err)
	}
	if manifest.Schema != 1 {
		return ImageManifest{}, fmt.Errorf("unsupported image manifest schema %d", manifest.Schema)
	}
	if len(manifest.Images) == 0 {
		return ImageManifest{}, errors.New("image manifest has no images")
	}
	seen := make(map[string]struct{}, len(manifest.Images))
	for i := range manifest.Images {
		entry := &manifest.Images[i]
		entry.K3sVersion = strings.TrimSpace(entry.K3sVersion)
		entry.Arch = strings.TrimSpace(entry.Arch)
		entry.Format = strings.TrimSpace(entry.Format)
		entry.Name = strings.TrimSpace(entry.Name)
		entry.OSType = strings.TrimSpace(entry.OSType)
		entry.Rootfs.URL = strings.TrimSpace(entry.Rootfs.URL)
		entry.Rootfs.SHA256 = strings.ToLower(strings.TrimSpace(entry.Rootfs.SHA256))
		entry.Kernel.Version = strings.TrimSpace(entry.Kernel.Version)
		entry.Kernel.URL = strings.TrimSpace(entry.Kernel.URL)
		entry.Kernel.SHA256 = strings.ToLower(strings.TrimSpace(entry.Kernel.SHA256))
		entry.CiliumVersion = strings.TrimSpace(entry.CiliumVersion)
		entry.HelmVersion = strings.TrimSpace(entry.HelmVersion)

		if !ValidK3sVersion(entry.K3sVersion) {
			return ImageManifest{}, fmt.Errorf("image %d has invalid k3s_version %q", i, entry.K3sVersion)
		}
		if entry.Arch != "amd64" && entry.Arch != "arm64" {
			return ImageManifest{}, fmt.Errorf("image %d has unsupported arch %q", i, entry.Arch)
		}
		if entry.Format != "firecracker_ext4" {
			return ImageManifest{}, fmt.Errorf("image %d has unsupported format %q", i, entry.Format)
		}
		if entry.Name == "" {
			entry.Name = "almalinux10-k3s-" + imageVersionTag(entry.K3sVersion) + "-" + entry.Arch
		}
		if len([]rune(entry.Name)) > 128 || strings.ContainsAny(entry.Name, "\x00\r\n\t") {
			return ImageManifest{}, fmt.Errorf("image %d has invalid name", i)
		}
		if entry.OSType == "" {
			entry.OSType = "linux"
		}
		if len([]rune(entry.OSType)) > 128 || strings.ContainsAny(entry.OSType, "\x00\r\n\t") {
			return ImageManifest{}, fmt.Errorf("image %d has invalid os_type", i)
		}
		if entry.MinimumCPUs == 0 {
			entry.MinimumCPUs = 1
		}
		if entry.MinimumCPUs < 1 || entry.MinimumCPUs > 1024 {
			return ImageManifest{}, fmt.Errorf("image %d has invalid minimum_cpus", i)
		}
		if entry.MinimumMemoryBytes == 0 {
			entry.MinimumMemoryBytes = 512 << 20
		}
		if entry.MinimumMemoryBytes < 64<<20 {
			return ImageManifest{}, fmt.Errorf("image %d has invalid minimum_memory_bytes", i)
		}
		if _, err := templates.ValidateSourceURL(entry.Rootfs.URL); err != nil {
			return ImageManifest{}, fmt.Errorf("image %d has invalid rootfs url", i)
		}
		if sha, ok := templates.ValidSourceSHA256(entry.Rootfs.SHA256); !ok || sha == "" {
			return ImageManifest{}, fmt.Errorf("image %d has invalid rootfs sha256", i)
		}
		if entry.Rootfs.SizeBytes <= 0 || entry.Rootfs.SizeBytes%512 != 0 {
			return ImageManifest{}, fmt.Errorf("image %d has invalid rootfs size", i)
		}
		if !kernelVersionPattern.MatchString(entry.Kernel.Version) {
			return ImageManifest{}, fmt.Errorf("image %d has invalid kernel version %q", i, entry.Kernel.Version)
		}
		if _, err := templates.ValidateSourceURL(entry.Kernel.URL); err != nil {
			return ImageManifest{}, fmt.Errorf("image %d has invalid kernel url", i)
		}
		if sha, ok := templates.ValidSourceSHA256(entry.Kernel.SHA256); !ok || sha == "" {
			return ImageManifest{}, fmt.Errorf("image %d has invalid kernel sha256", i)
		}
		if entry.Kernel.SizeBytes <= 0 {
			return ImageManifest{}, fmt.Errorf("image %d has invalid kernel size", i)
		}
		if len(entry.CiliumVersion) > 64 || strings.ContainsAny(entry.CiliumVersion, " \t\r\n\x00") {
			return ImageManifest{}, fmt.Errorf("image %d has invalid cilium_version", i)
		}
		key := entry.K3sVersion + "/" + entry.Format + "/" + entry.Arch
		if _, exists := seen[key]; exists {
			return ImageManifest{}, fmt.Errorf("duplicate image entry for %s (%s)", entry.K3sVersion, entry.Arch)
		}
		seen[key] = struct{}{}
	}
	return manifest, nil
}

// FetchImageManifest downloads an image manifest over HTTPS and parses it.
// The manifest URL is operator-configured and defaults to public HTTPS targets,
// with private/LAN mirrors permitted when LATTICEVE_ALLOW_PRIVATE_K3S_MANIFEST
// or LATTICEVE_ALLOW_PRIVATE_URLS is enabled.
func FetchImageManifest(ctx context.Context, manifestURL string, client *http.Client) (ImageManifest, error) {
	manifestURL = strings.TrimSpace(manifestURL)
	if manifestURL == "" || len(manifestURL) > 2048 {
		return ImageManifest{}, errors.New("image manifest URL is required")
	}
	opts := netguard.Options{
		AllowPrivate:   netguard.AllowPrivateK3sManifest(),
		AllowHTTP:      false,
		AllowRedirects: true,
		MaxRedirects:   5,
	}
	if _, err := netguard.ValidateURL(manifestURL, opts); err != nil {
		if opts.AllowPrivate {
			return ImageManifest{}, errors.New("image manifest URL must be a valid HTTPS URL (loopback and metadata addresses are blocked)")
		}
		return ImageManifest{}, errors.New("image manifest URL must be a public HTTPS URL")
	}
	ownedClient := false
	if client == nil {
		client = netguard.NewSafeHTTPClient(20*time.Second, opts)
		ownedClient = true
	} else {
		cloned := *client
		cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= opts.MaxRedirects {
				return netguard.ErrTooManyRedirects
			}
			_, err := netguard.ValidateURL(req.URL.String(), opts)
			return err
		}
		client = &cloned
	}
	if ownedClient {
		defer client.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return ImageManifest{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "latticeve-k3s-image-catalog/1")
	resp, err := client.Do(req)
	if err != nil {
		return ImageManifest{}, fmt.Errorf("fetch image manifest: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ImageManifest{}, fmt.Errorf("image manifest endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxImageManifestBytes+1))
	if err != nil {
		return ImageManifest{}, fmt.Errorf("read image manifest: %w", err)
	}
	if len(body) > maxImageManifestBytes {
		return ImageManifest{}, errors.New("image manifest exceeds size limit")
	}
	return ParseImageManifest(body)
}
