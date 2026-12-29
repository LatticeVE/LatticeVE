package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

type OfficialK3sTemplateStore interface {
	UpsertOfficialK3sTemplate(context.Context, catalog.OfficialK3sTemplateSpec) (catalog.Template, error)
}

// K3sImageSyncer keeps the controller's global official K3s templates in sync
// with the manifest published by LatticeVE-k3s-images.
type K3sImageSyncer struct {
	Store       OfficialK3sTemplateStore
	ManifestURL string
	HTTPClient  *http.Client
	Interval    time.Duration
	Timeout     time.Duration
	Logf        func(string, ...any)
}

func (s *K3sImageSyncer) Run(ctx context.Context, report func(error)) error {
	if s == nil || s.Store == nil {
		return errors.New("k3s image syncer requires a template store")
	}
	manifestURL := strings.TrimSpace(s.ManifestURL)
	if manifestURL == "" {
		manifestURL = k3s.DefaultImageCatalogURL
	}
	switch strings.ToLower(manifestURL) {
	case "off", "disabled":
		return nil
	}
	interval := s.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	lastErr := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		syncCtx := ctx
		cancel := func() {}
		if s.Timeout > 0 {
			syncCtx, cancel = context.WithTimeout(ctx, s.Timeout)
		}
		count, err := s.SyncOnce(syncCtx)
		cancel()
		if err != nil {
			if report != nil && err.Error() != lastErr {
				report(err)
			}
			lastErr = err.Error()
		} else {
			lastErr = ""
			if s.Logf != nil && count > 0 {
				s.Logf("synced %d official k3s image(s)", count)
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *K3sImageSyncer) SyncOnce(ctx context.Context) (int, error) {
	if s == nil || s.Store == nil {
		return 0, errors.New("k3s image syncer requires a template store")
	}
	manifestURL := strings.TrimSpace(s.ManifestURL)
	if manifestURL == "" {
		manifestURL = k3s.DefaultImageCatalogURL
	}
	switch strings.ToLower(manifestURL) {
	case "off", "disabled":
		return 0, nil
	}
	manifest, err := k3s.FetchImageManifest(ctx, manifestURL, s.HTTPClient)
	if err != nil {
		return 0, err
	}
	count := 0
	var errs []error
	for _, image := range manifest.Images {
		spec := catalog.OfficialK3sTemplateSpec{
			Name:               image.Name,
			ImageRef:           image.Rootfs.URL,
			OSType:             image.OSType,
			Format:             image.Format,
			MinimumCPUs:        image.MinimumCPUs,
			MinimumMemoryBytes: image.MinimumMemoryBytes,
			SourceURL:          image.Rootfs.URL,
			SourceSHA256:       image.Rootfs.SHA256,
			K3sVersion:         image.K3sVersion,
			KernelVersion:      image.Kernel.Version,
			KernelURL:          image.Kernel.URL,
			KernelSHA256:       image.Kernel.SHA256,
			CiliumVersion:      image.CiliumVersion,
		}
		if _, err := s.Store.UpsertOfficialK3sTemplate(ctx, spec); err != nil {
			errs = append(errs, fmt.Errorf("template %s: %w", image.Name, err))
			continue
		}
		count++
	}
	return count, errors.Join(errs...)
}
