package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/k3s"
)

type OfficialK3sTemplateStore interface {
	UpsertOfficialK3sTemplate(context.Context, catalog.OfficialK3sTemplateSpec) (catalog.Template, error)
}

type K3sCatalogTemplateLister interface {
	ListTemplates(context.Context) ([]catalog.Template, error)
}

type K3sCatalogHostLister interface {
	ListZones(context.Context) ([]catalog.Zone, error)
	ListHosts(context.Context, string) ([]catalog.Host, error)
}

// K3sImageSyncLocker serializes catalog syncs across controller replicas.
type K3sImageSyncLocker interface {
	WithK3sImageSyncLock(context.Context, func(context.Context) error) error
}

// K3sImageSyncer fetches the upstream K3s image catalog (index.json published by
// LatticeVE-k3s-images), caches it for operator browsing/selection, and
// optionally auto-imports images according to AutoImport ("off", "matching-arch",
// or "all").
type K3sImageSyncer struct {
	Store       OfficialK3sTemplateStore
	Templates   K3sCatalogTemplateLister
	Hosts       K3sCatalogHostLister
	ManifestURL string
	HTTPClient  *http.Client
	Interval    time.Duration
	Timeout     time.Duration
	AutoImport  string
	Logf        func(string, ...any)

	syncMu        sync.Mutex
	mu            sync.RWMutex
	cached        k3s.ImageManifest
	cachedAt      time.Time
	hasCachedData bool
}

func (s *K3sImageSyncer) withSyncLock(ctx context.Context, fn func(context.Context) error) error {
	if s == nil {
		return errors.New("k3s image syncer is not configured")
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if locker, ok := s.Store.(K3sImageSyncLocker); ok {
		return locker.WithK3sImageSyncLock(ctx, fn)
	}
	return fn(ctx)
}

func (s *K3sImageSyncer) effectiveManifestURL() (string, bool) {
	if s == nil {
		return "", false
	}
	manifestURL := strings.TrimSpace(s.ManifestURL)
	if manifestURL == "" {
		manifestURL = k3s.DefaultImageCatalogURL
	}
	switch strings.ToLower(manifestURL) {
	case "off", "disabled":
		return "", false
	}
	return manifestURL, true
}

func (s *K3sImageSyncer) autoImportMode() string {
	switch strings.ToLower(strings.TrimSpace(s.AutoImport)) {
	case "off", "none", "false", "0":
		return "off"
	case "matching-arch", "matching_arch", "hosts":
		return "matching-arch"
	default:
		return "all"
	}
}

func (s *K3sImageSyncer) Run(ctx context.Context, report func(error)) error {
	if s == nil || s.Store == nil {
		return errors.New("k3s image syncer requires a template store")
	}
	if _, enabled := s.effectiveManifestURL(); !enabled {
		return nil
	}
	interval := s.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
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
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if report != nil {
			report(err)
		}
		if err == nil && s.Logf != nil && count > 0 {
			s.Logf("synced %d official k3s image(s)", count)
		}
		if ctx.Err() != nil {
			return ctx.Err()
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

// FetchCatalog returns the upstream manifest, using the cached copy when fresh
// unless forceRefresh is true.
func (s *K3sImageSyncer) FetchCatalog(ctx context.Context, forceRefresh bool) (k3s.ImageManifest, time.Time, error) {
	manifestURL, enabled := s.effectiveManifestURL()
	if !enabled {
		return k3s.ImageManifest{}, time.Time{}, nil
	}
	ttl := s.Interval
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if !forceRefresh {
		s.mu.RLock()
		if s.hasCachedData && time.Since(s.cachedAt) < ttl {
			m, at := s.cached, s.cachedAt
			s.mu.RUnlock()
			return m, at, nil
		}
		s.mu.RUnlock()
	}
	fetchCtx := ctx
	cancel := func() {}
	if s.Timeout > 0 {
		fetchCtx, cancel = context.WithTimeout(ctx, s.Timeout)
	}
	manifest, err := k3s.FetchImageManifest(fetchCtx, manifestURL, s.HTTPClient)
	cancel()
	if err != nil {
		return k3s.ImageManifest{}, time.Time{}, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	s.cached = manifest
	s.cachedAt = now
	s.hasCachedData = true
	s.mu.Unlock()
	return manifest, now, nil
}

func (s *K3sImageSyncer) enabledHostArches(ctx context.Context) map[string]bool {
	arches := make(map[string]bool)
	if s == nil || s.Hosts == nil {
		return arches
	}
	zones, err := s.Hosts.ListZones(ctx)
	if err != nil {
		return arches
	}
	for _, z := range zones {
		hosts, err := s.Hosts.ListHosts(ctx, z.ID)
		if err != nil {
			continue
		}
		for _, h := range hosts {
			if h.State == "enabled" && h.Architecture != "" {
				arches[strings.ToLower(strings.TrimSpace(h.Architecture))] = true
			}
		}
	}
	return arches
}

func manifestEntryToSpec(image k3s.ImageManifestEntry) catalog.OfficialK3sTemplateSpec {
	return catalog.OfficialK3sTemplateSpec{
		Name:               image.Name,
		ImageRef:           image.Rootfs.URL,
		OSType:             image.OSType,
		Format:             image.Format,
		Architecture:       image.Arch,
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
}

func (s *K3sImageSyncer) SyncOnce(ctx context.Context) (int, error) {
	if s == nil || s.Store == nil {
		return 0, errors.New("k3s image syncer requires a template store")
	}
	if _, enabled := s.effectiveManifestURL(); !enabled {
		return 0, nil
	}
	count := 0
	err := s.withSyncLock(ctx, func(ctx context.Context) error {
		manifest, _, err := s.FetchCatalog(ctx, true)
		if err != nil {
			return err
		}
		mode := s.autoImportMode()
		if mode == "off" {
			return nil
		}
		var allowedArches map[string]bool
		if mode == "matching-arch" {
			allowedArches = s.enabledHostArches(ctx)
		}
		var errs []error
		for _, image := range manifest.Images {
			if mode == "matching-arch" && !allowedArches[image.Arch] {
				continue
			}
			if _, err := s.Store.UpsertOfficialK3sTemplate(ctx, manifestEntryToSpec(image)); err != nil {
				errs = append(errs, fmt.Errorf("template %s: %w", image.Name, err))
				continue
			}
			count++
		}
		return errors.Join(errs...)
	})
	return count, err
}

// ListCatalog returns upstream K3s catalog images annotated with local import
// status and host architecture availability.
func (s *K3sImageSyncer) ListCatalog(ctx context.Context, forceRefresh bool) ([]catalog.K3sCatalogImage, time.Time, error) {
	if s == nil {
		return nil, time.Time{}, errors.New("k3s image syncer is not configured")
	}
	manifest, fetchedAt, err := s.FetchCatalog(ctx, forceRefresh)
	if err != nil {
		return nil, time.Time{}, err
	}
	byKey := make(map[string]catalog.Template)
	byName := make(map[string]catalog.Template)
	if s.Templates != nil {
		if tpls, listErr := s.Templates.ListTemplates(ctx); listErr == nil {
			for _, t := range tpls {
				if t.ProjectID != "" {
					continue
				}
				byName[t.Name] = t
				if t.OfficialK3s {
					arch := t.Architecture
					if arch == "" {
						arch = "amd64"
					}
					byKey[t.K3sVersion+"/"+t.Format+"/"+arch] = t
				}
			}
		}
	}
	arches := s.enabledHostArches(ctx)

	out := make([]catalog.K3sCatalogImage, 0, len(manifest.Images))
	for _, img := range manifest.Images {
		item := catalog.K3sCatalogImage{
			K3sVersion:         img.K3sVersion,
			Architecture:       img.Arch,
			Format:             img.Format,
			Name:               img.Name,
			OSType:             img.OSType,
			MinimumCPUs:        img.MinimumCPUs,
			MinimumMemoryBytes: img.MinimumMemoryBytes,
			RootfsSizeBytes:    img.Rootfs.SizeBytes,
			RootfsSHA256:       img.Rootfs.SHA256,
			KernelVersion:      img.Kernel.Version,
			KernelSizeBytes:    img.Kernel.SizeBytes,
			KernelSHA256:       img.Kernel.SHA256,
			CiliumVersion:      img.CiliumVersion,
			HelmVersion:        img.HelmVersion,
			Status:             "not_imported",
			HostAvailable:      arches[img.Arch],
		}
		tpl, found := byKey[img.K3sVersion+"/"+img.Format+"/"+img.Arch]
		if !found {
			tpl, found = byName[img.Name]
		}
		if found {
			item.TemplateID = tpl.ID
			item.ImportError = tpl.ImportError
			switch tpl.State {
			case "ready":
				item.Status = "ready"
			case "error":
				item.Status = "error"
			default:
				item.Status = "preparing"
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].K3sVersion != out[j].K3sVersion {
			return out[i].K3sVersion > out[j].K3sVersion
		}
		return out[i].Architecture < out[j].Architecture
	})
	return out, fetchedAt, nil
}

// ImportImage upserts a single selected image from the upstream K3s catalog so
// the background TemplateImporter downloads and verifies its rootfs and kernel.
func (s *K3sImageSyncer) ImportImage(ctx context.Context, name, k3sVersion, arch string) (catalog.Template, error) {
	if s == nil || s.Store == nil {
		return catalog.Template{}, errors.New("k3s image syncer is not configured")
	}
	name = strings.TrimSpace(name)
	k3sVersion = strings.TrimSpace(k3sVersion)
	arch = strings.TrimSpace(arch)
	if name == "" && k3sVersion == "" {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	if arch != "" && arch != "amd64" && arch != "arm64" {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	find := func(manifest k3s.ImageManifest) (k3s.ImageManifestEntry, bool, bool) {
		var matched k3s.ImageManifestEntry
		matches := 0
		for _, img := range manifest.Images {
			if name != "" {
				if img.Name != name || (k3sVersion != "" && img.K3sVersion != k3sVersion) || (arch != "" && img.Arch != arch) {
					continue
				}
			} else if img.K3sVersion != k3sVersion || (arch != "" && img.Arch != arch) {
				continue
			}
			matched = img
			matches++
		}
		if matches == 0 {
			return k3s.ImageManifestEntry{}, false, false
		}
		if matches > 1 {
			return k3s.ImageManifestEntry{}, false, true
		}
		return matched, true, false
	}

	manifest, _, err := s.FetchCatalog(ctx, false)
	if err != nil {
		return catalog.Template{}, err
	}
	entry, ok, ambiguous := find(manifest)
	if ambiguous {
		return catalog.Template{}, catalog.ErrInvalidSpecification
	}
	if !ok {
		manifest, _, err = s.FetchCatalog(ctx, true)
		if err != nil {
			return catalog.Template{}, err
		}
		entry, ok, ambiguous = find(manifest)
		if ambiguous {
			return catalog.Template{}, catalog.ErrInvalidSpecification
		}
		if !ok {
			return catalog.Template{}, catalog.ErrNotFound
		}
	}
	var tpl catalog.Template
	err = s.withSyncLock(ctx, func(ctx context.Context) error {
		var upsertErr error
		tpl, upsertErr = s.Store.UpsertOfficialK3sTemplate(ctx, manifestEntryToSpec(entry))
		return upsertErr
	})
	return tpl, err
}
