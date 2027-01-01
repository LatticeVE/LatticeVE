package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/latticeve/latticeve/internal/catalog"
)

// Repository abstracts off-cluster backup object storage across S3 and NFS backends.
type Repository interface {
	PutBytes(ctx context.Context, key string, data []byte, contentType string) (int64, string, error)
	GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error)
	PutFile(ctx context.Context, key, filePath string) (int64, string, error)
	GetToFile(ctx context.Context, key, destPath, expectedSHA256 string) (int64, string, error)
	Delete(ctx context.Context, key string) error
}

func sanitizeObjectKey(raw string) (string, error) {
	k := strings.Trim(strings.TrimSpace(raw), "/")
	if k == "" || strings.ContainsAny(k, "\x00\r\n\\") {
		return "", errors.New("invalid backup object key")
	}
	for _, seg := range strings.Split(k, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid backup object key segment %q", seg)
		}
	}
	return path.Clean(k), nil
}

// NewRepository constructs a Repository from decrypted target credentials.
func NewRepository(creds catalog.BackupTargetCredentials) (Repository, error) {
	t := creds.Target
	switch t.Kind {
	case "s3":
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
		})
		if err != nil {
			return nil, err
		}
		return &s3Repo{client: client, prefix: strings.Trim(strings.TrimSpace(t.S3Prefix), "/")}, nil

	case "nfs":
		cleanRoot, err := ValidateNFSLocalPath(t.NFSLocalPath)
		if err != nil {
			return nil, err
		}
		return &nfsRepo{root: cleanRoot}, nil

	default:
		return nil, fmt.Errorf("unsupported backup target kind %q", t.Kind)
	}
}

// NewRepositoryFromHostConfig constructs a Repository from the hydrated mTLS task config.
func NewRepositoryFromHostConfig(cfg *catalog.HostBackupTargetConfig) (Repository, error) {
	if cfg == nil {
		return nil, errors.New("missing backup target configuration")
	}
	return NewRepository(catalog.BackupTargetCredentials{
		Target: catalog.BackupTarget{
			Kind:                 cfg.Kind,
			S3Endpoint:           cfg.S3Endpoint,
			S3Region:             cfg.S3Region,
			S3Bucket:             cfg.S3Bucket,
			S3Prefix:             cfg.S3Prefix,
			S3AccessKeyID:        cfg.S3AccessKeyID,
			S3ForcePathStyle:     cfg.S3ForcePathStyle,
			S3InsecureSkipVerify: cfg.S3InsecureSkipVerify,
			NFSServer:            cfg.NFSServer,
			NFSExportPath:        cfg.NFSExportPath,
			NFSMountOptions:      cfg.NFSMountOptions,
			NFSLocalPath:         cfg.NFSLocalPath,
		},
		S3SecretAccessKey: cfg.S3SecretAccessKey,
		S3CACertPEM:       cfg.S3CACertPEM,
	})
}

type s3Repo struct {
	client *S3Client
	prefix string
}

func (r *s3Repo) fullKey(key string) (string, error) {
	clean, err := sanitizeObjectKey(key)
	if err != nil {
		return "", err
	}
	if r.prefix != "" {
		return r.prefix + "/" + clean, nil
	}
	return clean, nil
}

func (r *s3Repo) PutBytes(ctx context.Context, key string, data []byte, contentType string) (int64, string, error) {
	fk, err := r.fullKey(key)
	if err != nil {
		return 0, "", err
	}
	if err := r.client.PutObject(ctx, fk, data, contentType); err != nil {
		return 0, "", err
	}
	return int64(len(data)), sha256Hex(data), nil
}

func (r *s3Repo) GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	fk, err := r.fullKey(key)
	if err != nil {
		return nil, err
	}
	return r.client.GetObject(ctx, fk, maxBytes)
}

func (r *s3Repo) PutFile(ctx context.Context, key, filePath string) (int64, string, error) {
	fk, err := r.fullKey(key)
	if err != nil {
		return 0, "", err
	}
	return r.client.PutObjectFile(ctx, fk, filePath, "application/octet-stream")
}

func (r *s3Repo) GetToFile(ctx context.Context, key, destPath, expectedSHA256 string) (int64, string, error) {
	fk, err := r.fullKey(key)
	if err != nil {
		return 0, "", err
	}
	return r.client.GetObjectToFile(ctx, fk, destPath, expectedSHA256)
}

func (r *s3Repo) Delete(ctx context.Context, key string) error {
	fk, err := r.fullKey(key)
	if err != nil {
		return err
	}
	return r.client.DeleteObject(ctx, fk)
}

// resolvePathWithExistingSymlinks resolves symlinks for the deepest existing
// ancestor of cleanPath and re-joins any non-existent trailing segments so
// containment checks compare consistently across platforms (e.g. macOS /var -> /private/var)
// and catch symlink escapes inside allowed roots.
func resolvePathWithExistingSymlinks(cleanPath string) (string, error) {
	cur := cleanPath
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(cleanPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// ValidateNFSLocalPath validates an NFS backup target's local mount path.
// When LATTICEVE_BACKUP_NFS_ROOT is set (comma-separated absolute directories),
// localPath must reside at or beneath one of the configured roots after
// symlink resolution. When unset, any clean absolute path is permitted.
func ValidateNFSLocalPath(localPath string) (string, error) {
	trimmed := strings.TrimSpace(localPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: nfs_local_path is required for NFS backup targets", catalog.ErrInvalidSpecification)
	}
	if strings.ContainsRune(trimmed, '\x00') || !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: nfs_local_path must be an absolute path without '..'", catalog.ErrInvalidSpecification)
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: nfs_local_path must be an absolute path without '..'", catalog.ErrInvalidSpecification)
		}
	}
	cleanPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid nfs_local_path", catalog.ErrInvalidSpecification)
	}

	rawRoots := strings.TrimSpace(os.Getenv("LATTICEVE_BACKUP_NFS_ROOT"))
	if rawRoots == "" {
		return cleanPath, nil
	}

	resolvedCandidate, err := resolvePathWithExistingSymlinks(cleanPath)
	if err != nil {
		return "", fmt.Errorf("%w: failed to resolve nfs_local_path: %v", catalog.ErrInvalidSpecification, err)
	}

	var roots []string
	for _, part := range strings.Split(rawRoots, ",") {
		r := strings.TrimSpace(part)
		if r == "" {
			continue
		}
		if strings.ContainsRune(r, '\x00') || !filepath.IsAbs(r) {
			return "", fmt.Errorf("%w: LATTICEVE_BACKUP_NFS_ROOT entry %q must be an absolute path", catalog.ErrInvalidSpecification, r)
		}
		absRoot, err := filepath.Abs(r)
		if err != nil {
			return "", fmt.Errorf("%w: invalid LATTICEVE_BACKUP_NFS_ROOT entry %q", catalog.ErrInvalidSpecification, r)
		}
		resolvedRoot, err := resolvePathWithExistingSymlinks(absRoot)
		if err != nil {
			return "", fmt.Errorf("%w: failed to resolve LATTICEVE_BACKUP_NFS_ROOT entry %q: %v", catalog.ErrInvalidSpecification, r, err)
		}
		roots = append(roots, resolvedRoot)
	}
	if len(roots) == 0 {
		return cleanPath, nil
	}
	for _, root := range roots {
		rel, err := filepath.Rel(root, resolvedCandidate)
		if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))) {
			return cleanPath, nil
		}
	}
	return "", fmt.Errorf("%w: nfs_local_path %q is outside LATTICEVE_BACKUP_NFS_ROOT", catalog.ErrInvalidSpecification, cleanPath)
}

type nfsRepo struct {
	root string
}

func (r *nfsRepo) openRoot() (*os.Root, error) {
	return os.OpenRoot(r.root)
}

func (r *nfsRepo) resolve(key string) (string, error) {
	clean, err := sanitizeObjectKey(key)
	if err != nil {
		return "", err
	}
	rel := filepath.FromSlash(clean)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", errors.New("backup object key escapes NFS root")
	}
	return rel, nil
}

// nfsRootPerms derives directory/file permissions and optional owner inheritance
// from the mounted NFS backup root so root host-agents and the non-root
// latticeve controller can share read/write access under UMask=0027.
func nfsRootPerms(rootPath string) (dirMode, fileMode os.FileMode, uid, gid int, chownNeeded bool) {
	dirMode, fileMode = 0o750, 0o640
	info, err := os.Stat(rootPath)
	if err != nil {
		return dirMode, fileMode, 0, 0, false
	}
	perm := info.Mode().Perm()
	switch {
	case perm&0o002 != 0:
		dirMode, fileMode = 0o777, 0o666
	case perm&0o020 != 0:
		dirMode, fileMode = 0o770, 0o660
	}
	if os.Geteuid() == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && (st.Uid != 0 || st.Gid != 0) {
			uid, gid, chownNeeded = int(st.Uid), int(st.Gid), true
		}
	}
	return dirMode, fileMode, uid, gid, chownNeeded
}

func ensureRootParentDirs(root *os.Root, rel string, dirMode os.FileMode, uid, gid int, chownNeeded bool) error {
	dir := filepath.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(dir, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		created := false
		if err := root.Mkdir(cur, dirMode); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
		} else {
			created = true
		}
		if created {
			if err := root.Chmod(cur, dirMode); err != nil && !errors.Is(err, syscall.EPERM) {
				return err
			}
			if chownNeeded {
				if err := root.Chown(cur, uid, gid); err != nil && !errors.Is(err, syscall.EPERM) {
					return err
				}
			}
		}
	}
	return nil
}

func (r *nfsRepo) writeAtomic(rel string, fn func(io.Writer) (int64, error)) (int64, string, error) {
	dirMode, fileMode, uid, gid, chownNeeded := nfsRootPerms(r.root)
	root, err := r.openRoot()
	if err != nil {
		return 0, "", err
	}
	defer root.Close()
	if err := ensureRootParentDirs(root, rel, dirMode, uid, gid, chownNeeded); err != nil {
		return 0, "", err
	}
	dir := filepath.Dir(rel)
	base := filepath.Base(rel)
	tmpRel := filepath.Join(dir, fmt.Sprintf(".latticeve-bk-%s.tmp", base))
	tmp, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
	if err != nil {
		return 0, "", err
	}
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	hasher := sha256.New()
	size, err := fn(io.MultiWriter(tmp, hasher))
	if err != nil {
		return 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}
	if err := root.Chmod(tmpRel, fileMode); err != nil && !errors.Is(err, syscall.EPERM) {
		return 0, "", err
	}
	if chownNeeded {
		if err := root.Chown(tmpRel, uid, gid); err != nil && !errors.Is(err, syscall.EPERM) {
			return 0, "", err
		}
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		return 0, "", err
	}
	cleanup = false
	return size, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (r *nfsRepo) PutBytes(_ context.Context, key string, data []byte, _ string) (int64, string, error) {
	dest, err := r.resolve(key)
	if err != nil {
		return 0, "", err
	}
	return r.writeAtomic(dest, func(w io.Writer) (int64, error) {
		n, err := w.Write(data)
		return int64(n), err
	})
}

func (r *nfsRepo) GetBytes(_ context.Context, key string, maxBytes int64) ([]byte, error) {
	src, err := r.resolve(key)
	if err != nil {
		return nil, err
	}
	root, err := r.openRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(src)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (r *nfsRepo) PutFile(_ context.Context, key, filePath string) (int64, string, error) {
	dest, err := r.resolve(key)
	if err != nil {
		return 0, "", err
	}
	src, err := os.Open(filePath)
	if err != nil {
		return 0, "", err
	}
	defer src.Close()
	return r.writeAtomic(dest, func(w io.Writer) (int64, error) {
		return io.Copy(w, src)
	})
}

func (r *nfsRepo) GetToFile(_ context.Context, key, destPath, expectedSHA256 string) (int64, string, error) {
	srcRel, err := r.resolve(key)
	if err != nil {
		return 0, "", err
	}
	root, err := r.openRoot()
	if err != nil {
		return 0, "", err
	}
	defer root.Close()
	src, err := root.Open(srcRel)
	if err != nil {
		return 0, "", err
	}
	defer src.Close()
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(dir, ".latticeve-rs-*")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hasher), src)
	if err != nil {
		return 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return 0, "", err
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if exp := strings.ToLower(strings.TrimSpace(expectedSHA256)); exp != "" && digest != exp {
		return 0, "", fmt.Errorf("backup SHA-256 mismatch: got %s, want %s", digest, exp)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return 0, "", err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return 0, "", err
	}
	cleanup = false
	return size, digest, nil
}

func (r *nfsRepo) Delete(_ context.Context, key string) error {
	dest, err := r.resolve(key)
	if err != nil {
		return err
	}
	root, err := r.openRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
