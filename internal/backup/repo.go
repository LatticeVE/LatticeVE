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
		root := strings.TrimSpace(t.NFSLocalPath)
		if root == "" {
			return nil, errors.New("NFS backup target requires nfs_local_path to be mounted on the host")
		}
		cleanRoot, err := filepath.Abs(root)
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

type nfsRepo struct {
	root string
}

func (r *nfsRepo) resolve(key string) (string, error) {
	clean, err := sanitizeObjectKey(key)
	if err != nil {
		return "", err
	}
	full := filepath.Join(r.root, filepath.FromSlash(clean))
	rel, err := filepath.Rel(r.root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("backup object key escapes NFS root")
	}
	return full, nil
}

func (r *nfsRepo) writeAtomic(dest string, fn func(io.Writer) (int64, error)) (int64, string, error) {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(dir, ".latticeve-bk-*")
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
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return 0, "", err
	}
	if err := os.Rename(tmpName, dest); err != nil {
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
	f, err := os.Open(src)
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
	srcPath, err := r.resolve(key)
	if err != nil {
		return 0, "", err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, "", err
	}
	defer src.Close()
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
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
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
