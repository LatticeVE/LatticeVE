package templates

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

// Store persists verified, sector-aligned raw template images inside an
// agent/controller-controlled directory using os.Root to prevent path traversal.
type Store struct {
	dir  string
	root *os.Root
}

func OpenStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("template store directory is required")
	}
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, 0700); err != nil {
		return nil, fmt.Errorf("create template store directory: %w", err)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open template store root: %w", err)
	}
	return &Store{dir: cleanDir, root: root}, nil
}

// Dir returns the cleaned filesystem path backing Secondary Storage.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
}

// ImportRaw verifies and stores a raw template image, returning
// catalog.ErrConflict if a different artifact already exists for templateID.
func (s *Store) ImportRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error) {
	return s.importRaw(ctx, templateID, src, maxBytes, false, nil, nil)
}

// ImportRawValidated verifies image format/structure (and the Firecracker K3s
// rootfs contract when K3sVersion is set) before publishing the artifact.
func (s *Store) ImportRawValidated(ctx context.Context, templateID string, src io.Reader, maxBytes int64, spec ValidationSpec) (int64, [sha256.Size]byte, bool, error) {
	return s.importRaw(ctx, templateID, src, maxBytes, false, nil, &spec)
}

// ReplaceRaw verifies and stores a raw template image, atomically replacing any
// existing artifact when content differs (used for URL re-import updates).
func (s *Store) ReplaceRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64) (int64, [sha256.Size]byte, bool, error) {
	return s.importRaw(ctx, templateID, src, maxBytes, true, nil, nil)
}

// ReplaceRawVerified verifies an optional expected SHA-256 digest before
// atomically publishing or replacing the template artifact, so mismatched
// downloads never overwrite an existing good artifact.
func (s *Store) ReplaceRawVerified(ctx context.Context, templateID string, src io.Reader, maxBytes int64, expectedSHA256 string) (int64, [sha256.Size]byte, bool, error) {
	var expected []byte
	if normalized, ok := ValidSourceSHA256(expectedSHA256); !ok {
		return 0, [sha256.Size]byte{}, false, catalog.ErrInvalidSpecification
	} else if normalized != "" {
		expected, _ = hex.DecodeString(normalized)
	}
	return s.importRaw(ctx, templateID, src, maxBytes, true, expected, nil)
}

// ReplaceRawValidated verifies an optional expected SHA-256 digest and image
// format/structure before atomically publishing or replacing the artifact.
func (s *Store) ReplaceRawValidated(ctx context.Context, templateID string, src io.Reader, maxBytes int64, expectedSHA256 string, spec ValidationSpec) (int64, [sha256.Size]byte, bool, error) {
	var expected []byte
	if normalized, ok := ValidSourceSHA256(expectedSHA256); !ok {
		return 0, [sha256.Size]byte{}, false, catalog.ErrInvalidSpecification
	} else if normalized != "" {
		expected, _ = hex.DecodeString(normalized)
	}
	return s.importRaw(ctx, templateID, src, maxBytes, true, expected, &spec)
}

func (s *Store) importRaw(ctx context.Context, templateID string, src io.Reader, maxBytes int64, allowReplace bool, expectedDigest []byte, spec *ValidationSpec) (int64, [sha256.Size]byte, bool, error) {
	var zero [sha256.Size]byte
	if s == nil || s.root == nil || !catalog.ValidUUID(templateID) || src == nil || maxBytes <= 0 {
		return 0, zero, false, catalog.ErrInvalidSpecification
	}
	tmpName := ".import-" + rand.Text()
	file, err := s.root.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, zero, false, err
	}
	defer s.root.Remove(tmpName)
	defer file.Close()

	hasher := sha256.New()
	reader := ctxReader{ctx: ctx, src: io.LimitReader(src, maxBytes+1)}
	sizeBytes, err := io.Copy(io.MultiWriter(file, hasher), reader)
	if err != nil {
		return 0, zero, false, err
	}
	if sizeBytes > maxBytes {
		return 0, zero, false, errors.Join(catalog.ErrInvalidSpecification, catalog.ErrTemplateTooLarge)
	}
	if sizeBytes == 0 || sizeBytes%512 != 0 {
		return 0, zero, false, catalog.ErrInvalidSpecification
	}
	if err := file.Sync(); err != nil {
		return 0, zero, false, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hasher.Sum(nil))
	if len(expectedDigest) == sha256.Size && subtle.ConstantTimeCompare(digest[:], expectedDigest) != 1 {
		return sizeBytes, digest, false, ErrChecksumMismatch
	}
	if spec != nil && strings.TrimSpace(spec.Format) != "" {
		if err := ValidateImageFile(file, sizeBytes, *spec); err != nil {
			return sizeBytes, digest, false, err
		}
	}
	if err := file.Close(); err != nil {
		return 0, zero, false, err
	}

	finalName := rawFilename(templateID)
	err = s.root.Link(tmpName, finalName)
	if errors.Is(err, fs.ErrExist) {
		info, statErr := s.root.Stat(finalName)
		if statErr != nil {
			return 0, zero, false, statErr
		}
		if !info.Mode().IsRegular() {
			return 0, zero, false, catalog.ErrConflict
		}
		if existingDigest, ok := s.cachedDigest(templateID, info); ok {
			if existingDigest == digest && info.Size() == sizeBytes {
				return sizeBytes, digest, false, nil
			}
		} else {
			existingSize, existingDigest, checkErr := s.hashExisting(finalName)
			if checkErr != nil {
				return 0, zero, false, checkErr
			}
			if existingSize == sizeBytes && existingDigest == digest {
				_ = s.writeDigestSidecar(templateID, existingDigest, info)
				return sizeBytes, digest, false, nil
			}
		}
		if !allowReplace {
			return 0, zero, false, catalog.ErrConflict
		}
		// Template source updates reuse the same template ID. Atomically replace
		// the existing artifact instead of failing with a Link conflict.
		if err := s.root.Rename(tmpName, finalName); err != nil {
			return 0, zero, false, err
		}
		if err := syncRootDir(s.root); err != nil {
			return 0, zero, true, err
		}
		if newInfo, statErr := s.root.Stat(finalName); statErr == nil {
			_ = s.writeDigestSidecar(templateID, digest, newInfo)
		}
		return sizeBytes, digest, true, nil
	}
	if err != nil {
		return 0, zero, false, err
	}
	if err := syncRootDir(s.root); err != nil {
		return 0, zero, true, err
	}
	if info, statErr := s.root.Stat(finalName); statErr == nil {
		_ = s.writeDigestSidecar(templateID, digest, info)
	}
	return sizeBytes, digest, true, nil
}

func (s *Store) OpenRaw(templateID string) (*os.File, int64, error) {
	if s == nil || s.root == nil || !catalog.ValidUUID(templateID) {
		return nil, 0, catalog.ErrInvalidSpecification
	}
	file, err := s.root.Open(rawFilename(templateID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, catalog.ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, 0, catalog.ErrConflict
	}
	return file, info.Size(), nil
}

func (s *Store) Delete(templateID string) error {
	if s == nil || s.root == nil || !catalog.ValidUUID(templateID) {
		return catalog.ErrInvalidSpecification
	}
	if err := s.root.Remove(rawFilename(templateID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := s.root.Remove(digestFilename(templateID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncRootDir(s.root)
}

func (s *Store) hashExisting(name string) (int64, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	file, err := s.root.Open(name)
	if err != nil {
		return 0, zero, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, zero, err
	}
	if !info.Mode().IsRegular() {
		return 0, zero, catalog.ErrConflict
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, file)
	if err != nil {
		return 0, zero, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hasher.Sum(nil))
	return n, digest, nil
}

func rawFilename(templateID string) string {
	return strings.ToLower(templateID) + ".raw"
}

func digestFilename(templateID string) string {
	return strings.ToLower(templateID) + ".sha256"
}

const kernelsSubdir = "kernels"

func kernelRelPath(sha256Hex string) (string, bool) {
	norm, ok := ValidSourceSHA256(sha256Hex)
	if !ok || norm == "" {
		return "", false
	}
	return kernelsSubdir + "/" + norm + ".vmlinux", true
}

func (s *Store) ensureKernelsDir() error {
	if err := s.root.Mkdir(kernelsSubdir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// HasKernel reports whether a verified kernel artifact for sha256Hex is stored on disk.
func (s *Store) HasKernel(sha256Hex string) bool {
	if s == nil || s.root == nil {
		return false
	}
	rel, ok := kernelRelPath(sha256Hex)
	if !ok {
		return false
	}
	info, err := s.root.Stat(rel)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

// ImportKernelVerified streams a Firecracker guest kernel (x86_64 vmlinux or arm64 Image),
// verifies its SHA-256 digest against expectedSHA256, and atomically publishes it under
// kernels/<sha256>.vmlinux. Unlike raw disk templates, kernels are not 512-byte aligned.
func (s *Store) ImportKernelVerified(ctx context.Context, expectedSHA256 string, src io.Reader, maxBytes int64) (int64, bool, error) {
	return s.importKernel(ctx, expectedSHA256, "", src, maxBytes, false)
}

// ImportKernelValidated streams a Firecracker guest kernel, verifies both its
// SHA-256 digest and its CPU architecture header (x86_64 ELF or arm64 Image/ELF),
// and atomically publishes it under kernels/<sha256>.vmlinux.
func (s *Store) ImportKernelValidated(ctx context.Context, expectedSHA256, arch string, src io.Reader, maxBytes int64) (int64, bool, error) {
	return s.importKernel(ctx, expectedSHA256, arch, src, maxBytes, true)
}

func (s *Store) importKernel(ctx context.Context, expectedSHA256, arch string, src io.Reader, maxBytes int64, validate bool) (int64, bool, error) {
	if s == nil || s.root == nil || src == nil || maxBytes <= 0 {
		return 0, false, catalog.ErrInvalidSpecification
	}
	norm, ok := ValidSourceSHA256(expectedSHA256)
	if !ok || norm == "" {
		return 0, false, catalog.ErrInvalidSpecification
	}
	expectedBytes, _ := hex.DecodeString(norm)
	if err := s.ensureKernelsDir(); err != nil {
		return 0, false, err
	}
	finalRel := kernelsSubdir + "/" + norm + ".vmlinux"
	if info, err := s.root.Stat(finalRel); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return info.Size(), false, nil
	}

	tmpRel := kernelsSubdir + "/.import-" + rand.Text()
	file, err := s.root.OpenFile(tmpRel, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, false, err
	}
	defer s.root.Remove(tmpRel)
	defer file.Close()

	hasher := sha256.New()
	reader := ctxReader{ctx: ctx, src: io.LimitReader(src, maxBytes+1)}
	sizeBytes, err := io.Copy(io.MultiWriter(file, hasher), reader)
	if err != nil {
		return 0, false, err
	}
	if sizeBytes == 0 {
		return 0, false, catalog.ErrInvalidSpecification
	}
	if sizeBytes > maxBytes {
		return 0, false, errors.Join(catalog.ErrInvalidSpecification, catalog.ErrTemplateTooLarge)
	}
	if err := file.Sync(); err != nil {
		return 0, false, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hasher.Sum(nil))
	if subtle.ConstantTimeCompare(digest[:], expectedBytes) != 1 {
		return sizeBytes, false, ErrChecksumMismatch
	}
	if validate {
		if err := ValidateKernelFile(file, sizeBytes, arch); err != nil {
			return sizeBytes, false, err
		}
	}
	if err := file.Close(); err != nil {
		return 0, false, err
	}
	if err := s.root.Rename(tmpRel, finalRel); err != nil {
		return 0, false, err
	}
	if kdir, err := s.root.Open(kernelsSubdir); err == nil {
		_ = kdir.Sync()
		_ = kdir.Close()
	}
	return sizeBytes, true, nil
}

// OpenKernel opens a stored verified kernel artifact by its SHA-256 digest.
func (s *Store) OpenKernel(sha256Hex string) (*os.File, int64, error) {
	if s == nil || s.root == nil {
		return nil, 0, catalog.ErrInvalidSpecification
	}
	rel, ok := kernelRelPath(sha256Hex)
	if !ok {
		return nil, 0, catalog.ErrInvalidSpecification
	}
	file, err := s.root.Open(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, catalog.ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, 0, catalog.ErrConflict
	}
	return file, info.Size(), nil
}

// DeleteKernel removes a stored kernel artifact if present.
func (s *Store) DeleteKernel(sha256Hex string) error {
	if s == nil || s.root == nil {
		return catalog.ErrInvalidSpecification
	}
	rel, ok := kernelRelPath(sha256Hex)
	if !ok {
		return catalog.ErrInvalidSpecification
	}
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if kdir, err := s.root.Open(kernelsSubdir); err == nil {
		_ = kdir.Sync()
		_ = kdir.Close()
	}
	return nil
}

const isosSubdir = "isos"

func isoRelPath(isoID string) string {
	return isosSubdir + "/" + strings.ToLower(isoID) + ".iso"
}

func isoDigestRelPath(isoID string) string {
	return isosSubdir + "/" + strings.ToLower(isoID) + ".sha256"
}

func (s *Store) ensureISOsDir() error {
	if err := s.root.Mkdir(isosSubdir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// ImportISOVerified streams an ISO image into Secondary Storage under
// isos/<isoID>.iso, computes SHA-256 (verifying optional expectedSHA256), and
// atomically publishes the file. Unlike raw VM templates, ISO images do not
// require 512-byte sector alignment.
func (s *Store) ImportISOVerified(ctx context.Context, isoID string, src io.Reader, maxBytes int64, expectedSHA256 string) (int64, [sha256.Size]byte, bool, error) {
	var zero [sha256.Size]byte
	if s == nil || s.root == nil || !catalog.ValidUUID(isoID) || src == nil || maxBytes <= 0 {
		return 0, zero, false, catalog.ErrInvalidSpecification
	}
	var expected []byte
	if normalized, ok := ValidSourceSHA256(expectedSHA256); !ok {
		return 0, zero, false, catalog.ErrInvalidSpecification
	} else if normalized != "" {
		expected, _ = hex.DecodeString(normalized)
	}
	if err := s.ensureISOsDir(); err != nil {
		return 0, zero, false, err
	}
	finalRel := isoRelPath(isoID)
	if _, err := s.root.Stat(finalRel); err == nil {
		return 0, zero, false, catalog.ErrConflict
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, zero, false, err
	}

	tmpRel := isosSubdir + "/.import-" + rand.Text()
	file, err := s.root.OpenFile(tmpRel, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, zero, false, err
	}
	defer s.root.Remove(tmpRel)
	defer file.Close()

	hasher := sha256.New()
	reader := ctxReader{ctx: ctx, src: io.LimitReader(src, maxBytes+1)}
	sizeBytes, err := io.Copy(io.MultiWriter(file, hasher), reader)
	if err != nil {
		return 0, zero, false, err
	}
	if sizeBytes == 0 {
		return 0, zero, false, catalog.ErrInvalidSpecification
	}
	if sizeBytes > maxBytes {
		return 0, zero, false, errors.Join(catalog.ErrInvalidSpecification, catalog.ErrTemplateTooLarge)
	}
	if err := file.Sync(); err != nil {
		return 0, zero, false, err
	}
	if err := file.Close(); err != nil {
		return 0, zero, false, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hasher.Sum(nil))
	if len(expected) == sha256.Size && subtle.ConstantTimeCompare(digest[:], expected) != 1 {
		return sizeBytes, digest, false, ErrChecksumMismatch
	}

	if err := s.root.Link(tmpRel, finalRel); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, zero, false, catalog.ErrConflict
		}
		return 0, zero, false, err
	}
	if idir, err := s.root.Open(isosSubdir); err == nil {
		_ = idir.Sync()
		_ = idir.Close()
	}
	if info, statErr := s.root.Stat(finalRel); statErr == nil {
		content := fmt.Sprintf("%x %d %d\n", digest, info.Size(), info.ModTime().UnixNano())
		_ = s.root.WriteFile(isoDigestRelPath(isoID), []byte(content), 0600)
	}
	return sizeBytes, digest, true, nil
}

// OpenISO opens a stored ISO artifact from Secondary Storage.
func (s *Store) OpenISO(isoID string) (*os.File, int64, error) {
	if s == nil || s.root == nil || !catalog.ValidUUID(isoID) {
		return nil, 0, catalog.ErrInvalidSpecification
	}
	file, err := s.root.Open(isoRelPath(isoID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, catalog.ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, 0, catalog.ErrConflict
	}
	return file, info.Size(), nil
}

// DeleteISO removes a stored ISO artifact from Secondary Storage if present.
func (s *Store) DeleteISO(isoID string) error {
	if s == nil || s.root == nil || !catalog.ValidUUID(isoID) {
		return catalog.ErrInvalidSpecification
	}
	if err := s.root.Remove(isoRelPath(isoID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := s.root.Remove(isoDigestRelPath(isoID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if idir, err := s.root.Open(isosSubdir); err == nil {
		_ = idir.Sync()
		_ = idir.Close()
	}
	return nil
}

func (s *Store) cachedDigest(templateID string, info fs.FileInfo) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	raw, err := s.root.ReadFile(digestFilename(templateID))
	if err != nil {
		return zero, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		return zero, false
	}
	var digest [sha256.Size]byte
	decoded, err := hex.DecodeString(fields[0])
	if err != nil || len(decoded) != sha256.Size {
		return zero, false
	}
	copy(digest[:], decoded)
	if fields[1] != strconv.FormatInt(info.Size(), 10) || fields[2] != strconv.FormatInt(info.ModTime().UnixNano(), 10) {
		return zero, false
	}
	return digest, true
}

func (s *Store) writeDigestSidecar(templateID string, digest [sha256.Size]byte, info fs.FileInfo) error {
	if info == nil {
		return catalog.ErrInvalidSpecification
	}
	content := fmt.Sprintf("%x %d %d\n", digest, info.Size(), info.ModTime().UnixNano())
	tmpName := ".digest-" + rand.Text()
	file, err := s.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(file, content); err != nil {
		_ = file.Close()
		_ = s.root.Remove(tmpName)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = s.root.Remove(tmpName)
		return err
	}
	if err := file.Close(); err != nil {
		_ = s.root.Remove(tmpName)
		return err
	}
	if err := s.root.Rename(tmpName, digestFilename(templateID)); err != nil {
		_ = s.root.Remove(tmpName)
		return err
	}
	return nil
}

func syncRootDir(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

type ctxReader struct {
	ctx context.Context
	src io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}
