package hostagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// CreateRootDiskFromRawTemplate imports raw bytes in an authorized local pool.
// The expected size and digest must come from trusted template metadata. The
// caller must supply a deadline and a local or independently cancelable source.
func CreateRootDiskFromRawTemplate(ctx context.Context, pool *os.Root, identity DiskIdentity, source io.Reader, sourceBytes int64, digest [sha256.Size]byte) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("template import requires a deadline")
	}
	if source == nil || sourceBytes <= 0 || sourceBytes%512 != 0 || sourceBytes > identity.SizeBytes {
		return errors.New("raw template must have a positive sector-aligned size that fits the root disk")
	}
	return stageRootDisk(ctx, pool, identity, func(ctx context.Context, dir *os.Root, path string, targetBytes int64) error {
		rawName := ".raw-template-" + rand.Text()
		file, err := dir.OpenFile(rawName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer dir.Remove(rawName)
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		rawPath := filepath.Join(filepath.Dir(path), rawName)
		if current, err := os.Lstat(rawPath); err != nil || !os.SameFile(info, current) {
			return errors.New("staged raw template path no longer resolves to the temporary file")
		}
		if err := copyVerifiedRawTemplate(ctx, file, source, sourceBytes, digest); err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		if current, err := os.Lstat(rawPath); err != nil || !os.SameFile(info, current) {
			return errors.New("staged raw template path changed before conversion")
		}
		if err := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", rawPath, path).Run(); err != nil {
			return fmt.Errorf("convert raw template: %w", err)
		}
		if targetBytes > sourceBytes {
			if err := exec.CommandContext(ctx, "qemu-img", "resize", "-f", "qcow2", path, strconv.FormatInt(targetBytes, 10)).Run(); err != nil {
				return fmt.Errorf("grow template disk: %w", err)
			}
		}
		return nil
	})
}

func copyVerifiedRawTemplate(ctx context.Context, target io.Writer, source io.Reader, size int64, expected [sha256.Size]byte) error {
	digest := sha256.New()
	reader := templateReader{ctx, source}
	if _, err := io.CopyN(io.MultiWriter(target, digest), reader, size); err != nil {
		return fmt.Errorf("stage raw template: %w", err)
	}
	var extra [1]byte
	if n, err := io.ReadFull(reader, extra[:]); n != 0 {
		return errors.New("raw template exceeds its declared size")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("finish reading raw template: %w", err)
	}
	if [sha256.Size]byte(digest.Sum(nil)) != expected {
		return errors.New("raw template SHA-256 digest mismatch")
	}
	return nil
}

type templateReader struct {
	ctx context.Context
	src io.Reader
}

func (r templateReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}
