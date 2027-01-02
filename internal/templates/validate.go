package templates

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrInvalidImageFormat is returned when an uploaded or downloaded template or
// kernel artifact does not match the declared disk format, architecture, or
// Firecracker K3s rootfs contract.
var ErrInvalidImageFormat = errors.New("invalid template image format")

// ValidationSpec declares what contract a raw template image must satisfy
// before it is published to Secondary Storage.
type ValidationSpec struct {
	Format       string // "raw" or "firecracker_ext4"
	Architecture string // "amd64" or "arm64"
	K3sVersion   string // non-empty enforces the Firecracker K3s rootfs contract for firecracker_ext4
}

var requiredFirecrackerK3sFiles = []struct {
	path      string
	checkELF  bool
}{
	{path: "/usr/local/bin/k3s", checkELF: true},
	{path: "/usr/local/bin/latticeve-k3s-callback", checkELF: true},
	{path: "/usr/local/libexec/latticeve/k3s-bootstrap"},
	{path: "/etc/systemd/system/k3s.service"},
	{path: "/etc/systemd/system/k3s-bootstrap.service"},
	{path: "/etc/systemd/system/latticeve-k3s-callback.service"},
}

// ValidateImageFile checks magic bytes, partition/filesystem structure, and
// (for K3s-tagged Firecracker templates) the required K3s rootfs contract.
func ValidateImageFile(r io.ReaderAt, size int64, spec ValidationSpec) error {
	if r == nil || size <= 0 {
		return fmt.Errorf("%w: image is empty", ErrInvalidImageFormat)
	}
	format := strings.TrimSpace(spec.Format)
	if format == "" {
		return nil
	}
	if wrong := detectDisallowedFormat(r, size); wrong != "" {
		return fmt.Errorf("%w: uploaded file appears to be %s; provide an uncompressed %s image", ErrInvalidImageFormat, wrong, format)
	}

	switch format {
	case "raw":
		if size < 512 {
			return fmt.Errorf("%w: raw template must be at least 512 bytes", ErrInvalidImageFormat)
		}
		if hasGPTHeader(r, size) || hasMBRPartitionTable(r, size) {
			return nil
		}
		if hasExt4Magic(r, size) {
			if _, err := openExt4(r, size); err == nil {
				return nil
			}
		}
		return fmt.Errorf("%w: raw template does not contain a valid MBR/GPT partition table or ext4 filesystem", ErrInvalidImageFormat)

	case "firecracker_ext4":
		if size < 2048 {
			return fmt.Errorf("%w: firecracker_ext4 template must be at least 2048 bytes", ErrInvalidImageFormat)
		}
		if !hasExt4Magic(r, size) {
			if hasGPTHeader(r, size) || hasMBRPartitionTable(r, size) {
				return fmt.Errorf("%w: firecracker_ext4 template appears to be a partitioned disk image (MBR/GPT); Firecracker requires an unpartitioned ext4 rootfs", ErrInvalidImageFormat)
			}
			return fmt.Errorf("%w: firecracker_ext4 template is missing ext4 superblock magic 0xEF53", ErrInvalidImageFormat)
		}
		fs, err := openExt4(r, size)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidImageFormat, err)
		}
		if strings.TrimSpace(spec.K3sVersion) != "" {
			if err := validateFirecrackerK3sRootfs(fs, strings.TrimSpace(spec.Architecture)); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidImageFormat, err)
			}
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported template format %q", ErrInvalidImageFormat, format)
	}
}

func validateFirecrackerK3sRootfs(fs *ext4FS, arch string) error {
	if fs.blockSize < 4096 {
		return fmt.Errorf("K3s Firecracker rootfs contract failed: ext4 block size is %d bytes (require at least 4096 bytes so online resize2fs works on disks larger than 16 GiB)", fs.blockSize)
	}
	for _, req := range requiredFirecrackerK3sFiles {
		in, err := fs.lookup(req.path)
		if err != nil {
			return fmt.Errorf("K3s Firecracker rootfs contract failed: %s (%v)", req.path, err)
		}
		if !in.isReg() || in.size == 0 {
			return fmt.Errorf("K3s Firecracker rootfs contract failed: %s must be a non-empty regular file", req.path)
		}
		if req.checkELF {
			hdr, err := fs.readInodePrefix(in, 64)
			if err != nil {
				return fmt.Errorf("K3s Firecracker rootfs contract failed: read %s header: %v", req.path, err)
			}
			gotArch, err := parseELF64LEArch(hdr)
			if err != nil {
				return fmt.Errorf("K3s Firecracker rootfs contract failed: %s is not a valid 64-bit little-endian ELF binary (%v)", req.path, err)
			}
			if arch != "" && gotArch != arch {
				return fmt.Errorf("K3s Firecracker rootfs contract failed: %s ELF architecture is %s, expected %s", req.path, gotArch, arch)
			}
		}
	}
	return nil
}

// ValidateKernelFile verifies that a Firecracker guest kernel matches the
// expected CPU architecture (x86_64 ELF vmlinux or arm64 Linux Image/ELF).
func ValidateKernelFile(r io.ReaderAt, size int64, arch string) error {
	if r == nil || size < 64 {
		return fmt.Errorf("%w: kernel image is too small", ErrInvalidImageFormat)
	}
	var hdr [64]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return fmt.Errorf("%w: read kernel header: %v", ErrInvalidImageFormat, err)
	}
	arch = strings.TrimSpace(arch)
	isARM64Image := binary.LittleEndian.Uint32(hdr[0x38:0x3C]) == 0x644D5241 // "ARM\x64"
	elfArch, elfErr := parseELF64LEArch(hdr[:])

	switch arch {
	case "amd64":
		if elfErr != nil || elfArch != "amd64" {
			return fmt.Errorf("%w: amd64 Firecracker kernel must be a 64-bit little-endian x86_64 ELF vmlinux", ErrInvalidImageFormat)
		}
		return nil
	case "arm64":
		if isARM64Image || (elfErr == nil && elfArch == "arm64") {
			return nil
		}
		return fmt.Errorf("%w: arm64 Firecracker kernel must be an arm64 Linux Image or ELF binary", ErrInvalidImageFormat)
	case "":
		if isARM64Image || (elfErr == nil && (elfArch == "amd64" || elfArch == "arm64")) {
			return nil
		}
		return fmt.Errorf("%w: kernel must be a valid x86_64 ELF vmlinux or arm64 Linux Image/ELF", ErrInvalidImageFormat)
	default:
		return fmt.Errorf("%w: unsupported kernel architecture %q", ErrInvalidImageFormat, arch)
	}
}

func parseELF64LEArch(hdr []byte) (string, error) {
	if len(hdr) < 20 {
		return "", errors.New("header truncated")
	}
	if !bytes.Equal(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return "", errors.New("missing ELF magic")
	}
	if hdr[4] != byte(elf.ELFCLASS64) || hdr[5] != byte(elf.ELFDATA2LSB) {
		return "", errors.New("expected ELF64 little-endian")
	}
	machine := elf.Machine(binary.LittleEndian.Uint16(hdr[18:20]))
	switch machine {
	case elf.EM_X86_64:
		return "amd64", nil
	case elf.EM_AARCH64:
		return "arm64", nil
	default:
		return machine.String(), fmt.Errorf("unsupported ELF machine %s", machine)
	}
}

func detectDisallowedFormat(r io.ReaderAt, size int64) string {
	readLen := 64
	if size < int64(readLen) {
		readLen = int(size)
	}
	hdr := make([]byte, readLen)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return ""
	}
	switch {
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{'Q', 'F', 'I', 0xfb}):
		return "QCOW2"
	case len(hdr) >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b:
		return "gzip-compressed"
	case len(hdr) >= 6 && bytes.Equal(hdr[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return "xz-compressed"
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "zstd-compressed"
	case len(hdr) >= 3 && bytes.Equal(hdr[:3], []byte{'B', 'Z', 'h'}):
		return "bzip2-compressed"
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{'P', 'K', 0x03, 0x04}):
		return "ZIP archive"
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{'K', 'D', 'M', 'V'}):
		return "VMDK"
	case len(hdr) >= 8 && bytes.Equal(hdr[:8], []byte("conectix")):
		return "VHD"
	case len(hdr) >= 8 && bytes.Equal(hdr[:8], []byte("vhdxfile")):
		return "VHDX"
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}):
		return "ELF binary"
	case len(hdr) >= 4 && (bytes.HasPrefix(hdr, []byte("<!DO")) || bytes.HasPrefix(hdr, []byte("<!do")) ||
		bytes.HasPrefix(hdr, []byte("<htm")) || bytes.HasPrefix(hdr, []byte("<HTM")) ||
		bytes.HasPrefix(hdr, []byte("<?xm"))):
		return "HTML/XML document"
	case len(hdr) >= 2 && bytes.HasPrefix(hdr, []byte(`{"`)):
		return "JSON document"
	}
	if size >= 0x8006 {
		var isoMagic [5]byte
		if _, err := r.ReadAt(isoMagic[:], 0x8001); err == nil && bytes.Equal(isoMagic[:], []byte("CD001")) {
			return "ISO 9660 image"
		}
	}
	return ""
}

func hasGPTHeader(r io.ReaderAt, size int64) bool {
	for _, off := range []int64{512, 4096} {
		if size < off+16 {
			continue
		}
		var buf [16]byte
		if _, err := r.ReadAt(buf[:], off); err != nil {
			continue
		}
		if bytes.Equal(buf[0:8], []byte("EFI PART")) {
			hdrSize := binary.LittleEndian.Uint32(buf[12:16])
			if hdrSize >= 92 && hdrSize <= 512 {
				return true
			}
		}
	}
	return false
}

func hasMBRPartitionTable(r io.ReaderAt, size int64) bool {
	if size < 512 {
		return false
	}
	var sector [512]byte
	if _, err := r.ReadAt(sector[:], 0); err != nil {
		return false
	}
	if sector[510] != 0x55 || sector[511] != 0xAA {
		return false
	}
	for i := 0; i < 4; i++ {
		if sector[446+i*16+4] != 0 {
			return true
		}
	}
	return false
}
