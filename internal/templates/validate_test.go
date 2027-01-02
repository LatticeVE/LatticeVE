package templates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func makeMBRImage() []byte {
	img := make([]byte, 4096)
	img[446+4] = 0x83 // Linux partition type
	img[510] = 0x55
	img[511] = 0xAA
	return img
}

func makeGPTImage() []byte {
	img := make([]byte, 4096)
	copy(img[512:520], []byte("EFI PART"))
	binary.LittleEndian.PutUint32(img[512+12:512+16], 92)
	return img
}

func makeELF64LE(machine elf.Machine) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = byte(elf.ELFCLASS64)
	hdr[5] = byte(elf.ELFDATA2LSB)
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(hdr[18:20], uint16(machine))
	return hdr
}

func makeARM64LinuxImage() []byte {
	hdr := make([]byte, 64)
	binary.LittleEndian.PutUint32(hdr[0x38:0x3C], 0x644D5241) // "ARM\x64"
	return hdr
}

type miniExt4Builder struct {
	blockSize  int
	totalBlks  int
	inodes     []ext4TestInode
	dataBlocks [][]byte
	nextBlk    uint32
	img        []byte
}

type ext4TestInode struct {
	ino       uint32
	mode      uint16
	size      uint32
	flags     uint32
	blocks    uint32
	blockData [60]byte
}

type dirEnt struct {
	ino      uint32
	name     string
	fileType byte
}

func newMiniExt4() *miniExt4Builder {
	return newMiniExt4WithBlockSize(4096)
}

func newMiniExt4WithBlockSize(blockSize int) *miniExt4Builder {
	totalBlks := 64
	if blockSize == 1024 {
		totalBlks = 128
	}
	return &miniExt4Builder{
		blockSize: blockSize,
		totalBlks: totalBlks,
		nextBlk:   16,
	}
}

func (b *miniExt4Builder) allocDataBlock(content []byte) uint32 {
	blk := b.nextBlk
	b.nextBlk++
	raw := make([]byte, b.blockSize)
	copy(raw, content)
	b.dataBlocks = append(b.dataBlocks, raw)
	return blk
}

func (b *miniExt4Builder) addDir(ino uint32, entries []dirEnt) {
	var buf bytes.Buffer
	for i, e := range entries {
		nameBytes := []byte(e.name)
		recLen := ((8 + len(nameBytes) + 3) / 4) * 4
		if i == len(entries)-1 {
			recLen = b.blockSize - buf.Len()
		}
		var rec [8]byte
		binary.LittleEndian.PutUint32(rec[0:4], e.ino)
		binary.LittleEndian.PutUint16(rec[4:6], uint16(recLen))
		rec[6] = byte(len(nameBytes))
		rec[7] = e.fileType
		buf.Write(rec[:])
		buf.Write(nameBytes)
		if pad := recLen - 8 - len(nameBytes); pad > 0 {
			buf.Write(make([]byte, pad))
		}
	}
	blk := b.allocDataBlock(buf.Bytes())
	ti := ext4TestInode{
		ino:    ino,
		mode:   ext4ModeDir | 0o755,
		size:   uint32(b.blockSize),
		flags:  ext4ExtentsFlag,
		blocks: 2,
	}
	encodeSingleExtent(ti.blockData[:], blk, 1)
	b.inodes = append(b.inodes, ti)
}

func (b *miniExt4Builder) addFile(ino uint32, content []byte) {
	blk := b.allocDataBlock(content)
	ti := ext4TestInode{
		ino:    ino,
		mode:   ext4ModeReg | 0o755,
		size:   uint32(len(content)),
		flags:  ext4ExtentsFlag,
		blocks: 2,
	}
	encodeSingleExtent(ti.blockData[:], blk, 1)
	b.inodes = append(b.inodes, ti)
}

func (b *miniExt4Builder) addFastSymlink(ino uint32, target string) {
	ti := ext4TestInode{
		ino:    ino,
		mode:   ext4ModeSymlink | 0o777,
		size:   uint32(len(target)),
		blocks: 0,
	}
	copy(ti.blockData[:], target)
	b.inodes = append(b.inodes, ti)
}

func encodeSingleExtent(dst []byte, phys uint32, length uint16) {
	binary.LittleEndian.PutUint16(dst[0:2], ext4ExtentHeaderMagic)
	binary.LittleEndian.PutUint16(dst[2:4], 1) // eh_entries
	binary.LittleEndian.PutUint16(dst[4:6], 4) // eh_max
	binary.LittleEndian.PutUint16(dst[6:8], 0) // eh_depth
	binary.LittleEndian.PutUint32(dst[12:16], 0)
	binary.LittleEndian.PutUint16(dst[16:18], length)
	binary.LittleEndian.PutUint16(dst[18:20], 0)
	binary.LittleEndian.PutUint32(dst[20:24], phys)
}

func (b *miniExt4Builder) build() []byte {
	img := make([]byte, b.totalBlks*b.blockSize)
	sb := img[1024:2048]
	const inodesCount = 64
	const inodeSize = 128
	const inodeTableBlk = 4

	var firstDataBlock uint32
	var logBlockSize uint32
	bgdtBlk := 1
	if b.blockSize == 1024 {
		firstDataBlock = 1
		logBlockSize = 0
		bgdtBlk = 2
	} else {
		firstDataBlock = 0
		logBlockSize = 2
		bgdtBlk = 1
	}

	binary.LittleEndian.PutUint32(sb[0x00:0x04], inodesCount)
	binary.LittleEndian.PutUint32(sb[0x04:0x08], uint32(b.totalBlks))
	binary.LittleEndian.PutUint32(sb[0x14:0x18], firstDataBlock)
	binary.LittleEndian.PutUint32(sb[0x18:0x1C], logBlockSize)
	binary.LittleEndian.PutUint32(sb[0x20:0x24], uint32(b.totalBlks))
	binary.LittleEndian.PutUint32(sb[0x28:0x2C], inodesCount)
	binary.LittleEndian.PutUint16(sb[0x38:0x3A], ext4Magic)
	binary.LittleEndian.PutUint32(sb[0x4C:0x50], 1) // rev_level
	binary.LittleEndian.PutUint16(sb[0x58:0x5A], inodeSize)

	bgdt := img[bgdtBlk*b.blockSize : bgdtBlk*b.blockSize+32]
	binary.LittleEndian.PutUint32(bgdt[0x08:0x0C], inodeTableBlk)

	for _, ti := range b.inodes {
		off := inodeTableBlk*b.blockSize + int(ti.ino-1)*inodeSize
		raw := img[off : off+inodeSize]
		binary.LittleEndian.PutUint16(raw[0x00:0x02], ti.mode)
		binary.LittleEndian.PutUint32(raw[0x04:0x08], ti.size)
		binary.LittleEndian.PutUint32(raw[0x1C:0x20], ti.blocks)
		binary.LittleEndian.PutUint32(raw[0x20:0x24], ti.flags)
		copy(raw[0x28:0x64], ti.blockData[:])
	}
	for i, blkData := range b.dataBlocks {
		blkIdx := 16 + i
		copy(img[blkIdx*b.blockSize:(blkIdx+1)*b.blockSize], blkData)
	}
	return img
}

func makeK3sExt4Image(machine elf.Machine, skipPath string, k3sPayload []byte) []byte {
	return makeK3sExt4ImageWithBlockSize(4096, machine, skipPath, k3sPayload)
}

func makeK3sExt4ImageWithBlockSize(blockSize int, machine elf.Machine, skipPath string, k3sPayload []byte) []byte {
	b := newMiniExt4WithBlockSize(blockSize)
	if k3sPayload == nil {
		k3sPayload = makeELF64LE(machine)
	}
	// Layout:
	// 2: / (usr, etc)
	// 3: /usr (local)
	// 4: /usr/local (bin, libexec)
	// 5: /usr/local/bin (k3s, latticeve-k3s-callback)
	// 6: /usr/local/libexec (latticeve)
	// 7: /usr/local/libexec/latticeve (k3s-bootstrap)
	// 8: /etc (systemd)
	// 9: /etc/systemd (system)
	// 10: /etc/systemd/system (k3s.service, k3s-bootstrap.service, latticeve-k3s-callback.service)
	// 11: /usr/local/bin/k3s
	// 12: /usr/local/bin/latticeve-k3s-callback
	// 13: /usr/local/libexec/latticeve/k3s-bootstrap
	// 14: /etc/systemd/system/k3s.service
	// 15: /etc/systemd/system/k3s-bootstrap.service
	// 16: /etc/systemd/system/latticeve-k3s-callback.service
	// 17: /etc/k3s-link -> /usr/local/bin/k3s
	b.addDir(2, []dirEnt{{ino: 3, name: "usr", fileType: 2}, {ino: 8, name: "etc", fileType: 2}})
	b.addDir(3, []dirEnt{{ino: 4, name: "local", fileType: 2}})
	b.addDir(4, []dirEnt{{ino: 5, name: "bin", fileType: 2}, {ino: 6, name: "libexec", fileType: 2}})
	binEnts := []dirEnt{}
	if skipPath != "/usr/local/bin/k3s" {
		binEnts = append(binEnts, dirEnt{ino: 11, name: "k3s", fileType: 1})
	}
	if skipPath != "/usr/local/bin/latticeve-k3s-callback" {
		binEnts = append(binEnts, dirEnt{ino: 12, name: "latticeve-k3s-callback", fileType: 1})
	}
	b.addDir(5, binEnts)
	b.addDir(6, []dirEnt{{ino: 7, name: "latticeve", fileType: 2}})
	libexecEnts := []dirEnt{}
	if skipPath != "/usr/local/libexec/latticeve/k3s-bootstrap" {
		libexecEnts = append(libexecEnts, dirEnt{ino: 13, name: "k3s-bootstrap", fileType: 1})
	}
	b.addDir(7, libexecEnts)
	b.addDir(8, []dirEnt{{ino: 9, name: "systemd", fileType: 2}, {ino: 17, name: "k3s-link", fileType: 7}})
	b.addDir(9, []dirEnt{{ino: 10, name: "system", fileType: 2}})
	unitEnts := []dirEnt{}
	if skipPath != "/etc/systemd/system/k3s.service" {
		unitEnts = append(unitEnts, dirEnt{ino: 14, name: "k3s.service", fileType: 1})
	}
	if skipPath != "/etc/systemd/system/k3s-bootstrap.service" {
		unitEnts = append(unitEnts, dirEnt{ino: 15, name: "k3s-bootstrap.service", fileType: 1})
	}
	if skipPath != "/etc/systemd/system/latticeve-k3s-callback.service" {
		unitEnts = append(unitEnts, dirEnt{ino: 16, name: "latticeve-k3s-callback.service", fileType: 1})
	}
	b.addDir(10, unitEnts)

	b.addFile(11, k3sPayload)
	b.addFile(12, makeELF64LE(machine))
	b.addFile(13, []byte("#!/bin/sh\nexit 0\n"))
	b.addFile(14, []byte("[Unit]\nDescription=k3s\n"))
	b.addFile(15, []byte("[Unit]\nDescription=k3s-bootstrap\n"))
	b.addFile(16, []byte("[Unit]\nDescription=callback\n"))
	b.addFastSymlink(17, "/usr/local/bin/k3s")
	return b.build()
}

func TestValidateImageFileRejectsWrongFormats(t *testing.T) {
	isoImg := make([]byte, 0x9000)
	copy(isoImg[0x8001:0x8006], []byte("CD001"))

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"qcow2", append([]byte{'Q', 'F', 'I', 0xfb}, make([]byte, 4092)...), "QCOW2"},
		{"gzip", append([]byte{0x1f, 0x8b, 0x08}, make([]byte, 4093)...), "gzip-compressed"},
		{"xz", append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, make([]byte, 4090)...), "xz-compressed"},
		{"zstd", append([]byte{0x28, 0xb5, 0x2f, 0xfd}, make([]byte, 4092)...), "zstd-compressed"},
		{"bzip2", append([]byte{'B', 'Z', 'h', '9'}, make([]byte, 4092)...), "bzip2-compressed"},
		{"zip", append([]byte{'P', 'K', 0x03, 0x04}, make([]byte, 4092)...), "ZIP archive"},
		{"vmdk", append([]byte{'K', 'D', 'M', 'V'}, make([]byte, 4092)...), "VMDK"},
		{"vhd", append([]byte("conectix"), make([]byte, 4088)...), "VHD"},
		{"vhdx", append([]byte("vhdxfile"), make([]byte, 4088)...), "VHDX"},
		{"elf", append(makeELF64LE(elf.EM_X86_64), make([]byte, 4032)...), "ELF binary"},
		{"iso", isoImg, "ISO 9660"},
		{"html", append([]byte("<!DOCTYPE html><html>"), make([]byte, 4075)...), "HTML/XML"},
		{"json", append([]byte(`{"error":"nope"}`), make([]byte, 4080)...), "JSON"},
	}

	for _, format := range []string{"raw", "firecracker_ext4"} {
		for _, tc := range cases {
			err := ValidateImageFile(bytes.NewReader(tc.data), int64(len(tc.data)), ValidationSpec{Format: format})
			if !errors.Is(err, ErrInvalidImageFormat) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("format=%s case=%s err=%v, want ErrInvalidImageFormat containing %q", format, tc.name, err, tc.want)
			}
		}
	}
}

func TestValidateRawAndFirecrackerExt4(t *testing.T) {
	mbr := makeMBRImage()
	gpt := makeGPTImage()
	ext4Img := makeK3sExt4Image(elf.EM_X86_64, "", nil)
	ext4Img1K := makeK3sExt4ImageWithBlockSize(1024, elf.EM_X86_64, "", nil)
	garbage := bytes.Repeat([]byte{0xAA}, 4096)

	for _, tc := range []struct {
		name string
		data []byte
		spec ValidationSpec
		ok   bool
		want string
	}{
		{"raw_mbr", mbr, ValidationSpec{Format: "raw"}, true, ""},
		{"raw_gpt", gpt, ValidationSpec{Format: "raw"}, true, ""},
		{"raw_ext4", ext4Img, ValidationSpec{Format: "raw"}, true, ""},
		{"raw_garbage", garbage, ValidationSpec{Format: "raw"}, false, "MBR/GPT"},
		{"fc_ext4_plain", ext4Img, ValidationSpec{Format: "firecracker_ext4"}, true, ""},
		{"fc_ext4_1k_plain", ext4Img1K, ValidationSpec{Format: "firecracker_ext4"}, true, ""},
		{"fc_ext4_truncated", ext4Img[:len(ext4Img)-1024], ValidationSpec{Format: "firecracker_ext4"}, false, "truncated"},
		{"fc_ext4_rejects_mbr", mbr, ValidationSpec{Format: "firecracker_ext4"}, false, "partitioned"},
		{"fc_ext4_rejects_gpt", gpt, ValidationSpec{Format: "firecracker_ext4"}, false, "partitioned"},
		{"fc_ext4_bad_magic", garbage, ValidationSpec{Format: "firecracker_ext4"}, false, "0xEF53"},
		{"fc_k3s_amd64_ok", ext4Img, ValidationSpec{Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"}, true, ""},
		{"fc_k3s_arm64_ok", makeK3sExt4Image(elf.EM_AARCH64, "", nil), ValidationSpec{Format: "firecracker_ext4", Architecture: "arm64", K3sVersion: "v1.37.4+k3s1"}, true, ""},
		{"fc_k3s_1k_rejected", ext4Img1K, ValidationSpec{Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"}, false, "4096"},
		{"fc_k3s_wrong_arch", makeK3sExt4Image(elf.EM_AARCH64, "", nil), ValidationSpec{Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"}, false, "ELF architecture is arm64, expected amd64"},
		{"fc_k3s_non_elf_k3s", makeK3sExt4Image(elf.EM_X86_64, "", []byte("#!/bin/sh\necho hi\n")), ValidationSpec{Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"}, false, "not a valid 64-bit little-endian ELF"},
	} {
		err := ValidateImageFile(bytes.NewReader(tc.data), int64(len(tc.data)), tc.spec)
		if tc.ok && err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if !tc.ok && (!errors.Is(err, ErrInvalidImageFormat) || !strings.Contains(err.Error(), tc.want)) {
			t.Fatalf("%s: err=%v, want ErrInvalidImageFormat containing %q", tc.name, err, tc.want)
		}
	}

	for _, req := range requiredFirecrackerK3sFiles {
		missing := makeK3sExt4Image(elf.EM_X86_64, req.path, nil)
		err := ValidateImageFile(bytes.NewReader(missing), int64(len(missing)), ValidationSpec{
			Format:       "firecracker_ext4",
			Architecture: "amd64",
			K3sVersion:   "v1.37.4+k3s1",
		})
		if !errors.Is(err, ErrInvalidImageFormat) || !strings.Contains(err.Error(), req.path) {
			t.Fatalf("missing %s: err=%v, want mention of %s", req.path, err, req.path)
		}
	}

	// Verify fast symlink lookup resolves properly.
	fs, err := openExt4(bytes.NewReader(ext4Img), int64(len(ext4Img)))
	if err != nil {
		t.Fatalf("openExt4: %v", err)
	}
	in, err := fs.lookup("/etc/k3s-link")
	if err != nil || !in.isReg() || in.size != 64 {
		t.Fatalf("symlink lookup = in=%+v err=%v", in, err)
	}
}

func TestValidateKernelFile(t *testing.T) {
	amd64K := makeELF64LE(elf.EM_X86_64)
	arm64Img := makeARM64LinuxImage()
	arm64ELF := makeELF64LE(elf.EM_AARCH64)
	garbage := bytes.Repeat([]byte("X"), 128)

	for _, tc := range []struct {
		name string
		data []byte
		arch string
		ok   bool
	}{
		{"amd64_elf_ok", amd64K, "amd64", true},
		{"amd64_rejects_arm64", arm64Img, "amd64", false},
		{"arm64_image_ok", arm64Img, "arm64", true},
		{"arm64_elf_ok", arm64ELF, "arm64", true},
		{"arm64_rejects_amd64", amd64K, "arm64", false},
		{"any_amd64", amd64K, "", true},
		{"any_arm64", arm64Img, "", true},
		{"garbage_rejected", garbage, "amd64", false},
	} {
		err := ValidateKernelFile(bytes.NewReader(tc.data), int64(len(tc.data)), tc.arch)
		if tc.ok && err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvalidImageFormat) {
			t.Fatalf("%s: err=%v, want ErrInvalidImageFormat", tc.name, err)
		}
	}
}

func TestStoreValidatedImportAndReplaceAtomicity(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	id := "00000000-0000-4000-8000-000000000042"
	spec := ValidationSpec{Format: "firecracker_ext4", Architecture: "amd64", K3sVersion: "v1.37.4+k3s1"}
	bad := makeMBRImage()
	if _, _, _, err := store.ImportRawValidated(context.Background(), id, bytes.NewReader(bad), int64(len(bad)), spec); !errors.Is(err, ErrInvalidImageFormat) {
		t.Fatalf("ImportRawValidated bad err=%v, want ErrInvalidImageFormat", err)
	}
	if _, _, err := store.OpenRaw(id); err == nil {
		t.Fatal("invalid image should not have been published")
	}

	good := makeK3sExt4Image(elf.EM_X86_64, "", nil)
	if _, _, created, err := store.ImportRawValidated(context.Background(), id, bytes.NewReader(good), int64(len(good)), spec); err != nil || !created {
		t.Fatalf("ImportRawValidated good created=%t err=%v", created, err)
	}
	if _, _, _, err := store.ReplaceRawValidated(context.Background(), id, bytes.NewReader(bad), int64(len(bad)), "", spec); !errors.Is(err, ErrInvalidImageFormat) {
		t.Fatalf("ReplaceRawValidated bad err=%v, want ErrInvalidImageFormat", err)
	}
	f, _, err := store.OpenRaw(id)
	if err != nil {
		t.Fatalf("existing good artifact disappeared after failed replace: %v", err)
	}
	_ = f.Close()

	amd64K := makeELF64LE(elf.EM_X86_64)
	sum := sha256.Sum256(amd64K)
	shaHex := hex.EncodeToString(sum[:])
	if _, _, err := store.ImportKernelValidated(context.Background(), shaHex, "arm64", bytes.NewReader(amd64K), 4096); !errors.Is(err, ErrInvalidImageFormat) {
		t.Fatalf("ImportKernelValidated arch mismatch err=%v, want ErrInvalidImageFormat", err)
	}
	if store.HasKernel(shaHex) {
		t.Fatal("invalid kernel should not have been stored")
	}
	if _, created, err := store.ImportKernelValidated(context.Background(), shaHex, "amd64", bytes.NewReader(amd64K), 4096); err != nil || !created {
		t.Fatalf("ImportKernelValidated good created=%t err=%v", created, err)
	}
}

func TestValidateRealMke2fsK3sImage(t *testing.T) {
	mke2fs, err := exec.LookPath("mke2fs")
	if err != nil {
		t.Skip("mke2fs not installed")
	}
	root := t.TempDir()
	for _, rel := range []struct {
		path string
		data []byte
	}{
		{"usr/local/bin/k3s", makeELF64LE(elf.EM_X86_64)},
		{"usr/local/bin/latticeve-k3s-callback", makeELF64LE(elf.EM_X86_64)},
		{"usr/local/libexec/latticeve/k3s-bootstrap", []byte("#!/bin/sh\nexit 0\n")},
		{"etc/systemd/system/k3s.service", []byte("[Unit]\nDescription=k3s\n")},
		{"etc/systemd/system/k3s-bootstrap.service", []byte("[Unit]\nDescription=k3s-bootstrap\n")},
		{"etc/systemd/system/latticeve-k3s-callback.service", []byte("[Unit]\nDescription=callback\n")},
	} {
		full := filepath.Join(root, rel.path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, rel.data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outPath := filepath.Join(t.TempDir(), "rootfs.ext4")
	cmd := exec.Command(mke2fs, "-q", "-t", "ext4", "-b", "4096", "-O", "^orphan_file,^metadata_csum_seed", "-d", root, outPath, "16M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mke2fs failed: %v\n%s", err, out)
	}
	f, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateImageFile(f, info.Size(), ValidationSpec{
		Format:       "firecracker_ext4",
		Architecture: "amd64",
		K3sVersion:   "v1.37.4+k3s1",
	}); err != nil {
		t.Fatalf("ValidateImageFile(real mke2fs ext4): %v", err)
	}
	if err := ValidateImageFile(f, info.Size(), ValidationSpec{
		Format:       "firecracker_ext4",
		Architecture: "arm64",
		K3sVersion:   "v1.37.4+k3s1",
	}); !errors.Is(err, ErrInvalidImageFormat) {
		t.Fatalf("expected arm64 mismatch on amd64 mke2fs ext4, got %v", err)
	}
}
