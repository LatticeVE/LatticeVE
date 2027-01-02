package templates

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	ext4SuperblockOffset   = 1024
	ext4SuperblockSize     = 1024
	ext4Magic              = 0xEF53
	ext4Incompat64Bit      = 0x0080
	ext4ExtentsFlag        = 0x00080000
	ext4ExtentHeaderMagic  = 0xF30A
	ext4RootInode          = 2
	ext4ModeTypeMask       = 0xF000
	ext4ModeDir            = 0x4000
	ext4ModeReg            = 0x8000
	ext4ModeSymlink        = 0xA000
	ext4MaxBlockGroups     = 1 << 20
	ext4MaxExtentDepth     = 5
	ext4MaxExtentNodes     = 1024
	ext4MaxDirBlocks       = 2048
	ext4MaxSymlinkDepth    = 8
	ext4MaxSymlinkBytes    = 4096
	ext4MaxIndirectEntries = 4096
)

type ext4FS struct {
	r              io.ReaderAt
	size           int64
	blockSize      uint64
	firstDataBlock uint64
	blocksCount    uint64
	inodesCount    uint32
	blocksPerGroup uint32
	inodesPerGroup uint32
	inodeSize      uint16
	descSize       uint16
	incompat64Bit  bool
	groupCount     uint64
}

type ext4Inode struct {
	ino    uint32
	mode   uint16
	size   uint64
	flags  uint32
	blocks uint32
	block  [60]byte
}

func (in ext4Inode) isDir() bool     { return in.mode&ext4ModeTypeMask == ext4ModeDir }
func (in ext4Inode) isReg() bool     { return in.mode&ext4ModeTypeMask == ext4ModeReg }
func (in ext4Inode) isSymlink() bool { return in.mode&ext4ModeTypeMask == ext4ModeSymlink }

func hasExt4Magic(r io.ReaderAt, size int64) bool {
	if size < ext4SuperblockOffset+0x3A {
		return false
	}
	var buf [2]byte
	if _, err := r.ReadAt(buf[:], ext4SuperblockOffset+0x38); err != nil {
		return false
	}
	return binary.LittleEndian.Uint16(buf[:]) == ext4Magic
}

func openExt4(r io.ReaderAt, size int64) (*ext4FS, error) {
	if size < ext4SuperblockOffset+ext4SuperblockSize {
		return nil, errors.New("image is too small to contain an ext4 superblock")
	}
	var sb [ext4SuperblockSize]byte
	if _, err := r.ReadAt(sb[:], ext4SuperblockOffset); err != nil {
		return nil, fmt.Errorf("read ext4 superblock: %w", err)
	}
	magic := binary.LittleEndian.Uint16(sb[0x38:0x3A])
	if magic != ext4Magic {
		return nil, fmt.Errorf("missing ext4 superblock magic 0xEF53 (got 0x%04X)", magic)
	}
	inodesCount := binary.LittleEndian.Uint32(sb[0x00:0x04])
	blocksCountLo := uint64(binary.LittleEndian.Uint32(sb[0x04:0x08]))
	firstDataBlock := uint64(binary.LittleEndian.Uint32(sb[0x14:0x18]))
	logBlockSize := binary.LittleEndian.Uint32(sb[0x18:0x1C])
	if logBlockSize > 6 {
		return nil, fmt.Errorf("unsupported ext4 block size shift %d", logBlockSize)
	}
	blockSize := uint64(1024) << logBlockSize
	blocksPerGroup := binary.LittleEndian.Uint32(sb[0x20:0x24])
	inodesPerGroup := binary.LittleEndian.Uint32(sb[0x28:0x2C])
	revLevel := binary.LittleEndian.Uint32(sb[0x4C:0x50])
	incompat := binary.LittleEndian.Uint32(sb[0x60:0x64])
	incompat64Bit := incompat&ext4Incompat64Bit != 0

	blocksCount := blocksCountLo
	if incompat64Bit {
		blocksCount |= uint64(binary.LittleEndian.Uint32(sb[0x150:0x154])) << 32
	}
	if inodesCount == 0 || blocksCount == 0 || blocksPerGroup == 0 || inodesPerGroup == 0 {
		return nil, errors.New("ext4 superblock contains zero geometry fields")
	}
	if blocksCount > uint64(size)/blockSize {
		return nil, fmt.Errorf("ext4 filesystem is truncated (superblock declares %d blocks of %d bytes, image holds %d blocks)", blocksCount, blockSize, uint64(size)/blockSize)
	}

	inodeSize := uint16(128)
	if revLevel > 0 {
		inodeSize = binary.LittleEndian.Uint16(sb[0x58:0x5A])
	}
	if inodeSize < 128 || uint64(inodeSize) > blockSize {
		return nil, fmt.Errorf("invalid ext4 inode size %d", inodeSize)
	}

	descSize := uint16(32)
	if incompat64Bit {
		ds := binary.LittleEndian.Uint16(sb[0xFE:0x100])
		if ds >= 64 && ds <= 1024 {
			descSize = ds
		}
	}

	groupCount := (blocksCount + uint64(blocksPerGroup) - 1) / uint64(blocksPerGroup)
	if groupCount == 0 || groupCount > ext4MaxBlockGroups {
		return nil, fmt.Errorf("invalid ext4 block group count %d", groupCount)
	}

	fs := &ext4FS{
		r:              r,
		size:           size,
		blockSize:      blockSize,
		firstDataBlock: firstDataBlock,
		blocksCount:    blocksCount,
		inodesCount:    inodesCount,
		blocksPerGroup: blocksPerGroup,
		inodesPerGroup: inodesPerGroup,
		inodeSize:      inodeSize,
		descSize:       descSize,
		incompat64Bit:  incompat64Bit,
		groupCount:     groupCount,
	}

	root, err := fs.readInode(ext4RootInode)
	if err != nil {
		return nil, fmt.Errorf("read ext4 root inode: %w", err)
	}
	if !root.isDir() {
		return nil, errors.New("ext4 root inode is not a directory")
	}
	return fs, nil
}

func (fs *ext4FS) readBlock(blk uint64, buf []byte) error {
	if blk >= fs.blocksCount {
		return fmt.Errorf("ext4 block %d out of range (%d)", blk, fs.blocksCount)
	}
	off := blk * fs.blockSize
	if off+fs.blockSize > uint64(fs.size) {
		return fmt.Errorf("ext4 block %d exceeds image size", blk)
	}
	_, err := fs.r.ReadAt(buf[:fs.blockSize], int64(off))
	return err
}

func (fs *ext4FS) readInode(ino uint32) (ext4Inode, error) {
	if ino == 0 || ino > fs.inodesCount {
		return ext4Inode{}, fmt.Errorf("ext4 inode %d out of range", ino)
	}
	group := uint64(ino-1) / uint64(fs.inodesPerGroup)
	index := uint64(ino-1) % uint64(fs.inodesPerGroup)
	if group >= fs.groupCount {
		return ext4Inode{}, fmt.Errorf("ext4 block group %d out of range", group)
	}

	bgdtBlock := fs.firstDataBlock + 1
	descOff := bgdtBlock*fs.blockSize + group*uint64(fs.descSize)
	if descOff+uint64(fs.descSize) > uint64(fs.size) {
		return ext4Inode{}, fmt.Errorf("ext4 group descriptor %d exceeds image size", group)
	}
	desc := make([]byte, fs.descSize)
	if _, err := fs.r.ReadAt(desc, int64(descOff)); err != nil {
		return ext4Inode{}, err
	}
	inodeTable := uint64(binary.LittleEndian.Uint32(desc[0x08:0x0C]))
	if fs.incompat64Bit && fs.descSize >= 64 {
		inodeTable |= uint64(binary.LittleEndian.Uint32(desc[0x28:0x2C])) << 32
	}
	if inodeTable >= fs.blocksCount {
		return ext4Inode{}, fmt.Errorf("ext4 inode table block %d out of range", inodeTable)
	}

	inodeOff := inodeTable*fs.blockSize + index*uint64(fs.inodeSize)
	if inodeOff+128 > uint64(fs.size) {
		return ext4Inode{}, fmt.Errorf("ext4 inode %d exceeds image size", ino)
	}
	var raw [128]byte
	if _, err := fs.r.ReadAt(raw[:], int64(inodeOff)); err != nil {
		return ext4Inode{}, err
	}
	in := ext4Inode{
		ino:    ino,
		mode:   binary.LittleEndian.Uint16(raw[0x00:0x02]),
		blocks: binary.LittleEndian.Uint32(raw[0x1C:0x20]),
		flags:  binary.LittleEndian.Uint32(raw[0x20:0x24]),
	}
	sizeLo := uint64(binary.LittleEndian.Uint32(raw[0x04:0x08]))
	in.size = sizeLo
	if in.isReg() {
		sizeHi := uint64(binary.LittleEndian.Uint32(raw[0x6C:0x70]))
		in.size |= sizeHi << 32
	}
	copy(in.block[:], raw[0x28:0x64])
	return in, nil
}

type ext4Extent struct {
	logical uint32
	length  uint16
	start   uint64
	uninit  bool
}

func (fs *ext4FS) collectExtents(node []byte, depth int, visited *int, maxLogical uint64, out *[]ext4Extent) error {
	if depth > ext4MaxExtentDepth {
		return errors.New("ext4 extent tree exceeds maximum depth")
	}
	if *visited >= ext4MaxExtentNodes {
		return errors.New("ext4 extent tree exceeds node limit")
	}
	*visited++
	if len(node) < 12 {
		return errors.New("ext4 extent header truncated")
	}
	magic := binary.LittleEndian.Uint16(node[0:2])
	entries := int(binary.LittleEndian.Uint16(node[2:4]))
	ehDepth := int(binary.LittleEndian.Uint16(node[6:8]))
	if magic != ext4ExtentHeaderMagic {
		return fmt.Errorf("invalid ext4 extent header magic 0x%04X", magic)
	}
	if 12+entries*12 > len(node) {
		return errors.New("ext4 extent entries exceed node size")
	}
	if ehDepth == 0 {
		for i := 0; i < entries; i++ {
			e := node[12+i*12 : 12+(i+1)*12]
			logical := binary.LittleEndian.Uint32(e[0:4])
			rawLen := binary.LittleEndian.Uint16(e[4:6])
			uninit := rawLen > 32768
			length := rawLen
			if uninit {
				length = rawLen - 32768
			}
			startHi := uint64(binary.LittleEndian.Uint16(e[6:8]))
			startLo := uint64(binary.LittleEndian.Uint32(e[8:12]))
			if length == 0 || uint64(logical) >= maxLogical {
				continue
			}
			*out = append(*out, ext4Extent{
				logical: logical,
				length:  length,
				start:   (startHi << 32) | startLo,
				uninit:  uninit,
			})
		}
		return nil
	}
	blkBuf := make([]byte, fs.blockSize)
	for i := 0; i < entries; i++ {
		idx := node[12+i*12 : 12+(i+1)*12]
		eiBlock := binary.LittleEndian.Uint32(idx[0:4])
		if uint64(eiBlock) >= maxLogical && len(*out) > 0 {
			break
		}
		leafLo := uint64(binary.LittleEndian.Uint32(idx[4:8]))
		leafHi := uint64(binary.LittleEndian.Uint16(idx[8:10]))
		childBlk := (leafHi << 32) | leafLo
		if err := fs.readBlock(childBlk, blkBuf); err != nil {
			return err
		}
		if err := fs.collectExtents(blkBuf, depth+1, visited, maxLogical, out); err != nil {
			return err
		}
	}
	return nil
}

func (fs *ext4FS) readInodePrefix(in ext4Inode, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || in.size == 0 {
		return nil, nil
	}
	target := in.size
	if target > uint64(maxBytes) {
		target = uint64(maxBytes)
	}
	if in.isSymlink() && in.blocks == 0 && in.size <= 60 {
		out := make([]byte, target)
		copy(out, in.block[:target])
		return out, nil
	}

	maxLogical := (target + fs.blockSize - 1) / fs.blockSize
	out := make([]byte, target)
	blkBuf := make([]byte, fs.blockSize)

	copyLogicalBlock := func(logical uint64, phys uint64, zero bool) error {
		if logical >= maxLogical {
			return nil
		}
		dstStart := logical * fs.blockSize
		if dstStart >= target {
			return nil
		}
		dstEnd := dstStart + fs.blockSize
		if dstEnd > target {
			dstEnd = target
		}
		if zero || phys == 0 {
			clear(out[dstStart:dstEnd])
			return nil
		}
		if err := fs.readBlock(phys, blkBuf); err != nil {
			return err
		}
		copy(out[dstStart:dstEnd], blkBuf[:dstEnd-dstStart])
		return nil
	}

	if in.flags&ext4ExtentsFlag != 0 {
		var extents []ext4Extent
		visited := 0
		if err := fs.collectExtents(in.block[:], 0, &visited, maxLogical, &extents); err != nil {
			return nil, err
		}
		for _, ext := range extents {
			for i := uint64(0); i < uint64(ext.length); i++ {
				logical := uint64(ext.logical) + i
				if logical >= maxLogical {
					break
				}
				if err := copyLogicalBlock(logical, ext.start+i, ext.uninit); err != nil {
					return nil, err
				}
			}
		}
		return out, nil
	}

	// Legacy direct blocks (0..11) and single-indirect block (12).
	for i := uint64(0); i < 12 && i < maxLogical; i++ {
		phys := uint64(binary.LittleEndian.Uint32(in.block[i*4 : i*4+4]))
		if err := copyLogicalBlock(i, phys, phys == 0); err != nil {
			return nil, err
		}
	}
	if maxLogical > 12 {
		indBlk := uint64(binary.LittleEndian.Uint32(in.block[12*4 : 13*4]))
		if indBlk != 0 {
			indBuf := make([]byte, fs.blockSize)
			if err := fs.readBlock(indBlk, indBuf); err != nil {
				return nil, err
			}
			ptrs := uint64(len(indBuf) / 4)
			if ptrs > ext4MaxIndirectEntries {
				ptrs = ext4MaxIndirectEntries
			}
			for j := uint64(0); j < ptrs && 12+j < maxLogical; j++ {
				phys := uint64(binary.LittleEndian.Uint32(indBuf[j*4 : j*4+4]))
				if err := copyLogicalBlock(12+j, phys, phys == 0); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func (fs *ext4FS) findDirEntry(dir ext4Inode, name string) (uint32, bool, error) {
	if !dir.isDir() {
		return 0, false, errors.New("not a directory")
	}
	maxBytes := int64(uint64(ext4MaxDirBlocks) * fs.blockSize)
	if dir.size < uint64(maxBytes) {
		maxBytes = int64(dir.size)
	}
	data, err := fs.readInodePrefix(dir, maxBytes)
	if err != nil {
		return 0, false, err
	}
	for blkOff := uint64(0); blkOff < uint64(len(data)); blkOff += fs.blockSize {
		end := blkOff + fs.blockSize
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		block := data[blkOff:end]
		for off := uint64(0); off+8 <= uint64(len(block)); {
			ino := binary.LittleEndian.Uint32(block[off : off+4])
			recLen := uint64(binary.LittleEndian.Uint16(block[off+4 : off+6]))
			nameLen := uint64(block[off+6])
			if recLen < 8 || off+recLen > uint64(len(block)) {
				break
			}
			if ino != 0 && off+8+nameLen <= off+recLen {
				entryName := string(block[off+8 : off+8+nameLen])
				if entryName == name {
					return ino, true, nil
				}
			}
			off += recLen
		}
	}
	return 0, false, nil
}

func (fs *ext4FS) lookup(targetPath string) (ext4Inode, error) {
	return fs.lookupDepth(targetPath, 0)
}

func (fs *ext4FS) lookupDepth(targetPath string, depth int) (ext4Inode, error) {
	if depth > ext4MaxSymlinkDepth {
		return ext4Inode{}, fmt.Errorf("symlink depth limit exceeded resolving %s", targetPath)
	}
	clean := path.Clean("/" + targetPath)
	if clean == "/" {
		return fs.readInode(ext4RootInode)
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur, err := fs.readInode(ext4RootInode)
	if err != nil {
		return ext4Inode{}, err
	}
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if !cur.isDir() {
			return ext4Inode{}, fmt.Errorf("path component before %q is not a directory", part)
		}
		childIno, ok, err := fs.findDirEntry(cur, part)
		if err != nil {
			return ext4Inode{}, err
		}
		if !ok {
			return ext4Inode{}, fmt.Errorf("missing %s", clean)
		}
		child, err := fs.readInode(childIno)
		if err != nil {
			return ext4Inode{}, err
		}
		if child.isSymlink() {
			linkBytes, err := fs.readInodePrefix(child, ext4MaxSymlinkBytes)
			if err != nil {
				return ext4Inode{}, err
			}
			linkTarget := strings.TrimSpace(string(linkBytes))
			if linkTarget == "" {
				return ext4Inode{}, fmt.Errorf("empty symlink at %s", clean)
			}
			var next string
			if strings.HasPrefix(linkTarget, "/") {
				next = linkTarget
			} else {
				parentDir := "/" + strings.Join(parts[:i], "/")
				next = path.Join(parentDir, linkTarget)
			}
			if i+1 < len(parts) {
				next = path.Join(next, strings.Join(parts[i+1:], "/"))
			}
			return fs.lookupDepth(next, depth+1)
		}
		cur = child
	}
	return cur, nil
}
