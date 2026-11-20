package hostagent

import (
	"encoding/binary"
	"errors"
	"io"
)

// checkQCOW2Header accepts only plain, standalone images. It does not validate
// allocation tables or follow references to other files.
func checkQCOW2Header(image io.Reader, fileBytes, virtualBytes int64) (bool, error) {
	var header [104]byte
	read := func(p []byte) (bool, error) {
		_, err := io.ReadFull(image, p)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return err == nil, err
	}
	const v2HeaderBytes = 72
	if ok, err := read(header[:v2HeaderBytes]); !ok {
		return false, err
	}
	order := binary.BigEndian
	version := order.Uint32(header[4:8])
	clusterBits := order.Uint32(header[20:24])
	if string(header[:4]) != "QFI\xfb" || (version != 2 && version != 3) ||
		order.Uint64(header[8:16]) != 0 || order.Uint32(header[16:20]) != 0 ||
		clusterBits < 9 || clusterBits > 21 || virtualBytes <= 0 ||
		order.Uint64(header[24:32]) != uint64(virtualBytes) || order.Uint32(header[32:36]) != 0 {
		return false, nil
	}
	clusterBytes := int64(1) << clusterBits
	if fileBytes < clusterBytes {
		return false, nil
	}
	if version == 2 {
		return true, nil
	}
	if ok, err := read(header[v2HeaderBytes:]); !ok {
		return false, err
	}
	// Reject dirty, corrupt, external-data, and other incompatible profiles.
	headerBytes := int64(order.Uint32(header[100:104]))
	return order.Uint64(header[72:80]) == 0 && order.Uint32(header[96:100]) <= 6 &&
		headerBytes >= int64(len(header)) && headerBytes%8 == 0 && headerBytes <= clusterBytes, nil
}
