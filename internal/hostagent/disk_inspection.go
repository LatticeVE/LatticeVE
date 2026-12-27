package hostagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

type DiskIdentity struct {
	DiskID       string `json:"disk_id"`
	VMID         string `json:"vm_id"`
	HostID       string `json:"host_id"`
	PoolID       string `json:"pool_id"`
	ProjectID    string `json:"project_id,omitempty"`
	VMGeneration int64  `json:"vm_generation"`
	SizeBytes    int64  `json:"size_bytes"`
}

type DiskArtifactState string

const (
	DiskMissing      DiskArtifactState = "missing"
	DiskPartial      DiskArtifactState = "partial"
	DiskPresent      DiskArtifactState = "present_unverified"
	DiskInvalidImage DiskArtifactState = "invalid_image"
	DiskConflict     DiskArtifactState = "conflict"
)

type diskManifest struct {
	DiskIdentity
	Version int `json:"version"`
}

// InspectRootDisk is read-only. The caller must open the configured,
// agent-controlled pool directory. A result is not proof of image integrity,
// attachment state, or authorization to mutate an artifact.
func InspectRootDisk(pool *os.Root, expected DiskIdentity) (DiskArtifactState, error) {
	if pool == nil || !validDiskIdentity(expected) {
		return "", errors.New("invalid root disk inspection request")
	}
	name := strings.ToLower(expected.DiskID)
	info, err := pool.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return DiskMissing, nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return DiskConflict, nil
	}
	dir, err := pool.OpenRoot(name)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	openedInfo, err := dir.Stat(".")
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, openedInfo) {
		return DiskConflict, nil
	}

	metadata, err := dir.Lstat("owner.json")
	if errors.Is(err, fs.ErrNotExist) {
		return DiskConflict, nil
	}
	if err != nil {
		return "", err
	}
	if !metadata.Mode().IsRegular() {
		return DiskConflict, nil
	}
	file, err := dir.Open("owner.json")
	if err != nil {
		return "", err
	}
	defer file.Close()
	openedMetadata, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(metadata, openedMetadata) {
		return DiskConflict, nil
	}
	const maxManifest = 4096
	data, err := io.ReadAll(io.LimitReader(file, maxManifest+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxManifest {
		return DiskConflict, nil
	}
	var manifest diskManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil || decoder.Decode(new(any)) != io.EOF ||
		manifest.Version != 1 || !validDiskIdentity(manifest.DiskIdentity) ||
		!sameDiskIdentity(manifest.DiskIdentity, expected) {
		return DiskConflict, nil
	}

	artifact, err := dir.Lstat("root.qcow2")
	if errors.Is(err, fs.ErrNotExist) {
		return DiskPartial, nil
	}
	if err != nil {
		return "", err
	}
	if !artifact.Mode().IsRegular() {
		return DiskConflict, nil
	}
	if artifact.Size() == 0 {
		return DiskPartial, nil
	}
	image, err := dir.Open("root.qcow2")
	if err != nil {
		return "", err
	}
	defer image.Close()
	openedImage, err := image.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(artifact, openedImage) {
		return DiskConflict, nil
	}
	ok, err := checkQCOW2Header(image, openedImage.Size(), expected.SizeBytes)
	if err != nil {
		return "", err
	}
	if !ok {
		return DiskInvalidImage, nil
	}
	return DiskPresent, nil
}

func validDiskIdentity(id DiskIdentity) bool {
	return validUUID(id.DiskID) && validUUID(id.VMID) && validUUID(id.HostID) && validUUID(id.PoolID) &&
		id.VMGeneration > 0 && id.SizeBytes > 0
}

func sameDiskIdentity(a, b DiskIdentity) bool {
	if a.ProjectID != "" && b.ProjectID != "" && !strings.EqualFold(a.ProjectID, b.ProjectID) {
		return false
	}
	return strings.EqualFold(a.DiskID, b.DiskID) && strings.EqualFold(a.VMID, b.VMID) &&
		strings.EqualFold(a.HostID, b.HostID) && strings.EqualFold(a.PoolID, b.PoolID) &&
		a.VMGeneration == b.VMGeneration && a.SizeBytes == b.SizeBytes
}
