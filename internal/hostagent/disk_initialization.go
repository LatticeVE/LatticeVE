package hostagent

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

var ErrDiskOwnershipConflict = errors.New("disk directory has missing or conflicting ownership")

// InitializeRootDisk records ownership in a trusted local pool. It does not
// create an image, and the caller must already be authorized to use the pool.
func InitializeRootDisk(pool *os.Root, identity DiskIdentity) (DiskArtifactState, error) {
	if pool == nil || !validDiskIdentity(identity) {
		return "", errors.New("invalid root disk initialization request")
	}
	var state DiskArtifactState
	err := WithLocalDiskLock(pool, identity.DiskID, func() error {
		var err error
		state, err = initializeRootDiskLocked(pool, identity)
		return err
	})
	return state, err
}

func initializeRootDiskLocked(pool *os.Root, identity DiskIdentity) (DiskArtifactState, error) {
	current, err := InspectRootDisk(pool, identity)
	if err != nil {
		return "", err
	}
	if current == DiskConflict {
		return "", ErrDiskOwnershipConflict
	}
	name := strings.ToLower(identity.DiskID)
	if current == DiskMissing {
		if err := pool.Mkdir(name, 0700); err != nil {
			return "", err
		}
	}
	dir, err := pool.OpenRoot(name)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if current == DiskMissing {
		if err := publishDiskManifest(dir, identity); err != nil {
			return "", err
		}
		current = DiskPartial
	}
	if err := syncDiskDirectory(dir); err != nil {
		return "", err
	}
	if err := syncDiskDirectory(pool); err != nil {
		return "", err
	}
	return current, nil
}

func publishDiskManifest(dir *os.Root, identity DiskIdentity) (result error) {
	name := ".owner-" + rand.Text()
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, dir.Remove(name)) }()
	defer file.Close()
	if err := json.NewEncoder(file).Encode(diskManifest{DiskIdentity: identity, Version: 1}); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return dir.Link(name, "owner.json")
}

func syncDiskDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
