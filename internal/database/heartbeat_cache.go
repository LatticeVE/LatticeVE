package database

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

const pciHeartbeatRefreshInterval = 10 * time.Minute

type pciHeartbeatSyncState struct {
	hash     [sha256.Size]byte
	syncedAt time.Time
}

func hashHostPCIDevices(sorted []catalog.HostPCIDeviceReport) [sha256.Size]byte {
	h := sha256.New()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(len(sorted)))
	h.Write(buf[:])
	for _, dev := range sorted {
		for _, field := range []string{
			dev.PCIAddress,
			dev.VendorID,
			dev.DeviceID,
			dev.PCIClass,
			dev.DeviceType,
			dev.VendorName,
			dev.DeviceName,
			strconv.Itoa(dev.IOMMUGroup),
			dev.Driver,
		} {
			h.Write([]byte(field))
			h.Write([]byte{0})
		}
		if dev.VFIOBound {
			h.Write([]byte{1, 0})
		} else {
			h.Write([]byte{0, 0})
		}
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func (c *Catalog) shouldSyncHostPCIDevices(hostID string, hash [sha256.Size]byte, now time.Time) bool {
	if c == nil {
		return true
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	c.heartbeatCacheMu.Lock()
	defer c.heartbeatCacheMu.Unlock()
	last, ok := c.pciHeartbeatSync[key]
	if !ok {
		return true
	}
	return last.hash != hash || now.Sub(last.syncedAt) >= pciHeartbeatRefreshInterval
}

func (c *Catalog) markHostPCIDevicesSynced(hostID string, hash [sha256.Size]byte, now time.Time) {
	if c == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	c.heartbeatCacheMu.Lock()
	if c.pciHeartbeatSync == nil {
		c.pciHeartbeatSync = make(map[string]pciHeartbeatSyncState)
	}
	c.pciHeartbeatSync[key] = pciHeartbeatSyncState{hash: hash, syncedAt: now}
	c.heartbeatCacheMu.Unlock()
}

func (c *Catalog) shouldRetireOlderHostCerts(hostID string, fingerprint []byte) bool {
	if c == nil || len(fingerprint) != sha256.Size {
		return true
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	var fp [sha256.Size]byte
	copy(fp[:], fingerprint)
	c.heartbeatCacheMu.Lock()
	defer c.heartbeatCacheMu.Unlock()
	last, ok := c.certHeartbeatFP[key]
	if !ok {
		return true
	}
	return last != fp
}

func (c *Catalog) markHostCertObserved(hostID string, fingerprint []byte) {
	if c == nil || len(fingerprint) != sha256.Size {
		return
	}
	key := strings.ToLower(strings.TrimSpace(hostID))
	var fp [sha256.Size]byte
	copy(fp[:], fingerprint)
	c.heartbeatCacheMu.Lock()
	if c.certHeartbeatFP == nil {
		c.certHeartbeatFP = make(map[string][sha256.Size]byte)
	}
	c.certHeartbeatFP[key] = fp
	c.heartbeatCacheMu.Unlock()
}
