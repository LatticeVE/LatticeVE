package controller

import (
	"errors"
	"net/http"
	"strings"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func resolveHostPCIDevices(zones catalog.Zones) catalog.PCIDeviceStore {
	store, _ := zones.(catalog.PCIDeviceStore)
	return store
}

func resolveProjectPCIDevices(projects catalog.Projects) catalog.PCIDeviceStore {
	store, _ := projects.(catalog.PCIDeviceStore)
	return store
}

func writePCIDeviceErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, fallback), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, problemDetail(err, catalog.ErrForbidden, "forbidden"), http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "host, VM, or PCI device not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrInvalidState):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidState, "stop the VM before modifying PCI/GPU devices"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, fallback), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func listHostPCIDevices(zones catalog.Zones) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := resolveHostPCIDevices(zones)
		if store == nil {
			writeProblem(w, "PCI device inventory is not configured", http.StatusServiceUnavailable)
			return
		}
		zoneID := r.PathValue("zoneID")
		hostID := r.PathValue("hostID")
		if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) {
			writeProblem(w, "zoneID and hostID must be UUIDs", http.StatusBadRequest)
			return
		}
		items, err := store.ListHostPCIDevices(r.Context(), zoneID, hostID)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to list host PCI devices")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
		}{items})
	}
}

func updateHostPCIDevice(zones catalog.Zones) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store := resolveHostPCIDevices(zones)
		if store == nil {
			writeProblem(w, "PCI device inventory is not configured", http.StatusServiceUnavailable)
			return
		}
		zoneID := r.PathValue("zoneID")
		hostID := r.PathValue("hostID")
		deviceID := r.PathValue("deviceID")
		if !catalog.ValidUUID(zoneID) || !catalog.ValidUUID(hostID) || !catalog.ValidUUID(deviceID) {
			writeProblem(w, "zoneID, hostID, and deviceID must be UUIDs", http.StatusBadRequest)
			return
		}
		var input struct {
			PassthroughEnabled *bool `json:"passthrough_enabled"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		if input.PassthroughEnabled == nil {
			writeProblem(w, "passthrough_enabled boolean is required", http.StatusBadRequest)
			return
		}
		item, err := store.SetHostPCIDevicePassthrough(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, zoneID, hostID, deviceID, *input.PassthroughEnabled)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to update host PCI device passthrough setting")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			PCIDevice catalog.HostPCIDevice `json:"pci_device"`
		}{item})
	}
}

func listProjectPCIDevices(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := resolveProjectPCIDevices(projects)
		if store == nil {
			writeProblem(w, "PCI device discovery is not configured", http.StatusServiceUnavailable)
			return
		}
		q := r.URL.Query()
		zoneID := strings.TrimSpace(q.Get("zone_id"))
		hostID := strings.TrimSpace(q.Get("host_id"))
		deviceType := strings.TrimSpace(q.Get("device_type"))
		availableOnly := strings.EqualFold(strings.TrimSpace(q.Get("available_only")), "true") || strings.TrimSpace(q.Get("available_only")) == "1"
		items, err := store.ListProjectPCIDevices(r.Context(), r.PathValue("projectID"), zoneID, hostID, deviceType, availableOnly)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to list project PCI devices")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
		}{items})
	}
}

func listVMPCIDevices(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := resolveProjectPCIDevices(projects)
		if store == nil {
			writeProblem(w, "VM PCI device management is not configured", http.StatusServiceUnavailable)
			return
		}
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(vmID) {
			writeProblem(w, "vmID must be a UUID", http.StatusBadRequest)
			return
		}
		items, err := store.ListVMPCIDevices(r.Context(), r.PathValue("projectID"), vmID)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to list VM PCI devices")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			PCIDevices []catalog.HostPCIDevice `json:"pci_devices"`
		}{items})
	}
}

func attachVMPCIDevice(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store := resolveProjectPCIDevices(projects)
		if store == nil {
			writeProblem(w, "VM PCI device management is not configured", http.StatusServiceUnavailable)
			return
		}
		vmID := r.PathValue("vmID")
		if !catalog.ValidUUID(vmID) {
			writeProblem(w, "vmID must be a UUID", http.StatusBadRequest)
			return
		}
		var input struct {
			PCIDeviceID string `json:"pci_device_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.PCIDeviceID = strings.TrimSpace(input.PCIDeviceID)
		if !catalog.ValidUUID(input.PCIDeviceID) {
			writeProblem(w, "pci_device_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		item, err := store.AttachVMPCIDevice(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, r.PathValue("projectID"), vmID, input.PCIDeviceID)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to attach PCI device to VM")
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			PCIDevice catalog.HostPCIDevice `json:"pci_device"`
		}{item})
	}
}

func detachVMPCIDevice(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store := resolveProjectPCIDevices(projects)
		if store == nil {
			writeProblem(w, "VM PCI device management is not configured", http.StatusServiceUnavailable)
			return
		}
		vmID := r.PathValue("vmID")
		deviceID := r.PathValue("deviceID")
		if !catalog.ValidUUID(vmID) || !catalog.ValidUUID(deviceID) {
			writeProblem(w, "vmID and deviceID must be UUIDs", http.StatusBadRequest)
			return
		}
		err := store.DetachVMPCIDevice(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, r.PathValue("projectID"), vmID, deviceID)
		if err != nil {
			writePCIDeviceErr(w, err, "failed to detach PCI device from VM")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
