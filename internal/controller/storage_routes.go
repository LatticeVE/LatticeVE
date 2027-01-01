package controller

import (
	"errors"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeStorageErr(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, "invalid storage specification"), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "storage resource not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project storage_bytes quota would be exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrSecretKeyMissing):
		writeProblem(w, "LATTICEVE_SECRET_KEY is required to encrypt secrets", http.StatusServiceUnavailable)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, "storage resource conflicts with existing state"), http.StatusConflict)
	case errors.Is(err, catalog.ErrUnsupportedFeature):
		writeProblem(w, problemDetail(err, catalog.ErrUnsupportedFeature, "storage operation is not supported for this resource or runtime"), http.StatusConflict)
	case errors.Is(err, catalog.ErrNotImplemented):
		writeProblem(w, "storage operation is not implemented", http.StatusNotImplemented)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func listVolumes(storage catalog.StorageStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := storage.ListVolumes(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeStorageErr(w, err, "volume catalog unavailable")
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.Volume) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Volumes    []catalog.Volume `json:"volumes"`
			NextCursor string           `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createVolume(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			ZoneID           string `json:"zone_id"`
			StoragePoolID    string `json:"storage_pool_id"`
			SourceSnapshotID string `json:"source_snapshot_id"`
			Name             string `json:"name"`
			SizeBytes        int64  `json:"size_bytes"`
			Format           string `json:"format"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid volume name is required", http.StatusBadRequest)
			return
		}
		item, err := storage.CreateVolume(r.Context(), catalog.VolumeSpec{
			ProjectID:        r.PathValue("projectID"),
			ZoneID:           input.ZoneID,
			StoragePoolID:    input.StoragePoolID,
			SourceSnapshotID: input.SourceSnapshotID,
			Name:             name,
			SizeBytes:        input.SizeBytes,
			Format:           input.Format,
		})
		if err != nil {
			writeStorageErr(w, err, "volume could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/volumes/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Volume catalog.Volume `json:"volume"`
		}{item})
	}
}

func attachVolume(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			VMID       string `json:"vm_id"`
			DeviceName string `json:"device_name"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := storage.AttachVolume(r.Context(), r.PathValue("projectID"), r.PathValue("volumeID"), input.VMID, input.DeviceName)
		if err != nil {
			writeStorageErr(w, err, "volume could not be attached")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Volume catalog.Volume `json:"volume"`
		}{item})
	}
}

func detachVolume(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		item, err := storage.DetachVolume(r.Context(), r.PathValue("projectID"), r.PathValue("volumeID"))
		if err != nil {
			writeStorageErr(w, err, "volume could not be detached")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Volume catalog.Volume `json:"volume"`
		}{item})
	}
}

func resizeVolume(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		item, err := storage.ResizeVolume(r.Context(), r.PathValue("projectID"), r.PathValue("volumeID"), input.SizeBytes)
		if err != nil {
			writeStorageErr(w, err, "volume could not be resized")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Volume catalog.Volume `json:"volume"`
		}{item})
	}
}

func deleteVolume(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		if err := storage.DeleteVolume(r.Context(), r.PathValue("projectID"), r.PathValue("volumeID")); err != nil {
			writeStorageErr(w, err, "volume could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listVolumeSnapshots(storage catalog.StorageStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := storage.ListVolumeSnapshots(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeStorageErr(w, err, "volume snapshot catalog unavailable")
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.VolumeSnapshot) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Snapshots  []catalog.VolumeSnapshot `json:"snapshots"`
			NextCursor string                   `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createVolumeSnapshot(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			VolumeID    string `json:"volume_id"`
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid snapshot name is required", http.StatusBadRequest)
			return
		}
		item, err := storage.CreateVolumeSnapshot(r.Context(), catalog.VolumeSnapshotSpec{
			ProjectID:   r.PathValue("projectID"),
			VolumeID:    input.VolumeID,
			Name:        name,
			Description: input.Description,
		})
		if err != nil {
			writeStorageErr(w, err, "volume snapshot could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/volume-snapshots/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Snapshot catalog.VolumeSnapshot `json:"snapshot"`
		}{item})
	}
}

func deleteVolumeSnapshot(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		if err := storage.DeleteVolumeSnapshot(r.Context(), r.PathValue("projectID"), r.PathValue("snapshotID")); err != nil {
			writeStorageErr(w, err, "volume snapshot could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listVMSnapshots(storage catalog.StorageStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		pageReq, err := parsePagination(r)
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, err := storage.ListVMSnapshots(r.Context(), r.PathValue("projectID"))
		if err != nil {
			writeStorageErr(w, err, "VM snapshot catalog unavailable")
			return
		}
		paged, next := paginateSlice(items, pageReq, func(it catalog.VMSnapshot) string { return it.ID })
		writeJSON(w, http.StatusOK, struct {
			Snapshots  []catalog.VMSnapshot `json:"snapshots"`
			NextCursor string               `json:"next_cursor,omitempty"`
		}{paged, next})
	}
}

func createVMSnapshot(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			VMID          string `json:"vm_id"`
			Name          string `json:"name"`
			Description   string `json:"description"`
			IncludeMemory bool   `json:"include_memory"`
			Quiesce       bool   `json:"quiesce"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		name, ok := validName(input.Name)
		if !ok {
			writeProblem(w, "valid snapshot name is required", http.StatusBadRequest)
			return
		}
		item, err := storage.CreateVMSnapshot(r.Context(), catalog.VMSnapshotSpec{
			ProjectID:     r.PathValue("projectID"),
			VMID:          input.VMID,
			Name:          name,
			Description:   input.Description,
			IncludeMemory: input.IncludeMemory,
			Quiesce:       input.Quiesce,
		})
		if err != nil {
			writeStorageErr(w, err, "VM snapshot could not be created")
			return
		}
		w.Header().Set("Location", "/api/v1/projects/"+item.ProjectID+"/vm-snapshots/"+item.ID)
		writeJSON(w, http.StatusCreated, struct {
			Snapshot catalog.VMSnapshot `json:"snapshot"`
		}{item})
	}
}

func revertVMSnapshot(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		item, err := storage.RevertVMSnapshot(r.Context(), r.PathValue("projectID"), r.PathValue("snapshotID"))
		if err != nil {
			writeStorageErr(w, err, "VM snapshot could not be reverted")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Snapshot catalog.VMSnapshot `json:"snapshot"`
		}{item})
	}
}

func deleteVMSnapshot(storage catalog.StorageStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		if storage == nil {
			writeProblem(w, "storage is not configured", http.StatusServiceUnavailable)
			return
		}
		if err := storage.DeleteVMSnapshot(r.Context(), r.PathValue("projectID"), r.PathValue("snapshotID")); err != nil {
			writeStorageErr(w, err, "VM snapshot could not be deleted")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
