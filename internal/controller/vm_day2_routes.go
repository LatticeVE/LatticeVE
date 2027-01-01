package controller

import (
	"errors"
	"net/http"
	"strings"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

func writeVMDay2Err(w http.ResponseWriter, err error, fallback string) {
	switch {
	case errors.Is(err, catalog.ErrInvalidSpecification):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidSpecification, fallback), http.StatusBadRequest)
	case errors.Is(err, catalog.ErrForbidden):
		writeProblem(w, problemDetail(err, catalog.ErrForbidden, "forbidden"), http.StatusForbidden)
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, problemDetail(err, catalog.ErrNotFound, "VM, network, or instance type not found"), http.StatusNotFound)
	case errors.Is(err, catalog.ErrOfferingUnavailable):
		writeProblem(w, problemDetail(err, catalog.ErrOfferingUnavailable, "target instance type does not satisfy template or host capacity requirements"), http.StatusUnprocessableEntity)
	case errors.Is(err, catalog.ErrQuotaExceeded):
		writeProblem(w, problemDetail(err, catalog.ErrQuotaExceeded, "project quota would be exceeded"), http.StatusConflict)
	case errors.Is(err, catalog.ErrInvalidState):
		writeProblem(w, problemDetail(err, catalog.ErrInvalidState, "VM must be stopped before modifying hardware"), http.StatusConflict)
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, problemDetail(err, catalog.ErrConflict, fallback), http.StatusConflict)
	default:
		writeProblem(w, fallback, http.StatusInternalServerError)
	}
}

func resizeVM(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store, ok := projects.(catalog.VMDay2Store)
		if !ok || store == nil {
			writeProblem(w, "VM resize is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			OfferingID     string `json:"offering_id"`
			InstanceTypeID string `json:"instance_type_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		resolvedOffering, err := resolveOfferingIDAlias(input.OfferingID, input.InstanceTypeID, "offering_id", "instance_type_id")
		if err != nil {
			writeProblem(w, err.Error(), http.StatusBadRequest)
			return
		}
		input.OfferingID = resolvedOffering
		if !catalog.ValidUUID(input.OfferingID) {
			writeProblem(w, "offering_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		vm, err := store.ResizeVM(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, r.PathValue("projectID"), r.PathValue("vmID"), catalog.VMResizeSpec{
			OfferingID: input.OfferingID,
		})
		if err != nil {
			writeVMDay2Err(w, err, "VM resize failed")
			return
		}
		writeJSON(w, http.StatusOK, struct {
			VM catalog.VM `json:"vm"`
		}{vm})
	}
}

func listVMNICs(projects catalog.Projects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store, ok := projects.(catalog.VMDay2Store)
		if !ok || store == nil {
			writeProblem(w, "VM NIC management is not configured", http.StatusServiceUnavailable)
			return
		}
		items, err := store.ListVMNICs(r.Context(), r.PathValue("projectID"), r.PathValue("vmID"))
		if err != nil {
			writeVMDay2Err(w, err, "failed to list VM network interfaces")
			return
		}
		if items == nil {
			items = []catalog.Port{}
		}
		writeJSON(w, http.StatusOK, struct {
			NICs []catalog.Port `json:"nics"`
		}{items})
	}
}

func attachVMNIC(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store, ok := projects.(catalog.VMDay2Store)
		if !ok || store == nil {
			writeProblem(w, "VM NIC management is not configured", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			NetworkID string `json:"network_id"`
		}
		if !decodeJSON(w, r, &input) {
			return
		}
		input.NetworkID = strings.TrimSpace(input.NetworkID)
		if !catalog.ValidUUID(input.NetworkID) {
			writeProblem(w, "network_id must be a valid UUID", http.StatusBadRequest)
			return
		}
		port, err := store.AttachVMNIC(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, r.PathValue("projectID"), r.PathValue("vmID"), catalog.VMNICAttachSpec{
			NetworkID: input.NetworkID,
		})
		if err != nil {
			writeVMDay2Err(w, err, "failed to attach network interface to VM")
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			NIC catalog.Port `json:"nic"`
		}{port})
	}
}

func detachVMNIC(projects catalog.Projects) func(http.ResponseWriter, *http.Request, authn.Principal) {
	return func(w http.ResponseWriter, r *http.Request, actor authn.Principal) {
		store, ok := projects.(catalog.VMDay2Store)
		if !ok || store == nil {
			writeProblem(w, "VM NIC management is not configured", http.StatusServiceUnavailable)
			return
		}
		err := store.DetachVMNIC(r.Context(), catalog.Principal{
			Issuer: actor.Issuer, Subject: actor.Subject, Type: actor.Type,
		}, r.PathValue("projectID"), r.PathValue("vmID"), r.PathValue("portID"))
		if err != nil {
			writeVMDay2Err(w, err, "failed to detach network interface from VM")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
