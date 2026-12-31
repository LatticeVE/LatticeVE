package controller

import (
	"context"
	"errors"
	"log"
	"net/http"

	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/catalog"
)

type TemplateDeleter interface {
	DeleteTemplate(ctx context.Context, projectID, templateID string) error
}

type VMOfferingDeleter interface {
	DeleteVMOffering(ctx context.Context, projectID, offeringID string) error
}

func deleteGlobalInstanceType(store any, deprecated bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		paramName := "instanceTypeID"
		if deprecated {
			paramName = "offeringID"
		}
		offeringID := r.PathValue(paramName)
		if deprecated {
			w.Header().Set("Deprecation", "true")
			w.Header().Set("Link", `</api/v1/instance-types/`+offeringID+`>; rel="successor-version"`)
		}
		deleter, ok := store.(VMOfferingDeleter)
		if !ok {
			writeProblem(w, "instance type deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		if !catalog.ValidUUID(offeringID) {
			writeProblem(w, paramName+" must be a UUID", http.StatusBadRequest)
			return
		}
		err := deleter.DeleteVMOffering(r.Context(), "", offeringID)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid instance type ID", http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "instance type not found", http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "instance type is referenced by an active VM, K3s cluster, or AutoScale group", http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "instance type could not be deleted", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func deleteProjectTemplate(store any, content TemplateContentStore) func(http.ResponseWriter, *http.Request, authn.Principal) {
	handler := deleteTemplate(store, content, true)
	return func(w http.ResponseWriter, r *http.Request, _ authn.Principal) {
		handler(w, r)
	}
}

func deleteTemplate(store any, content TemplateContentStore, projectScoped bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deleter, ok := store.(TemplateDeleter)
		if !ok {
			writeProblem(w, "template deletion is not configured", http.StatusServiceUnavailable)
			return
		}
		templateID := r.PathValue("templateID")
		if !catalog.ValidUUID(templateID) {
			writeProblem(w, "templateID must be a UUID", http.StatusBadRequest)
			return
		}
		projectID := ""
		if projectScoped {
			projectID = r.PathValue("projectID")
			if !catalog.ValidUUID(projectID) {
				writeProblem(w, "projectID must be a UUID", http.StatusBadRequest)
				return
			}
		}
		err := deleter.DeleteTemplate(r.Context(), projectID, templateID)
		switch {
		case errors.Is(err, catalog.ErrInvalidSpecification):
			writeProblem(w, "invalid template ID", http.StatusBadRequest)
			return
		case errors.Is(err, catalog.ErrNotFound):
			writeProblem(w, "template not found", http.StatusNotFound)
			return
		case errors.Is(err, catalog.ErrConflict):
			writeProblem(w, "template is referenced by a VM, K3s cluster, or autoscale group", http.StatusConflict)
			return
		case err != nil:
			writeProblem(w, "template could not be deleted", http.StatusInternalServerError)
			return
		}
		if content != nil {
			if err := content.Delete(templateID); err != nil {
				// The row is already gone; leave a bounded log entry rather than
				// making retries report a misleading 404 for an orphaned artifact.
				log.Printf("delete template %s artifact: %v", templateID, err)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
