package controller

import (
	"net/http"

	"github.com/latticeve/latticeve/internal/templates"
)

type secondaryStorageReporter interface {
	Stats() templates.StorageStats
}

func getSecondaryStorage(store TemplateContentStore) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		stats := templates.StorageStats{
			Configured: false,
			State:      "unconfigured",
		}
		if reporter, ok := store.(secondaryStorageReporter); ok && reporter != nil {
			stats = reporter.Stats()
		}
		writeJSON(w, http.StatusOK, struct {
			SecondaryStorage templates.StorageStats `json:"secondary_storage"`
		}{SecondaryStorage: stats})
	}
}
