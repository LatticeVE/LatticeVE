package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTemplateMarshalJSONImportingIndicatorWithoutLeakingSourceURL(t *testing.T) {
	cases := []struct {
		name          string
		tpl           Template
		wantImporting bool
	}{
		{
			name:          "preparing with source_url sets importing true",
			tpl:           Template{ID: "t1", Name: "u24", State: "preparing", SourceURL: "https://objects.example.com/u24.img?X-Amz-Signature=topsecret"},
			wantImporting: true,
		},
		{
			name:          "preparing without source_url omits importing",
			tpl:           Template{ID: "t2", Name: "manual", State: "preparing"},
			wantImporting: false,
		},
		{
			name:          "ready with retained source_url omits importing",
			tpl:           Template{ID: "t3", Name: "done", State: "ready", SourceURL: "https://objects.example.com/done.img?token=secret", Importing: true},
			wantImporting: false,
		},
		{
			name:          "error with retained source_url omits importing",
			tpl:           Template{ID: "t4", Name: "failed", State: "error", SourceURL: "https://objects.example.com/bad.img?token=secret", Importing: true},
			wantImporting: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.tpl)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			body := string(raw)
			if strings.Contains(body, "source_url") || strings.Contains(body, "secret") {
				t.Fatalf("marshaled template leaked source_url: %s", body)
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			got, present := decoded["importing"].(bool)
			if tc.wantImporting && (!present || !got) {
				t.Fatalf("expected importing=true in %s", body)
			}
			if !tc.wantImporting && present {
				t.Fatalf("expected importing omitted in %s", body)
			}
		})
	}
}
