package jobs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSubmitRejectsInvalidOperationsBeforeDatabaseAccess(t *testing.T) {
	valid := Operation{
		ProjectID:  "123e4567-e89b-42d3-a456-426614174000",
		ResourceID: "123e4567-e89b-42d3-a456-426614174001",
		Action:     "create", IdempotencyKey: "key", Request: json.RawMessage(`{}`),
	}
	for _, tc := range []struct {
		name string
		edit func(*Operation)
	}{
		{"invalid project", func(op *Operation) { op.ProjectID = "not-a-uuid" }},
		{"invalid resource", func(op *Operation) { op.ResourceID = "not-a-uuid" }},
		{"unsupported action", func(op *Operation) { op.Action = "migrate" }},
		{"empty key", func(op *Operation) { op.IdempotencyKey = " " }},
		{"oversized key", func(op *Operation) { op.IdempotencyKey = strings.Repeat("a", 201) }},
		{"nul key", func(op *Operation) { op.IdempotencyKey = "bad\x00key" }},
		{"invalid JSON", func(op *Operation) { op.Request = json.RawMessage(`{`) }},
		{"non-object JSON", func(op *Operation) { op.Request = json.RawMessage(`[]`) }},
		{"oversized request", func(op *Operation) { op.Request = json.RawMessage(`{"data":"` + strings.Repeat("x", 64*1024) + `"}`) }},
		{"invalid attempts", func(op *Operation) { op.MaxAttempts = 21 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := valid
			tc.edit(&op)
			if _, err := (*Store)(nil).Submit(t.Context(), op); err == nil {
				t.Fatal("invalid operation was accepted")
			}
		})
	}
}

func TestLeaseValidation(t *testing.T) {
	for _, tc := range []struct {
		worker string
		lease  time.Duration
		valid  bool
	}{
		{"worker-1", time.Second, true},
		{"", time.Second, false},
		{"worker-1", 0, false},
		{"worker-1", time.Microsecond, false},
		{"worker-1", 25 * time.Hour, false},
		{strings.Repeat("w", 129), time.Second, false},
	} {
		err := validateLease(tc.worker, tc.lease)
		if (err == nil) != tc.valid {
			t.Fatalf("validateLease(%q, %s) = %v", tc.worker, tc.lease, err)
		}
	}
}
