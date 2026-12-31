package controller

import (
	"errors"
	"strings"
)

// problemDetail extracts an explicitly wrapped human-readable reason from err
// when it wraps sentinel using fmt.Errorf("%w: <reason>", sentinel).
//
// Security boundary: only text that directly follows "<sentinel.Error()>: "
// inside err.Error() is surfaced to API clients. Bare sentinels and unexpected
// internal/database errors never match and always return fallback, preventing
// SQL or internal implementation details from leaking.
func problemDetail(err, sentinel error, fallback string) string {
	if err == nil || sentinel == nil {
		return fallback
	}
	if !errors.Is(err, sentinel) {
		return fallback
	}
	prefix := sentinel.Error() + ": "
	msg := err.Error()
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return fallback
	}
	detail := strings.TrimSpace(msg[idx+len(prefix):])
	if detail == "" {
		return fallback
	}
	return detail
}
