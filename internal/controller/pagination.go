package controller

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const (
	defaultPageLimit = 100
	maxPageLimit     = 1000
)

type pageRequest struct {
	active bool
	limit  int
	after  string
	offset int
}

type pageCursor struct {
	After  string `json:"after,omitempty"`
	Offset int    `json:"offset"`
}

func parsePagination(r *http.Request) (pageRequest, error) {
	q := r.URL.Query()
	_, hasLimit := q["limit"]
	_, hasCursor := q["cursor"]
	if !hasLimit && !hasCursor {
		return pageRequest{}, nil
	}
	req := pageRequest{active: true, limit: defaultPageLimit}
	if hasLimit {
		raw := strings.TrimSpace(q.Get("limit"))
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxPageLimit {
			return pageRequest{}, errors.New("limit must be an integer between 1 and 1000")
		}
		req.limit = n
	}
	if hasCursor {
		raw := strings.TrimSpace(q.Get("cursor"))
		if raw == "" {
			return pageRequest{}, errors.New("cursor must not be empty")
		}
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			return pageRequest{}, errors.New("cursor is malformed")
		}
		var cur pageCursor
		if err := json.Unmarshal(decoded, &cur); err != nil || cur.Offset < 0 {
			return pageRequest{}, errors.New("cursor is malformed")
		}
		req.after = cur.After
		req.offset = cur.Offset
	}
	return req, nil
}

func encodePageCursor(afterID string, offset int) string {
	b, _ := json.Marshal(pageCursor{After: afterID, Offset: offset})
	return base64.RawURLEncoding.EncodeToString(b)
}

func paginateSlice[T any](items []T, req pageRequest, idOf func(T) string) ([]T, string) {
	if !req.active {
		return items, ""
	}
	start := 0
	if req.after != "" || req.offset > 0 {
		found := false
		if req.after != "" {
			for i, item := range items {
				if idOf(item) == req.after {
					start = i + 1
					found = true
					break
				}
			}
		}
		if !found {
			start = req.offset
			if start > len(items) {
				start = len(items)
			}
			if start < 0 {
				start = 0
			}
		}
	}
	end := start + req.limit
	if end > len(items) {
		end = len(items)
	}
	page := items[start:end]
	if page == nil {
		page = []T{}
	}
	nextCursor := ""
	if end < len(items) {
		afterID := ""
		if len(page) > 0 {
			afterID = idOf(page[len(page)-1])
		}
		nextCursor = encodePageCursor(afterID, end)
	}
	return page, nextCursor
}
