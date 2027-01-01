package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPaginationParsingAndCursorWalk(t *testing.T) {
	type row struct{ id string }
	idOf := func(r row) string { return r.id }
	items := []row{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}}

	// Omitted params return everything with no next_cursor.
	req, err := parsePagination(httptest.NewRequest(http.MethodGet, "/items", nil))
	if err != nil || req.active {
		t.Fatalf("omitted params = (%+v, %v)", req, err)
	}
	all, next := paginateSlice(items, req, idOf)
	if len(all) != 5 || next != "" {
		t.Fatalf("unpaginated = (%v, %q)", all, next)
	}

	// Walk in pages of 2.
	var seen []string
	cursor := ""
	for {
		url := "/items?limit=2"
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		pr, err := parsePagination(httptest.NewRequest(http.MethodGet, url, nil))
		if err != nil {
			t.Fatalf("parsePagination(%s): %v", url, err)
		}
		page, nc := paginateSlice(items, pr, idOf)
		for _, r := range page {
			seen = append(seen, r.id)
		}
		if nc == "" {
			break
		}
		cursor = nc
	}
	if len(seen) != 5 || seen[0] != "a" || seen[4] != "e" {
		t.Fatalf("walked items = %v, want [a b c d e]", seen)
	}

	// Deleted anchor item falls back to offset.
	cur := encodePageCursor("deleted-id", 2)
	pr, err := parsePagination(httptest.NewRequest(http.MethodGet, "/items?limit=2&cursor="+cur, nil))
	if err != nil {
		t.Fatal(err)
	}
	page, nc := paginateSlice(items, pr, idOf)
	if len(page) != 2 || page[0].id != "c" || page[1].id != "d" || nc == "" {
		t.Fatalf("fallback page = (%v, %q), want [c d] with next cursor", page, nc)
	}

	// Invalid limits and malformed cursors return errors.
	for _, bad := range []string{
		"/items?limit=0",
		"/items?limit=-5",
		"/items?limit=1001",
		"/items?limit=abc",
		"/items?cursor=",
		"/items?cursor=!!!not-base64!!!",
	} {
		if _, err := parsePagination(httptest.NewRequest(http.MethodGet, bad, nil)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}
