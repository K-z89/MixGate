package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestScan2PaginateList(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	page, ok := paginateList(rec, req, items)
	if !ok || len(page) != 5 {
		t.Fatalf("no params must return all items, page=%v ok=%v", page, ok)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/clients?limit=2&offset=3", nil)
	page, ok = paginateList(rec, req, items)
	if !ok || len(page) != 2 || page[0] != 4 || page[1] != 5 {
		t.Fatalf("page=%v ok=%v", page, ok)
	}
	if rec.Header().Get("X-Total-Count") != "5" {
		t.Fatalf("missing total header: %v", rec.Header())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/clients?limit=0", nil)
	if _, ok = paginateList(rec, req, items); ok || rec.Code != http.StatusBadRequest {
		t.Fatalf("limit=0 must be rejected, ok=%v code=%d", ok, rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/clients?offset=-1", nil)
	if _, ok = paginateList(rec, req, items); ok || rec.Code != http.StatusBadRequest {
		t.Fatalf("negative offset must be rejected, ok=%v code=%d", ok, rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/clients?limit=2&offset=99", nil)
	page, ok = paginateList(rec, req, items)
	if !ok || len(page) != 0 {
		t.Fatalf("offset beyond total must return empty page, page=%v ok=%v", page, ok)
	}
}
