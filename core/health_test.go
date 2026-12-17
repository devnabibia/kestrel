package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthEndpointIsUnauthenticatedAndMinimal(t *testing.T) {
	s := NewServer("http://127.0.0.1:1")
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Body.String(); got != "{\"service\":\"kestrel-core\",\"status\":\"ok\"}\n" {
		t.Fatalf("unexpected health response: %s", got)
	}
}
