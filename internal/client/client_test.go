package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPagingAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ks_api_test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"a token is required"}`))
			return
		}
		switch r.URL.Path {
		case "/api/v1/vaults/prod/credentials":
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("cursor") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items":       []map[string]string{{"key": "A", "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z"}},
					"next_cursor": "QQ",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items":       []map[string]string{{"key": "B", "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-02T00:00:00Z"}},
				"next_cursor": nil,
			})
		case "/api/v1/vaults/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","message":"vault missing not found"}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	c, err := New(srv.URL+"/", "ks_api_test", "test")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := c.GetCredential(ctx, "prod", "B")
	if err != nil {
		t.Fatal(err)
	}
	if cred.UpdatedAt.Day() != 2 {
		t.Errorf("the second page: %+v", cred)
	}
	if _, err := c.GetCredential(ctx, "prod", "C"); !IsNotFound(err) {
		t.Errorf("a missing credential: %v", err)
	}
	_, err = c.GetVault(ctx, "missing")
	if !IsNotFound(err) || err.Error() != "keystile API: vault missing not found (HTTP 404)" {
		t.Errorf("a missing vault: %v", err)
	}

	bad, _ := New(srv.URL, "ks_api_wrong", "test")
	if _, err := bad.GetVault(ctx, "prod"); err == nil || IsNotFound(err) {
		t.Errorf("a wrong token: %v", err)
	}

	if _, err := New("ftp://example.com", "t", ""); err == nil {
		t.Error("an ftp endpoint")
	}
}
