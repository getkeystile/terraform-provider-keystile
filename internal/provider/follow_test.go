package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// fakeVaults serves vaults, agents and the services of the vault "next" by
// name and as lists, the way the Web API does. "prod" was renamed to "next",
// and "old" was deleted and a new vault made with its name.
func fakeVaults(t *testing.T) *client.Client {
	t.Helper()
	vaults := []map[string]string{{"id": "v1", "name": "next"}, {"id": "v3", "name": "old"}}
	agents := []map[string]string{{"id": "a1", "name": "bot2"}}
	services := []map[string]string{{"id": "s1", "name": "github2"}}
	byName := func(items []map[string]string, name string) map[string]string {
		for _, i := range items {
			if i["name"] == name {
				return i
			}
		}
		return nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		var out any
		switch {
		case p == "/api/v1/vaults":
			out = map[string]any{"items": vaults}
		case p == "/api/v1/agents":
			out = map[string]any{"items": agents}
		case p == "/api/v1/vaults/next/services":
			out = map[string]any{"items": services}
		case p == "/api/v1/vaults/broken":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case strings.HasPrefix(p, "/api/v1/vaults/next/services/"):
			out = byName(services, strings.TrimPrefix(p, "/api/v1/vaults/next/services/"))
		case strings.HasPrefix(p, "/api/v1/vaults/"):
			out = byName(vaults, strings.TrimPrefix(p, "/api/v1/vaults/"))
		case strings.HasPrefix(p, "/api/v1/agents/"):
			out = byName(agents, strings.TrimPrefix(p, "/api/v1/agents/"))
		}
		if m, ok := out.(map[string]string); out == nil || (ok && m == nil) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, "ks_api_test", "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFindVault(t *testing.T) {
	c := fakeVaults(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name, id, want string
	}{
		{"next", "v1", "next"}, // the same name and ID
		{"next", "", "next"},   // a state without the ID, as after an import
		{"prod", "v1", "next"}, // renamed outside Terraform
		{"old", "v2", ""},      // deleted, and another vault has its name
		{"gone", "v2", ""},     // deleted
		{"gone", "", ""},
		{"", "v1", "next"},
	} {
		v, err := findVault(ctx, c, tc.name, tc.id)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.name, tc.id, err)
		}
		got := ""
		if v != nil {
			got = v.Name
		}
		if got != tc.want {
			t.Errorf("%s %s: found %q, want %q", tc.name, tc.id, got, tc.want)
		}
	}
	if _, err := findVault(ctx, c, "broken", "v1"); err == nil {
		t.Error("an error of the server is not returned")
	}
}

func TestFindAgentAndService(t *testing.T) {
	c := fakeVaults(t)
	ctx := context.Background()
	if a, err := findAgent(ctx, c, "bot", "a1"); err != nil || a == nil || a.Name != "bot2" {
		t.Errorf("a renamed agent: %+v %v", a, err)
	}
	if a, err := findAgent(ctx, c, "bot", "a2"); err != nil || a != nil {
		t.Errorf("a deleted agent: %+v %v", a, err)
	}
	if s, err := findService(ctx, c, "next", "github", "s1"); err != nil || s == nil || s.Name != "github2" {
		t.Errorf("a renamed service: %+v %v", s, err)
	}
	if s, err := findService(ctx, c, "next", "github", "s2"); err != nil || s != nil {
		t.Errorf("a deleted service: %+v %v", s, err)
	}
}
