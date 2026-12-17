package provider

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// Fuzz tests. Their seeds run with go test ./...; to fuzz one of them, run
// go test -run='^$' -fuzz=FuzzSplitID ./internal/provider.

// FuzzSplitID checks the parsing of import IDs: an ID of the form "a/b" with
// two non-empty parts gives them back, and any other ID is an error.
func FuzzSplitID(f *testing.F) {
	for _, id := range []string{
		"prod/github", "prod/GITHUB_TOKEN", "claude/prod", "prod/someone@example.com",
		"prod", "/github", "prod/", "/", "", "prod/github/extra", "prod//github", "a/b/", "日本/語",
	} {
		f.Add(id)
	}
	f.Fuzz(func(t *testing.T, id string) {
		a, b, err := splitID(id, "vault/name")
		valid := strings.Count(id, "/") == 1 && !strings.HasPrefix(id, "/") && !strings.HasSuffix(id, "/")
		if err != nil {
			if valid {
				t.Fatalf("splitID(%q) refused a valid ID: %v", id, err)
			}
			if a != "" || b != "" {
				t.Fatalf("splitID(%q) returned parts with an error: %q %q", id, a, b)
			}
			return
		}
		if !valid {
			t.Fatalf("splitID(%q) accepted an invalid ID: %q %q", id, a, b)
		}
		if a+"/"+b != id {
			t.Fatalf("splitID(%q) = %q, %q, which do not make the ID again", id, a, b)
		}
	})
}

// FuzzNormalizePath checks the provider's copy of the server's normalization
// of path prefixes. On every input it never makes a path longer, is
// idempotent, and keeps whether the path is well formed (every % followed by
// two hex digits), which the validator of path_prefix requires. A path that
// is not well formed is returned as it is, as the server does, so that
// decoding around a stray % cannot make a new encoding ("%7%41" stays). On a
// well-formed path it keeps what the path decodes to, and leaves no
// percent-encoding of an unreserved character and no lower-case hex digit.
func FuzzNormalizePath(f *testing.F) {
	for _, p := range []string{
		"/v1/", "/%7euser/", "/a%2fb", "/%41%42", "/bad%zz", "/end%4", "/end%", "%",
		"/%e3%81%82/", "/%2541", "/%%41", "/repos/%7Bowner%7D/", "/a b/", "/%7%41",
		"/%6%31dmin", "%%%41%41",
	} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		n := normalizePath(p)
		if len(n) > len(p) {
			t.Fatalf("normalizePath(%q) = %q is longer", p, n)
		}
		if again := normalizePath(n); again != n {
			t.Fatalf("normalizePath is not idempotent: %q -> %q -> %q", p, n, again)
		}
		if wellFormedPath(n) != wellFormedPath(p) {
			t.Fatalf("normalizePath(%q) = %q changes whether it is well formed", p, n)
		}
		if !wellFormedPath(p) {
			if n != p {
				t.Fatalf("normalizePath(%q) = %q changes a path that is not well formed", p, n)
			}
			return
		}
		want, err := url.PathUnescape(p)
		if err != nil {
			t.Fatalf("url.PathUnescape(%q) refuses a well-formed path: %v", p, err)
		}
		got, err := url.PathUnescape(n)
		if err != nil || got != want {
			t.Fatalf("normalizePath(%q) = %q decodes to %q (%v), want %q", p, n, got, err, want)
		}
		for i := 0; i < len(n); i++ {
			if n[i] != '%' {
				continue
			}
			h, _ := hexValue(n[i+1])
			l, _ := hexValue(n[i+2])
			if isUnreserved(byte(h*16 + l)) {
				t.Fatalf("normalizePath(%q) = %q keeps an encoded unreserved character at %d", p, n, i)
			}
			if s := n[i+1 : i+3]; s != strings.ToUpper(s) {
				t.Fatalf("normalizePath(%q) = %q keeps lower-case hex at %d", p, n, i)
			}
			i += 2
		}
	})
}

// FuzzServiceState checks the conversion of a service from the API to the
// state and back: for any service that the API's JSON decodes to, the state
// gives back the same input, a second read with that state as the previous
// one changes nothing, and the ID is one that import takes.
func FuzzServiceState(f *testing.F) {
	for _, s := range []string{
		`{"id":"0190","name":"github","host":"api.github.com","port":null,"path_prefix":null,` +
			`"auth":{"type":"bearer","token":"GITHUB_TOKEN"},"substitutions":[],` +
			`"substitution_headers":[],"substitution_query_params":[],"enabled":true,` +
			`"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}`,
		`{"name":"api","host":"*.example.com","port":8443,"path_prefix":"/v1/%7Eme/",` +
			`"auth":{"type":"api_key","key":"API_KEY","header":"X-Api-Key","prefix":""},` +
			`"substitutions":[{"key":"API_KEY","placeholder":"__key__","in":["query","header"]}],` +
			`"substitution_headers":["x-api-key"],"substitution_query_params":["key"],"enabled":false}`,
		`{"name":"basic","host":"example.com","auth":{"type":"basic","username":"USER"}}`,
		`{"name":"basic","host":"example.com","auth":{"type":"basic","username":"USER","password":"PASS"}}`,
		`{"name":"hdr","host":"example.com","auth":{"type":"headers","headers":{"X-A":"{{ A }}","X-B":"b"}}}`,
		`{"name":"open","host":"example.com","auth":{"type":"none","token":"stray"}}`,
		`{"name":"odd","host":"example.com","auth":{"type":"future","token":"T"}}`,
		`{"name":"dup","host":"example.com","auth":{"type":"none"},` +
			`"substitutions":[{"key":"K","placeholder":"__k__"},{"key":"K","placeholder":"__k__","in":["body","body"]}]}`,
		`{}`,
	} {
		f.Add("prod", []byte(s))
	}
	f.Fuzz(func(t *testing.T, vault string, data []byte) {
		var s client.Service
		if json.Unmarshal(data, &s) != nil {
			return
		}
		ctx := context.Background()
		m := serviceState(vault, &s, serviceModel{})
		in, diags := serviceInput(ctx, m)
		if diags.HasError() {
			t.Fatalf("serviceInput of the state: %v", diags)
		}
		if got, want := marshal(t, in), marshal(t, expectedInput(s.ServiceInput)); got != want {
			t.Fatalf("the state does not give back the service\n got  %s\n want %s", got, want)
		}

		again := serviceState(vault, &s, m)
		in2, diags := serviceInput(ctx, again)
		if diags.HasError() {
			t.Fatalf("serviceInput of the second state: %v", diags)
		}
		if got, want := marshal(t, in2), marshal(t, in); got != want {
			t.Fatalf("a second read changes the input\n got  %s\n want %s", got, want)
		}
		if !again.Host.Equal(m.Host) || !again.PathPrefix.Equal(m.PathPrefix) || !again.ID.Equal(m.ID) {
			t.Fatalf("a second read changes the state: %v %v %v", again.Host, again.PathPrefix, again.ID)
		}

		if m.ID.ValueString() != vault+"/"+s.Name {
			t.Fatalf("id %q", m.ID.ValueString())
		}
		if vault != "" && s.Name != "" && !strings.Contains(vault+s.Name, "/") {
			v, n, err := splitID(m.ID.ValueString(), "vault/name")
			if err != nil || v != vault || n != s.Name {
				t.Fatalf("import of the id %q: %q %q %v", m.ID.ValueString(), v, n, err)
			}
		}
	})
}

// expectedInput is what the provider sends again for a service that the API
// returned: the auth fields of its type only, the places of each substitution
// sorted, and empty lists for missing ones.
func expectedInput(s client.ServiceInput) client.ServiceInput {
	a := client.Auth{Type: s.Auth.Type}
	switch a.Type {
	case "bearer":
		a.Token = s.Auth.Token
	case "basic":
		a.Username, a.Password = s.Auth.Username, s.Auth.Password
	case "api_key":
		a.Key, a.Header, a.Prefix = s.Auth.Key, s.Auth.Header, s.Auth.Prefix
	case "headers":
		a.Headers = s.Auth.Headers
	}
	s.Auth = a
	subs := []client.Substitution{}
	for _, sub := range s.Substitutions {
		in := append([]string(nil), sub.In...)
		sort.Strings(in)
		subs = append(subs, client.Substitution{Key: sub.Key, Placeholder: sub.Placeholder, In: in})
	}
	s.Substitutions = subs
	if s.SubstitutionHeaders == nil {
		s.SubstitutionHeaders = []string{}
	}
	if s.SubstitutionQueryParams == nil {
		s.SubstitutionQueryParams = []string{}
	}
	return s
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
