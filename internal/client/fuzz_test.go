package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// respond is a transport that answers every request with one response.
type respond struct {
	status int
	body   []byte
}

func (r respond) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: r.status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(r.body)),
		Request:    req,
	}, nil
}

// FuzzResponse checks how the client reads a response of the API, whatever
// its status and body: an error status is always an *Error with that status,
// and a success either decodes as encoding/json does or is an error, never a
// silent zero value.
func FuzzResponse(f *testing.F) {
	for _, s := range []struct {
		status int
		body   string
	}{
		{200, `{"id":"0190","name":"prod","unmatched_host_policy":"deny","proposals_enabled":true,` +
			`"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}`},
		{200, ``},
		{200, `{"name":"prod","created_at":"yesterday"}`},
		{200, `[1,2,3]`},
		{200, `{"name":`},
		{201, `null`},
		{204, ``},
		{404, `{"error":"not_found","message":"vault missing not found"}`},
		{401, `{"error":"unauthorized","message":"a token is required"}`},
		{409, `{"error":"conflict"}`},
		{422, `{"error":["not","a","string"]}`},
		{500, `<html>Internal Server Error</html>`},
		{502, ``},
		{304, ``},
	} {
		f.Add(s.status, []byte(s.body))
	}
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		if status < 200 || status > 599 {
			return
		}
		c, err := New("http://keystile.test", "ks_api_test", "fuzz")
		if err != nil {
			t.Fatal(err)
		}
		c.httpClient = &http.Client{Transport: respond{status: status, body: body}}
		v, err := c.GetVault(context.Background(), "prod")

		if status >= 300 {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("status %d gave %T %v, want *Error", status, err, err)
			}
			if e.Status != status {
				t.Fatalf("status %d gave an *Error with status %d", status, e.Status)
			}
			if IsNotFound(err) != (status == http.StatusNotFound) {
				t.Fatalf("status %d: IsNotFound is %v", status, IsNotFound(err))
			}
			if !strings.Contains(e.Error(), "HTTP ") {
				t.Fatalf("status %d: the message %q has no status", status, e.Error())
			}
			return
		}

		if len(body) == 0 {
			if err != nil {
				t.Fatalf("an empty body: %v", err)
			}
			return
		}
		var want Vault
		if wantErr := json.Unmarshal(body, &want); wantErr != nil {
			if err == nil {
				t.Fatalf("a body that does not decode (%v) gave no error: %+v", wantErr, v)
			}
			if IsNotFound(err) {
				t.Fatalf("a body that does not decode is taken for a 404: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("a body that decodes gave an error: %v", err)
		}
		if *v != want {
			t.Fatalf("got %+v, want %+v", *v, want)
		}
	})
}
