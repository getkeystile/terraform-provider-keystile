package provider

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// tokenEndpoint is a fake OAuth token endpoint. It accepts the refresh
// tokens it knows, once each, and gives a new one each time.
type tokenEndpoint struct {
	mu       sync.Mutex
	valid    map[string]bool
	issued   int
	requests []map[string]string
}

func (e *tokenEndpoint) accept(refreshToken string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.valid[refreshToken] = true
}

func (e *tokenEndpoint) last() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.requests) == 0 {
		return nil
	}
	return e.requests[len(e.requests)-1]
}

func (e *tokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	req := map[string]string{}
	for k := range r.PostForm {
		req[k] = r.PostForm.Get(k)
	}
	e.requests = append(e.requests, req)
	w.Header().Set("Content-Type", "application/json")
	rt := req["refresh_token"]
	if req["grant_type"] != "refresh_token" || !e.valid[rt] {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	delete(e.valid, rt)
	e.issued++
	next := fmt.Sprintf("rotated-%d", e.issued)
	e.valid[next] = true
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  fmt.Sprintf("access-%d", e.issued),
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": next,
	})
}

// startTokenEndpoint serves a tokenEndpoint over HTTPS on 127.0.0.1, with
// the certificate and key in KEYSTILE_ACC_OAUTH_CERT and
// KEYSTILE_ACC_OAUTH_KEY. The keystile server must trust the certificate
// (OCAML_EXTRA_CA_CERTS) and allow 127.0.0.1 (--allow-private-upstream
// 127.0.0.1/32); without these variables the test is skipped.
func startTokenEndpoint(t *testing.T) (*tokenEndpoint, string) {
	t.Helper()
	certFile, keyFile := os.Getenv("KEYSTILE_ACC_OAUTH_CERT"), os.Getenv("KEYSTILE_ACC_OAUTH_KEY")
	if certFile == "" || keyFile == "" {
		t.Skip("KEYSTILE_ACC_OAUTH_CERT and KEYSTILE_ACC_OAUTH_KEY are not set")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	e := &tokenEndpoint{valid: map[string]bool{}}
	s := httptest.NewUnstartedServer(e)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return e, s.URL + "/token"
}

func oauthConfig(tokenURL, scopes, refreshToken string, version int) string {
	return fmt.Sprintf(`
resource "keystile_vault" "v" {
  name = "tfacc-oauth-vault"
}

resource "keystile_credential" "c" {
  vault = keystile_vault.v.name
  key   = "DRIVE_TOKEN"
  oauth {
    token_url                = %q
    client_id                = "tfacc-client"
    token_auth               = "post"
    client_secret_wo         = "tfacc-secret"
    scopes                   = %q
    refresh_token_wo         = %q
    refresh_token_wo_version = %d
  }
}
`, tokenURL, scopes, refreshToken, version)
}

const staticConfig = `
resource "keystile_vault" "v" {
  name = "tfacc-oauth-vault"
}

resource "keystile_credential" "c" {
  vault = keystile_vault.v.name
  key   = "DRIVE_TOKEN"
  value = "static"
}
`

// An OAuth credential is set with a refresh token that keystile uses at
// once; the tokens stay out of the state. Changing the block needs a new
// refresh token, and changing the kind sets the credential in place.
func TestAccCredentialOAuth(t *testing.T) {
	endpoint, tokenURL := startTokenEndpoint(t)
	endpoint.accept("first")
	endpoint.accept("second")
	serverHas := func(kind, scopes string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			c, err := accClient(t).GetCredential(context.Background(), "tfacc-oauth-vault", "DRIVE_TOKEN")
			if err != nil {
				return err
			}
			if c.Type != kind {
				return fmt.Errorf("the server has a %s credential", c.Type)
			}
			if kind == "oauth" && (c.OAuth == nil || c.OAuth.ClientID != "tfacc-client" ||
				c.OAuth.Scopes == nil || *c.OAuth.Scopes != scopes || c.OAuth.Stopped) {
				return fmt.Errorf("the server has %+v", c.OAuth)
			}
			return nil
		}
	}
	endpointGot := func(refreshToken, scope string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			r := endpoint.last()
			if r["refresh_token"] != refreshToken || r["client_secret"] != "tfacc-secret" ||
				r["client_id"] != "tfacc-client" || r["scope"] != scope {
				return fmt.Errorf("the endpoint got %v", r)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			_, err := accClient(t).GetVault(context.Background(), "tfacc-oauth-vault")
			if !client.IsNotFound(err) {
				return fmt.Errorf("the vault is still there: %v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: oauthConfig(tokenURL, "read", "first", 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_credential.c", "oauth.client_id", "tfacc-client"),
					resource.TestCheckResourceAttr("keystile_credential.c", "oauth.refresh_token_wo_version", "1"),
					resource.TestCheckNoResourceAttr("keystile_credential.c", "oauth.refresh_token_wo"),
					resource.TestCheckNoResourceAttr("keystile_credential.c", "oauth.client_secret_wo"),
					resource.TestCheckNoResourceAttr("keystile_credential.c", "value"),
					serverHas("oauth", "read"),
					endpointGot("first", "read"),
				),
			},
			{
				// The endpoint rotated "first": keystile keeps the new one, and
				// sending "first" again would stop the credential.
				Config:      oauthConfig(tokenURL, "read write", "first", 1),
				ExpectError: regexp.MustCompile(`Set a new refresh token`),
			},
			{
				Config: oauthConfig(tokenURL, "read write", "second", 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_credential.c", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					serverHas("oauth", "read write"),
					endpointGot("second", "read write"),
				),
			},
			{
				ResourceName: "keystile_credential.c", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"oauth.refresh_token_wo_version"},
			},
			{
				Config: staticConfig,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_credential.c", plancheck.ResourceActionUpdate),
					},
				},
				Check: serverHas("static", ""),
			},
		},
	})
}

// A service that uses the credential: a credential in use cannot be
// deleted, so changing its kind must not replace it.
func withService(config string) string {
	return config + `
resource "keystile_service" "s" {
  vault = keystile_vault.v.name
  name  = "drive"
  host  = "drive.example.com"
  auth = {
    type  = "bearer"
    token = keystile_credential.c.key
  }
}
`
}

// A credential that a service uses changes between a value and oauth in
// place, both ways.
func TestAccCredentialOAuthKindInUse(t *testing.T) {
	endpoint, tokenURL := startTokenEndpoint(t)
	endpoint.accept("first")
	update := resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{
			plancheck.ExpectResourceAction("keystile_credential.c", plancheck.ResourceActionUpdate),
		},
	}
	kind := func(want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			c, err := accClient(t).GetCredential(context.Background(), "tfacc-oauth-vault", "DRIVE_TOKEN")
			if err != nil {
				return err
			}
			if c.Type != want {
				return fmt.Errorf("the server has a %s credential", c.Type)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{Config: withService(staticConfig), Check: kind("static")},
			{Config: withService(oauthConfig(tokenURL, "read", "first", 1)), ConfigPlanChecks: update, Check: kind("oauth")},
			{Config: withService(staticConfig), ConfigPlanChecks: update, Check: kind("static")},
		},
	})
}

// Mistakes in the oauth block show in the plan, before the server is asked.
func TestAccCredentialOAuthInvalid(t *testing.T) {
	block := func(body string) string {
		return `
resource "keystile_credential" "c" {
  vault = "tfacc-none"
  key   = "TOKEN"
` + body + `
}
`
	}
	oauth := func(extra string) string {
		return block(`
  oauth {
    token_url                = "https://auth.example.com/token"
    client_id                = "c"
    refresh_token_wo         = "r"
    refresh_token_wo_version = 1
` + extra + `
  }`)
	}
	steps := []struct{ config, err string }{
		{oauth(`token_auth = "basic"`), `token_auth basic and post need client_secret_wo`},
		{oauth(`client_secret_wo = "s"`), `client_secret_wo needs token_auth basic or post`},
		{oauth(`token_auth = "jwt"`), `token_auth is none, basic or post`},
		{block(`
  oauth {
    token_url                = "http://auth.example.com/token"
    client_id                = "c"
    refresh_token_wo         = "r"
    refresh_token_wo_version = 1
  }`), `token_url must be an https URL`},
		{block(`
  oauth {
    token_url = "https://auth.example.com/token"
    client_id = "c"
  }`), `refresh_token_wo is required in oauth`},
		{oauth(`scopes = "read "`), `scopes must not start or end with a space`},
		{block(`
  oauth {
    token_url                = "https://auth.example.com/a b"
    client_id                = "c"
    refresh_token_wo         = "r"
    refresh_token_wo_version = 1
  }`), `without spaces, control characters`},
		{block(`
  value = "v"
  oauth {
    token_url                = "https://auth.example.com/token"
    client_id                = "c"
    refresh_token_wo         = "r"
    refresh_token_wo_version = 1
  }`), `Set exactly one of value, value_wo and oauth`},
	}
	var ts []resource.TestStep
	for _, s := range steps {
		ts = append(ts, resource.TestStep{Config: s.config, PlanOnly: true, ExpectError: regexp.MustCompile(s.err)})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps:                    ts,
	})
}
