package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// The acceptance tests run with TF_ACC=1 against a running keystile server,
// given by KEYSTILE_ENDPOINT and KEYSTILE_TOKEN. They create and delete
// objects whose names start with "tfacc-".

var providerFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"keystile": providerserver.NewProtocol6WithError(New("test")()),
}

func accClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.New(os.Getenv("KEYSTILE_ENDPOINT"), os.Getenv("KEYSTILE_TOKEN"), "acceptance-test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func preCheck(t *testing.T) {
	t.Helper()
	for _, v := range []string{"KEYSTILE_ENDPOINT", "KEYSTILE_TOKEN"} {
		if os.Getenv(v) == "" {
			t.Fatalf("%s must be set for the acceptance tests", v)
		}
	}
}

func config(vaultPolicy, serviceName, auth string) string {
	return fmt.Sprintf(`
resource "keystile_vault" "v" {
  name                  = "tfacc-vault"
  unmatched_host_policy = %q
}

resource "keystile_credential" "token" {
  vault = keystile_vault.v.name
  key   = "GITHUB_TOKEN"
  value = "ghp_acceptance"
}

resource "keystile_credential" "wo" {
  vault            = keystile_vault.v.name
  key              = "WRITE_ONLY"
  value_wo         = "never in the state"
  value_wo_version = 1
}

resource "keystile_service" "s" {
  vault       = keystile_vault.v.name
  name        = %q
  host        = "API.GitHub.com"
  path_prefix = "/repos/"
  auth        = %s
  substitutions = [{
    key         = keystile_credential.wo.key
    placeholder = "__wo__"
    in          = ["query", "header"]
  }]
  substitution_headers      = ["X-Wo"]
  substitution_query_params = ["wo"]
}

resource "keystile_agent" "a" {
  name        = "tfacc-agent"
  description = "acceptance test"
}

resource "keystile_agent_vault_access" "x" {
  agent = keystile_agent.a.name
  vault = keystile_vault.v.name
}

data "keystile_vault" "v" {
  name       = keystile_vault.v.name
  depends_on = [keystile_vault.v]
}

data "keystile_ca_certificate" "ca" {}
`, vaultPolicy, serviceName, auth)
}

const bearer = `{
    type  = "bearer"
    token = keystile_credential.token.key
  }`

const apiKey = `{
    type   = "api_key"
    key    = keystile_credential.token.key
    header = "X-Api-Key"
  }`

func TestAccKeystile(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			_, err := accClient(t).GetVault(context.Background(), "tfacc-vault")
			if !client.IsNotFound(err) {
				return fmt.Errorf("the vault is still there: %v", err)
			}
			_, err = accClient(t).GetAgent(context.Background(), "tfacc-agent")
			if !client.IsNotFound(err) {
				return fmt.Errorf("the agent is still there: %v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("deny", "github", bearer),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("keystile_vault.v", "id"),
					resource.TestCheckResourceAttr("keystile_credential.token", "id", "tfacc-vault/GITHUB_TOKEN"),
					resource.TestCheckNoResourceAttr("keystile_credential.wo", "value_wo"),
					resource.TestCheckResourceAttr("keystile_service.s", "host", "API.GitHub.com"),
					resource.TestCheckResourceAttr("keystile_service.s", "enabled", "true"),
					resource.TestCheckResourceAttr("keystile_service.s", "auth.type", "bearer"),
					resource.TestCheckResourceAttr("keystile_service.s", "substitutions.0.in.#", "2"),
					resource.TestCheckResourceAttr("keystile_service.s", "substitution_headers.0", "X-Wo"),
					resource.TestCheckResourceAttr("keystile_service.s", "substitution_query_params.0", "wo"),
					resource.TestCheckResourceAttr("keystile_agent_vault_access.x", "id", "tfacc-agent/tfacc-vault"),
					resource.TestCheckResourceAttrPair("data.keystile_vault.v", "id", "keystile_vault.v", "id"),
					resource.TestCheckResourceAttr("keystile_vault.v", "proposals_enabled", "true"),
					resource.TestCheckResourceAttr("data.keystile_vault.v", "proposals_enabled", "true"),
					resource.TestMatchResourceAttr("data.keystile_ca_certificate.ca", "pem",
						regexp.MustCompile(`^-----BEGIN CERTIFICATE-----`)),
					func(_ *terraform.State) error {
						s, err := accClient(t).GetService(context.Background(), "tfacc-vault", "github")
						if err != nil {
							return err
						}
						if s.Host != "api.github.com" || s.Auth.Token != "GITHUB_TOKEN" {
							return fmt.Errorf("the server has %+v", s)
						}
						return nil
					},
				),
			},
			{ResourceName: "keystile_vault.v", ImportState: true, ImportStateId: "tfacc-vault", ImportStateVerify: true, ImportStateVerifyIdentifierAttribute: "name"},
			{ResourceName: "keystile_agent.a", ImportState: true, ImportStateId: "tfacc-agent", ImportStateVerify: true, ImportStateVerifyIdentifierAttribute: "name"},
			{ResourceName: "keystile_agent_vault_access.x", ImportState: true, ImportStateVerify: true},
			{
				ResourceName: "keystile_service.s", ImportState: true, ImportStateVerify: true,
				// The server lowers the host's case; the configuration's spelling
				// is kept only when there is one.
				ImportStateVerifyIgnore: []string{"host"},
			},
			{
				ResourceName: "keystile_credential.token", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"value"},
			},
			{
				// A rename and another auth type, in place.
				Config: config("passthrough", "github-api", apiKey),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_vault.v", "unmatched_host_policy", "passthrough"),
					resource.TestCheckResourceAttr("keystile_service.s", "id", "tfacc-vault/github-api"),
					resource.TestCheckResourceAttr("keystile_service.s", "auth.header", "X-Api-Key"),
					resource.TestCheckResourceAttr("keystile_service.s", "auth.prefix", ""),
					resource.TestCheckNoResourceAttr("keystile_service.s", "auth.token"),
				),
			},
			{
				// A value set outside Terraform is set again.
				PreConfig: func() {
					if err := accClient(t).SetCredential(context.Background(), "tfacc-vault", "GITHUB_TOKEN", "changed"); err != nil {
						t.Fatal(err)
					}
				},
				Config:             config("passthrough", "github-api", apiKey),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: config("passthrough", "github-api", apiKey),
			},
		},
	})
}

// accAPI calls the Web API directly, for what the provider does not manage.
func accAPI(t *testing.T, method, path string, body, out any) {
	t.Helper()
	accAPIAs(t, "Bearer "+os.Getenv("KEYSTILE_TOKEN"), method, path, body, out)
}

// accAPIAs calls the Web API with the given Authorization header.
func accAPIAs(t *testing.T, auth, method, path string, body, out any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, os.Getenv("KEYSTILE_ENDPOINT")+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
}

// runTokens lists the IDs of the agent's run tokens.
func runTokens(t *testing.T, agent string) []string {
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	accAPI(t, http.MethodGet, "/api/v1/run-tokens?agent="+agent, nil, &page)
	var ids []string
	for _, r := range page.Items {
		ids = append(ids, r.ID)
	}
	return ids
}

func moveConfig(agent, vault, accessAgent string) string {
	return fmt.Sprintf(`
resource "keystile_vault" "v" {
  name = %q
}

resource "keystile_agent" "a" {
  name = %q
}

resource "keystile_agent" "other" {
  name = "tfacc-move-other"
}

resource "keystile_agent_vault_access" "x" {
  agent = keystile_agent.%s.name
  vault = keystile_vault.v.name
}
`, vault, agent, accessAgent)
}

// Renaming the agent or the vault keeps the access, and with it the run
// tokens, which removing the access revokes. Moving the access to another
// agent takes it away from the first one.
func TestAccAgentVaultAccessRename(t *testing.T) {
	var runToken string
	hasAccess := func(agent, vault string, want bool) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			vs, err := accClient(t).AgentVaults(context.Background(), agent)
			if err != nil {
				return err
			}
			has := false
			for _, v := range vs {
				has = has || v.Name == vault
			}
			if has != want {
				return fmt.Errorf("%s has access to %s: %v", agent, vault, has)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			for _, a := range []string{"tfacc-move-agent", "tfacc-move-agent2", "tfacc-move-other"} {
				if _, err := accClient(t).GetAgent(context.Background(), a); !client.IsNotFound(err) {
					return fmt.Errorf("the agent %s is still there: %v", a, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: moveConfig("tfacc-move-agent", "tfacc-move-vault", "a"),
				Check: func(_ *terraform.State) error {
					var r struct {
						ID string `json:"id"`
					}
					accAPI(t, http.MethodPost, "/api/v1/run-tokens", map[string]string{
						"name": "laptop", "agent": "tfacc-move-agent", "vault": "tfacc-move-vault",
					}, &r)
					runToken = r.ID
					return nil
				},
			},
			{
				Config: moveConfig("tfacc-move-agent2", "tfacc-move-vault2", "a"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_agent_vault_access.x", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_agent_vault_access.x", "id", "tfacc-move-agent2/tfacc-move-vault2"),
					hasAccess("tfacc-move-agent2", "tfacc-move-vault2", true),
					func(_ *terraform.State) error {
						if ids := runTokens(t, "tfacc-move-agent2"); len(ids) != 1 || ids[0] != runToken {
							return fmt.Errorf("the run token %s is gone: %v", runToken, ids)
						}
						return nil
					},
				),
			},
			{
				Config: moveConfig("tfacc-move-agent2", "tfacc-move-vault2", "other"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_agent_vault_access.x", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_agent_vault_access.x", "id", "tfacc-move-other/tfacc-move-vault2"),
					hasAccess("tfacc-move-other", "tfacc-move-vault2", true),
					hasAccess("tfacc-move-agent2", "tfacc-move-vault2", false),
					func(_ *terraform.State) error {
						if ids := runTokens(t, "tfacc-move-agent2"); len(ids) != 0 {
							return fmt.Errorf("the run tokens of the old pair are left: %v", ids)
						}
						return nil
					},
				),
			},
			{ResourceName: "keystile_agent_vault_access.x", ImportState: true, ImportStateVerify: true},
		},
	})
}

func memberConfig(vault, role string) string {
	return fmt.Sprintf(`
resource "keystile_vault" "v" {
  name = %q
}

data "keystile_user" "u" {
  email = "tfacc-member@example.com"
}

resource "keystile_vault_member" "m" {
  vault = keystile_vault.v.name
  user  = data.keystile_user.u.email
  role  = %q
}
`, vault, role)
}

// A member's role changes in place, and renaming the vault keeps the member,
// and with it the run tokens that the user made there.
func TestAccVaultMember(t *testing.T) {
	const email = "tfacc-member@example.com"
	var user struct {
		ID string `json:"id"`
	}
	role := func(vault, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			m, err := accClient(t).GetMember(context.Background(), vault, email)
			if err != nil {
				return err
			}
			if m.Role != want {
				return fmt.Errorf("the role on %s is %s, not %s", vault, m.Role, want)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			preCheck(t)
			accAPI(t, http.MethodPost, "/api/v1/users", map[string]string{
				"email": email, "password": "acceptance password 1",
			}, &user)
			t.Cleanup(func() { accAPI(t, http.MethodDelete, "/api/v1/users/"+user.ID, nil, nil) })
		},
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			_, err := accClient(t).GetVault(context.Background(), "tfacc-member-vault2")
			if !client.IsNotFound(err) {
				return fmt.Errorf("the vault is still there: %v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: memberConfig("tfacc-member-vault", "proxy"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_vault_member.m", "id", "tfacc-member-vault/"+email),
					resource.TestCheckResourceAttr("data.keystile_user.u", "instance_role", "no-access"),
					resource.TestCheckResourceAttrSet("data.keystile_user.u", "id"),
					role("tfacc-member-vault", "proxy"),
				),
			},
			{
				Config: memberConfig("tfacc-member-vault2", "member"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_vault_member.m", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_vault_member.m", "id", "tfacc-member-vault2/"+email),
					role("tfacc-member-vault2", "member"),
				),
			},
			{ResourceName: "keystile_vault_member.m", ImportState: true, ImportStateVerify: true},
		},
	})
}

// Moving a member fails, and leaves the user where it was, when the caller
// may not add it to the new vault or may not remove it from the old one.
func TestAccVaultMemberMoveRefused(t *testing.T) {
	const (
		email    = "tfacc-moved@example.com"
		mover    = "tfacc-mover@example.com"
		password = "acceptance password 1"
		from     = "tfacc-move-from"
		to       = "tfacc-move-to"
	)
	var token string
	config := func(vault string) string {
		return fmt.Sprintf(`
provider "keystile" {
  token = %q
}

resource "keystile_vault_member" "m" {
  vault = %q
  user  = %q
  role  = "proxy"
}
`, token, vault, email)
	}
	role := func(vault, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			m, err := accClient(t).GetMember(context.Background(), vault, email)
			if err != nil {
				return err
			}
			if m.Role != want {
				return fmt.Errorf("the role on %s is %s, not %s", vault, m.Role, want)
			}
			return nil
		}
	}
	// The configurations hold the mover's token, so it is made before them.
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC is not set")
	}
	preCheck(t)
	for _, e := range []string{email, mover} {
		var u struct {
			ID string `json:"id"`
		}
		accAPI(t, http.MethodPost, "/api/v1/users", map[string]string{
			"email": e, "password": password, "instance_role": "member",
		}, &u)
		t.Cleanup(func() { accAPI(t, http.MethodDelete, "/api/v1/users/"+u.ID, nil, nil) })
	}
	for _, v := range []string{from, to} {
		accAPI(t, http.MethodPost, "/api/v1/vaults", map[string]string{"name": v}, nil)
		t.Cleanup(func() { accAPI(t, http.MethodDelete, "/api/v1/vaults/"+v, nil, nil) })
	}
	// setRole gives the mover a role on a vault.
	setRole := func(vault, role string) {
		accAPI(t, http.MethodPut, "/api/v1/vaults/"+vault+"/members/"+mover,
			map[string]string{"role": role}, nil)
	}
	setRole(from, "admin")
	setRole(to, "proxy")
	var k struct {
		Token string `json:"token"`
	}
	basic := base64.StdEncoding.EncodeToString([]byte(mover + ":" + password))
	accAPIAs(t, "Basic "+basic, http.MethodPost, "/api/v1/tokens",
		map[string]string{"name": "tfacc-mover"}, &k)
	token = k.Token
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config(from),
				Check:  role(from, "proxy"),
			},
			{
				Config:      config(to),
				ExpectError: regexp.MustCompile(`Cannot set the member`),
			},
			{
				// The state still has the old vault, and so does keystile.
				Config: config(from),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: role(from, "proxy"),
			},
			{
				// Now the mover may add to the new vault but not leave the
				// old one: the new vault is put back as it was.
				PreConfig: func() {
					setRole(to, "admin")
					setRole(from, "proxy")
				},
				Config:      config(to),
				ExpectError: regexp.MustCompile(`Cannot remove the user from the old vault`),
			},
			{
				PreConfig: func() { setRole(from, "admin") },
				Config:    config(from),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					role(from, "proxy"),
					func(_ *terraform.State) error {
						_, err := accClient(t).GetMember(context.Background(), to, email)
						if !client.IsNotFound(err) {
							return fmt.Errorf("the user is still in %s: %v", to, err)
						}
						return nil
					},
				),
			},
		},
	})
}

// A substitution that replaces in headers, as it does when in is left out,
// while substitution_headers names none, fails at apply with the reason.
func TestAccServiceUnnamedHeaders(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "keystile_vault" "v" {
  name = "tfacc-unnamed"
}

resource "keystile_credential" "k" {
  vault = keystile_vault.v.name
  key   = "API_KEY"
  value = "acceptance"
}

resource "keystile_service" "s" {
  vault = keystile_vault.v.name
  name  = "tfacc-unnamed"
  host  = "api.example.com"
  auth  = { type = "none" }
  substitutions = [{
    key         = keystile_credential.k.key
    placeholder = "__api_key__"
  }]
}
`,
				ExpectError: regexp.MustCompile(`the substitution API_KEY replaces in headers: name them in\s+substitution_headers`),
			},
		},
	})
}

// A vault that Terraform manages, with proposals turned off and on again.
func TestAccVaultProposals(t *testing.T) {
	const name = "tfacc-proposals"
	cfg := func(enabled string) string {
		attr := ""
		if enabled != "" {
			attr = "proposals_enabled = " + enabled
		}
		return fmt.Sprintf(`
resource "keystile_vault" "p" {
  name = %q
  %s
}
`, name, attr)
	}
	server := func(want bool) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			v, err := accClient(t).GetVault(context.Background(), name)
			if err != nil {
				return err
			}
			if v.ProposalsEnabled != want {
				return fmt.Errorf("proposals_enabled is %v on the server", v.ProposalsEnabled)
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_vault.p", "proposals_enabled", "false"),
					server(false),
				),
			},
			{
				// Left out, it is the server's default.
				Config: cfg(""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_vault.p", "proposals_enabled", "true"),
					server(true),
				),
			},
			{
				ResourceName: "keystile_vault.p", ImportState: true, ImportStateId: name,
				ImportStateVerify: true, ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				// Turned off outside Terraform, the plan turns it on again.
				PreConfig: func() {
					off := false
					if _, err := accClient(t).UpdateVault(context.Background(), name, client.VaultInput{ProposalsEnabled: &off}); err != nil {
						t.Fatal(err)
					}
				},
				Config:             cfg(""),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}
