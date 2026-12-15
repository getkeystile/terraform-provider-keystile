package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// renameOutside renames a vault, an agent and a service of the vault with the
// Web API, as a person would in the Web UI. An empty name is left as it is.
func renameOutside(t *testing.T, vault, newVault, agent, newAgent, service, newService string) {
	t.Helper()
	c, ctx := accClient(t), context.Background()
	if service != "" {
		s, err := c.GetService(ctx, vault, service)
		if err != nil {
			t.Fatal(err)
		}
		in := s.ServiceInput
		in.Name = newService
		if _, err := c.ReplaceService(ctx, vault, service, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.UpdateVault(ctx, vault, client.VaultInput{Name: newVault}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateAgent(ctx, agent, client.AgentInput{Name: newAgent}); err != nil {
		t.Fatal(err)
	}
}

// accUser makes a user for a test, and deletes it after.
func accUser(t *testing.T, email string) {
	t.Helper()
	var u struct {
		ID string `json:"id"`
	}
	accAPI(t, http.MethodPost, "/api/v1/users", map[string]string{
		"email": email, "password": "acceptance password 1",
	}, &u)
	t.Cleanup(func() { accAPI(t, http.MethodDelete, "/api/v1/users/"+u.ID, nil, nil) })
}

// runTokenKept checks that the agent still has the run token, which taking
// its access away would revoke.
func runTokenKept(t *testing.T, agent string, id *string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		if ids := runTokens(t, agent); len(ids) != 1 || ids[0] != *id {
			return fmt.Errorf("the run token %s of %s is gone: %v", *id, agent, ids)
		}
		return nil
	}
}

func makeRunToken(t *testing.T, agent, vault string, id *string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		var r struct {
			ID string `json:"id"`
		}
		accAPI(t, http.MethodPost, "/api/v1/run-tokens", map[string]string{
			"name": "laptop", "agent": agent, "vault": vault,
		}, &r)
		*id = r.ID
		return nil
	}
}

// A vault, an agent and a service renamed in the Web UI are found again by
// their IDs: the plan for the new names is empty, and destroying takes the
// access, the member, the credential and the service away under the names they
// have then.
func TestAccRenamedOutside(t *testing.T) {
	const email = "tfacc-renamed@example.com"
	cfg := func(vault, agent, service string) string {
		return fmt.Sprintf(`
resource "keystile_credential" "c" {
  vault = %[1]q
  key   = "RENAMED_TOKEN"
  value = "acceptance"
}

resource "keystile_service" "s" {
  vault = %[1]q
  name  = %[3]q
  host  = "api.example.com"
  auth  = { type = "bearer", token = keystile_credential.c.key }
}

resource "keystile_agent_vault_access" "x" {
  agent = %[2]q
  vault = %[1]q
}

data "keystile_user" "u" {
  email = %[4]q
}

resource "keystile_vault_member" "m" {
  vault = %[1]q
  user  = data.keystile_user.u.email
  role  = "proxy"
}
`, vault, agent, service, email)
	}
	var runToken string
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC is not set")
	}
	preCheck(t)
	accUser(t, email)
	c, ctx := accClient(t), context.Background()
	if _, err := c.CreateVault(ctx, client.VaultInput{Name: "tfacc-renamed-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateAgent(ctx, client.AgentInput{Name: "tfacc-renamed-1"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, n := range []string{"tfacc-renamed-1", "tfacc-renamed-2", "tfacc-renamed-3"} {
			_ = c.DeleteVault(ctx, n)
			_ = c.DeleteAgent(ctx, n)
		}
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			const name = "tfacc-renamed-3"
			if vs, err := c.AgentVaults(ctx, name); err != nil || len(vs) != 0 {
				return fmt.Errorf("the access is left: %v %v", vs, err)
			}
			if ids := runTokens(t, name); len(ids) != 0 {
				return fmt.Errorf("the run tokens are left: %v", ids)
			}
			if _, err := c.GetMember(ctx, name, email); !client.IsNotFound(err) {
				return fmt.Errorf("the member is left: %v", err)
			}
			if _, err := c.GetCredential(ctx, name, "RENAMED_TOKEN"); !client.IsNotFound(err) {
				return fmt.Errorf("the credential is left: %v", err)
			}
			if _, err := c.GetService(ctx, name, "tfacc-renamed-svc-3"); !client.IsNotFound(err) {
				return fmt.Errorf("the service is left: %v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg("tfacc-renamed-1", "tfacc-renamed-1", "tfacc-renamed-svc-1"),
				Check:  makeRunToken(t, "tfacc-renamed-1", "tfacc-renamed-1", &runToken),
			},
			{
				// Renamed outside, then in the configuration: nothing to do.
				PreConfig: func() {
					renameOutside(t, "tfacc-renamed-1", "tfacc-renamed-2", "tfacc-renamed-1", "tfacc-renamed-2",
						"tfacc-renamed-svc-1", "tfacc-renamed-svc-2")
				},
				Config: cfg("tfacc-renamed-2", "tfacc-renamed-2", "tfacc-renamed-svc-2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_agent_vault_access.x", "id", "tfacc-renamed-2/tfacc-renamed-2"),
					resource.TestCheckResourceAttr("keystile_vault_member.m", "id", "tfacc-renamed-2/"+email),
					resource.TestCheckResourceAttr("keystile_credential.c", "id", "tfacc-renamed-2/RENAMED_TOKEN"),
					resource.TestCheckResourceAttr("keystile_service.s", "id", "tfacc-renamed-2/tfacc-renamed-svc-2"),
					runTokenKept(t, "tfacc-renamed-2", &runToken),
				),
			},
			{
				// Renamed outside again, and applied with the old names, which
				// name nothing now: the plan updates in place, and the apply
				// fails before deleting anything.
				PreConfig: func() {
					renameOutside(t, "tfacc-renamed-2", "tfacc-renamed-3", "tfacc-renamed-2", "tfacc-renamed-3",
						"tfacc-renamed-svc-2", "tfacc-renamed-svc-3")
				},
				Config: cfg("tfacc-renamed-2", "tfacc-renamed-2", "tfacc-renamed-svc-2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_credential.c", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_service.s", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_agent_vault_access.x", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_vault_member.m", plancheck.ResourceActionUpdate),
					},
				},
				ExpectError: regexp.MustCompile(`Cannot set the credential|Cannot give the agent access|Cannot add the member`),
			},
			{
				// Nothing was deleted. Destroying comes next.
				PreConfig: func() {
					const name = "tfacc-renamed-3"
					if vs, err := c.AgentVaults(ctx, name); err != nil || len(vs) != 1 {
						t.Fatalf("the access is gone: %v %v", vs, err)
					}
					if _, err := c.GetMember(ctx, name, email); err != nil {
						t.Fatalf("the member is gone: %v", err)
					}
					if _, err := c.GetCredential(ctx, name, "RENAMED_TOKEN"); err != nil {
						t.Fatalf("the credential is gone: %v", err)
					}
					if _, err := c.GetService(ctx, name, "tfacc-renamed-svc-3"); err != nil {
						t.Fatalf("the service is gone: %v", err)
					}
				},
				Config:             cfg("tfacc-renamed-2", "tfacc-renamed-2", "tfacc-renamed-svc-2"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// A vault and an agent that Terraform manages, renamed in the Web UI, are
// renamed back by the next apply, and everything that names them is updated
// in place: the access keeps the run token, and the service its ID. Renamed
// again, they are destroyed under their new names.
func TestAccRenamedOutsideManaged(t *testing.T) {
	const email = "tfacc-renamed-managed@example.com"
	const cfg = `
resource "keystile_vault" "v" {
  name = "tfacc-managed"
}

resource "keystile_agent" "a" {
  name = "tfacc-managed"
}

resource "keystile_credential" "c" {
  vault = keystile_vault.v.name
  key   = "MANAGED_TOKEN"
  value = "acceptance"
}

resource "keystile_service" "s" {
  vault = keystile_vault.v.name
  name  = "tfacc-managed"
  host  = "api.example.com"
  auth  = { type = "bearer", token = keystile_credential.c.key }
}

resource "keystile_agent_vault_access" "x" {
  agent = keystile_agent.a.name
  vault = keystile_vault.v.name
}

data "keystile_user" "u" {
  email = "tfacc-renamed-managed@example.com"
}

resource "keystile_vault_member" "m" {
  vault = keystile_vault.v.name
  user  = data.keystile_user.u.email
  role  = "proxy"
}
`
	var runToken, serviceID string
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			preCheck(t)
			accUser(t, email)
		},
		ProtoV6ProviderFactories: providerFactories,
		CheckDestroy: func(_ *terraform.State) error {
			for _, n := range []string{"tfacc-managed", "tfacc-managed-2", "tfacc-managed-3"} {
				if _, err := accClient(t).GetVault(context.Background(), n); !client.IsNotFound(err) {
					return fmt.Errorf("the vault %s is left: %v", n, err)
				}
				if _, err := accClient(t).GetAgent(context.Background(), n); !client.IsNotFound(err) {
					return fmt.Errorf("the agent %s is left: %v", n, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					makeRunToken(t, "tfacc-managed", "tfacc-managed", &runToken),
					func(_ *terraform.State) error {
						s, err := accClient(t).GetService(context.Background(), "tfacc-managed", "tfacc-managed")
						if err == nil {
							serviceID = s.ID
						}
						return err
					},
				),
			},
			{
				PreConfig: func() {
					renameOutside(t, "tfacc-managed", "tfacc-managed-2", "tfacc-managed", "tfacc-managed-2", "", "")
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_vault.v", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_agent.a", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_agent_vault_access.x", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_vault_member.m", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_credential.c", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_service.s", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keystile_agent_vault_access.x", "id", "tfacc-managed/tfacc-managed"),
					resource.TestCheckResourceAttr("keystile_vault_member.m", "id", "tfacc-managed/"+email),
					resource.TestCheckResourceAttr("keystile_service.s", "id", "tfacc-managed/tfacc-managed"),
					runTokenKept(t, "tfacc-managed", &runToken),
					func(_ *terraform.State) error {
						s, err := accClient(t).GetService(context.Background(), "tfacc-managed", "tfacc-managed")
						if err != nil || s.ID != serviceID {
							return fmt.Errorf("the service was made again: %v %v", s, err)
						}
						return nil
					},
				),
			},
			{
				// The destroy after the last step does not refresh, so the
				// vault and the agent are deleted by their IDs.
				PreConfig: func() {
					renameOutside(t, "tfacc-managed", "tfacc-managed-3", "tfacc-managed", "tfacc-managed-3", "", "")
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// Moving a credential and a service to another vault, one that exists or one
// made in the same apply, updates them in place: they are made in the new
// vault and deleted from the old one.
func TestAccMoveToAnotherVault(t *testing.T) {
	cfg := func(vault string) string {
		return fmt.Sprintf(`
resource "keystile_vault" "a" {
  name = "tfacc-move-a"
}

resource "keystile_vault" "b" {
  name = "tfacc-move-b"
}

resource "keystile_vault" "c" {
  count = %[1]q == "tfacc-move-c" ? 1 : 0
  name  = "tfacc-move-c"
}

resource "keystile_credential" "k" {
  vault      = %[1]q
  key        = "MOVED"
  value      = "acceptance"
  depends_on = [keystile_vault.a, keystile_vault.b, keystile_vault.c]
}

resource "keystile_service" "s" {
  vault      = %[1]q
  name       = "tfacc-moved"
  host       = "api.example.com"
  auth       = { type = "none" }
  depends_on = [keystile_vault.a, keystile_vault.b, keystile_vault.c]
}
`, vault)
	}
	only := func(vault string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			c, ctx := accClient(t), context.Background()
			for _, v := range []string{"tfacc-move-a", "tfacc-move-b", "tfacc-move-c"} {
				_, errC := c.GetCredential(ctx, v, "MOVED")
				_, errS := c.GetService(ctx, v, "tfacc-moved")
				if want := v == vault; (errC == nil) != want || (errS == nil) != want {
					return fmt.Errorf("in %s: credential %v, service %v", v, errC, errS)
				}
			}
			return nil
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{Config: cfg("tfacc-move-a"), Check: only("tfacc-move-a")},
			{
				Config: cfg("tfacc-move-b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_credential.k", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_service.s", plancheck.ResourceActionUpdate),
					},
				},
				Check: only("tfacc-move-b"),
			},
			{
				Config: cfg("tfacc-move-c"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("keystile_credential.k", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("keystile_service.s", plancheck.ResourceActionUpdate),
					},
				},
				Check: only("tfacc-move-c"),
			},
		},
	})
}

// Moving a credential that a service of the old vault uses fails, and leaves
// it where it was, not in the new vault too.
func TestAccMoveCredentialInUse(t *testing.T) {
	cfg := func(vault string) string {
		return fmt.Sprintf(`
resource "keystile_vault" "a" {
  name = "tfacc-inuse-a"
}

resource "keystile_vault" "b" {
  name = "tfacc-inuse-b"
}

resource "keystile_credential" "k" {
  vault      = %q
  key        = "IN_USE"
  value      = "acceptance"
  depends_on = [keystile_vault.a, keystile_vault.b]
}

resource "keystile_service" "s" {
  vault = keystile_vault.a.name
  name  = "tfacc-inuse"
  host  = "api.example.com"
  auth  = { type = "bearer", token = "IN_USE" }
  depends_on = [keystile_credential.k]
}
`, vault)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{Config: cfg("tfacc-inuse-a")},
			{
				Config:      cfg("tfacc-inuse-b"),
				ExpectError: regexp.MustCompile(`Cannot delete the credential from the old vault`),
			},
			{
				PreConfig: func() {
					c, ctx := accClient(t), context.Background()
					if _, err := c.GetCredential(ctx, "tfacc-inuse-a", "IN_USE"); err != nil {
						t.Fatalf("the credential left the old vault: %v", err)
					}
					if _, err := c.GetCredential(ctx, "tfacc-inuse-b", "IN_USE"); !client.IsNotFound(err) {
						t.Fatalf("the credential is in the new vault too: %v", err)
					}
				},
				Config: cfg("tfacc-inuse-a"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// TestAccMoveCredentialOntoAnother moves a credential, which a service of its
// vault uses, to a vault that already has its key, set outside Terraform: the
// move fails and the other vault's credential is left as it was.
func TestAccMoveCredentialOntoAnother(t *testing.T) {
	cfg := func(vault string) string {
		return fmt.Sprintf(`
resource "keystile_vault" "a" {
  name = "tfacc-onto-a"
}

resource "keystile_vault" "b" {
  name = "tfacc-onto-b"
}

resource "keystile_credential" "k" {
  vault      = %q
  key        = "SHARED"
  value      = "from-a"
  depends_on = [keystile_vault.a, keystile_vault.b]
}

resource "keystile_service" "s" {
  vault      = keystile_vault.a.name
  name       = "tfacc-onto"
  host       = "api.example.com"
  auth       = { type = "bearer", token = "SHARED" }
  depends_on = [keystile_credential.k]
}
`, vault)
	}
	var before time.Time
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{Config: cfg("tfacc-onto-a")},
			{
				PreConfig: func() {
					c, ctx := accClient(t), context.Background()
					if err := c.SetCredential(ctx, "tfacc-onto-b", "SHARED", "b-original"); err != nil {
						t.Fatal(err)
					}
					got, err := c.GetCredential(ctx, "tfacc-onto-b", "SHARED")
					if err != nil {
						t.Fatal(err)
					}
					before = got.UpdatedAt
				},
				Config:      cfg("tfacc-onto-b"),
				ExpectError: regexp.MustCompile(`Cannot move the credential`),
			},
			{
				PreConfig: func() {
					c, ctx := accClient(t), context.Background()
					got, err := c.GetCredential(ctx, "tfacc-onto-b", "SHARED")
					if err != nil {
						t.Fatalf("the other vault's credential is gone: %v", err)
					}
					if !got.UpdatedAt.Equal(before) {
						t.Fatalf("the other vault's credential was set again: %v, was %v", got.UpdatedAt, before)
					}
					if _, err := c.GetCredential(ctx, "tfacc-onto-a", "SHARED"); err != nil {
						t.Fatalf("the credential left the old vault: %v", err)
					}
				},
				Config: cfg("tfacc-onto-a"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}
