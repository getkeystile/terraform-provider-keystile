package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = (*agentVaultAccessResource)(nil)
	_ resource.ResourceWithImportState = (*agentVaultAccessResource)(nil)
)

type agentVaultAccessResource struct{ client *client.Client }

type agentVaultAccessModel struct {
	ID    types.String `tfsdk:"id"`
	Agent types.String `tfsdk:"agent"`
	Vault types.String `tfsdk:"vault"`
}

func newAgentVaultAccessResource() resource.Resource { return &agentVaultAccessResource{} }

func (r *agentVaultAccessResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_vault_access"
}

// The server binds an access to the IDs of the agent and the vault, not to
// their names, and keeps the run tokens and sessions of the pair while the
// access lasts. Renaming the agent or the vault therefore only changes the
// state: replacing the access would revoke its run tokens. The IDs are kept in
// the private state, to tell a rename from a move to another agent or vault,
// and to find the pair again after a rename outside Terraform (follow.go).

const accessIDsKey = "ids"

type accessIDs struct {
	Agent string `json:"agent_id"`
	Vault string `json:"vault_id"`
}

func getIDs(ctx context.Context, p privateGetter) (*accessIDs, diag.Diagnostics) {
	var ids accessIDs
	ok, diags := getPrivate(ctx, p, accessIDsKey, &ids)
	if !ok || ids.Agent == "" || ids.Vault == "" {
		return nil, diags
	}
	return &ids, diags
}

func setIDs(ctx context.Context, p privateSetter, ids accessIDs) diag.Diagnostics {
	return setPrivate(ctx, p, accessIDsKey, ids)
}

func (r *agentVaultAccessResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lets an agent have sessions on a vault. Destroying it, or moving it to another agent or vault, revokes the agent's run tokens and sessions on the vault. Renaming the agent or the vault keeps them. Import with agent/vault.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "agent/vault.",
				Computed:    true,
			},
			"agent": schema.StringAttribute{
				Description: "The agent's name.",
				Required:    true,
			},
			"vault": schema.StringAttribute{
				Description: "The vault's name.",
				Required:    true,
			},
		},
	}
}

func (r *agentVaultAccessResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

// lookUp finds the IDs of the agent and the vault by their names.
func (r *agentVaultAccessResource) lookUp(ctx context.Context, agent, vault string) (accessIDs, error) {
	a, err := r.client.GetAgent(ctx, agent)
	if err != nil {
		return accessIDs{}, err
	}
	v, err := r.client.GetVault(ctx, vault)
	if err != nil {
		return accessIDs{}, err
	}
	return accessIDs{Agent: a.ID, Vault: v.ID}, nil
}

// current finds the agent and the vault of the access by their IDs, or by
// their names when ids is nil; ok is false when either is gone.
func (r *agentVaultAccessResource) current(ctx context.Context, agent, vault string, ids *accessIDs) (a *client.Agent, v *client.Vault, ok bool, err error) {
	var agentID, vaultID string
	if ids != nil {
		agentID, vaultID = ids.Agent, ids.Vault
	}
	if a, err = findAgent(ctx, r.client, agent, agentID); err != nil || a == nil {
		return nil, nil, false, err
	}
	if v, err = findVault(ctx, r.client, vault, vaultID); err != nil || v == nil {
		return nil, nil, false, err
	}
	return a, v, true, nil
}

func (r *agentVaultAccessResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentVaultAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.Grant(ctx, plan.Agent.ValueString(), plan.Vault.ValueString()); err != nil {
		resp.Diagnostics.AddError("Cannot give the agent access", err.Error())
		return
	}
	ids, err := r.lookUp(ctx, plan.Agent.ValueString(), plan.Vault.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the agent's access", err.Error())
		return
	}
	plan.ID = types.StringValue(plan.Agent.ValueString() + "/" + plan.Vault.ValueString())
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(setIDs(ctx, resp.Private, ids)...)
}

func (r *agentVaultAccessResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentVaultAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	ids, diags := getIDs(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, v, ok, err := r.current(ctx, state.Agent.ValueString(), state.Vault.ValueString(), ids)
	var vs []client.Vault
	if err == nil && ok {
		vs, err = r.client.AgentVaults(ctx, a.Name)
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot read the agent's access", err.Error())
		return
	}
	has := false
	for i := range vs {
		has = has || (ok && vs[i].ID == v.ID)
	}
	if !has {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Agent = types.StringValue(a.Name)
	state.Vault = types.StringValue(v.Name)
	state.ID = types.StringValue(a.Name + "/" + v.Name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(setIDs(ctx, resp.Private, accessIDs{Agent: a.ID, Vault: v.ID})...)
}

// Update keeps the access when only the names changed, and otherwise moves it:
// it takes the old pair's access away and gives the new pair access.
func (r *agentVaultAccessResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state agentVaultAccessModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	old, diags := getIDs(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.lookUp(ctx, plan.Agent.ValueString(), plan.Vault.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot give the agent access", err.Error())
		return
	}
	if old == nil {
		// A state without the IDs: find the old pair by its names. If one of
		// them is gone, it was renamed or deleted, and there is nothing to
		// take away.
		ids, err := r.lookUp(ctx, state.Agent.ValueString(), state.Vault.ValueString())
		if err != nil && !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Cannot read the agent's access", err.Error())
			return
		}
		if err == nil {
			old = &ids
		}
	}
	if old == nil || *old != next {
		// The old access goes first: if giving the new one fails, nothing is
		// left outside Terraform, and the next plan creates the access.
		if old != nil {
			a, v, ok, err := r.current(ctx, "", "", old)
			if err == nil && ok {
				err = r.client.RevokeGrant(ctx, a.Name, v.Name)
			}
			if err != nil && !client.IsNotFound(err) {
				resp.Diagnostics.AddError("Cannot take the old access away", err.Error())
				return
			}
		}
		if err := r.client.Grant(ctx, plan.Agent.ValueString(), plan.Vault.ValueString()); err != nil {
			resp.Diagnostics.AddError("Cannot give the agent access", err.Error())
			return
		}
	}
	plan.ID = types.StringValue(plan.Agent.ValueString() + "/" + plan.Vault.ValueString())
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(setIDs(ctx, resp.Private, next)...)
}

func (r *agentVaultAccessResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentVaultAccessModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	ids, diags := getIDs(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Renamed outside Terraform since the last refresh: take the access away
	// under the current names. Either being gone took the access with it.
	a, v, ok, err := r.current(ctx, state.Agent.ValueString(), state.Vault.ValueString(), ids)
	if err == nil && ok {
		err = r.client.RevokeGrant(ctx, a.Name, v.Name)
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot take the agent's access away", err.Error())
	}
}

func (r *agentVaultAccessResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	agent, vault, err := splitID(req.ID, "agent/vault")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("agent"), agent)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vault"), vault)...)
}
