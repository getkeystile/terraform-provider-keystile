package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = (*vaultMemberResource)(nil)
	_ resource.ResourceWithImportState = (*vaultMemberResource)(nil)
)

type vaultMemberResource struct{ client *client.Client }

type vaultMemberModel struct {
	ID    types.String `tfsdk:"id"`
	Vault types.String `tfsdk:"vault"`
	User  types.String `tfsdk:"user"`
	Role  types.String `tfsdk:"role"`
}

func newVaultMemberResource() resource.Resource { return &vaultMemberResource{} }

func (r *vaultMemberResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault_member"
}

// Removing a member revokes the sessions and run tokens that the user made on
// the vault, so renaming the vault must not remove and add the member again:
// the vault's ID is kept in the private state, as for an agent's access, to
// tell a rename from a move to another vault, and to find the vault again
// after a rename outside Terraform (follow.go).

func (r *vaultMemberResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A user's role on a vault. Destroying it, or moving it to another vault or user, revokes the sessions and run tokens that the user made on the vault; renaming the vault keeps them. The provider's token must be of an admin of the vault, or of an owner. Import with vault/email.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "vault/email.",
				Computed:    true,
			},
			"vault": schema.StringAttribute{
				Description: "The vault's name.",
				Required:    true,
			},
			"user": schema.StringAttribute{
				Description:   "The user's email.",
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"role": schema.StringAttribute{
				Description: "admin, member or proxy.",
				Required:    true,
				Validators:  []validator.String{oneOf{"admin", "member", "proxy"}},
			},
		},
	}
}

func (r *vaultMemberResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func memberID(m vaultMemberModel) types.String {
	return types.StringValue(m.Vault.ValueString() + "/" + m.User.ValueString())
}

func (r *vaultMemberResource) set(ctx context.Context, m vaultMemberModel) (string, error) {
	if _, err := r.client.SetMember(ctx, m.Vault.ValueString(), m.User.ValueString(), m.Role.ValueString()); err != nil {
		return "", err
	}
	v, err := r.client.GetVault(ctx, m.Vault.ValueString())
	if err != nil {
		return "", err
	}
	return v.ID, nil
}

func (r *vaultMemberResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan vaultMemberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	vaultID, err := r.set(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("Cannot add the member", err.Error())
		return
	}
	plan.ID = memberID(plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, vaultID)...)
}

func (r *vaultMemberResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state vaultMemberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	id, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := findVault(ctx, r.client, state.Vault.ValueString(), id)
	var m *client.Member
	if err == nil && v != nil {
		m, err = r.client.GetMember(ctx, v.Name, state.User.ValueString())
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot read the member", err.Error())
		return
	}
	if v == nil || err != nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Vault = types.StringValue(v.Name)
	state.Role = types.StringValue(m.Role)
	state.ID = memberID(state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, v.ID)...)
}

// Update changes the role. When the vault is another one, not the same one
// renamed, it removes the user from the old vault first.
func (r *vaultMemberResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state vaultMemberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	old, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, err := r.client.GetVault(ctx, plan.Vault.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot add the member", err.Error())
		return
	}
	if old == "" {
		// A state without the ID: find the old vault by its name. If it is
		// gone, it was renamed or deleted.
		v, err := r.client.GetVault(ctx, state.Vault.ValueString())
		if err != nil && !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Cannot read the member", err.Error())
			return
		}
		if err == nil {
			old = v.ID
		}
	}
	// The new vault first: if that is refused, the user stays in the old one.
	// The state moves only once the user has left the old vault; if leaving
	// is refused, the new vault is put back as it was.
	vault, user := plan.Vault.ValueString(), plan.User.ValueString()
	moving := old != "" && old != next.ID
	var before *client.Member
	if moving {
		m, err := r.client.GetMember(ctx, vault, user)
		if err != nil && !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Cannot read the member", err.Error())
			return
		}
		if err == nil {
			before = m
		}
	}
	if _, err := r.client.SetMember(ctx, vault, user, plan.Role.ValueString()); err != nil {
		resp.Diagnostics.AddError("Cannot set the member", err.Error())
		return
	}
	if moving {
		if err := r.leave(ctx, old, state.User.ValueString()); err != nil {
			var undo error
			if before != nil {
				_, undo = r.client.SetMember(ctx, vault, user, before.Role)
			} else {
				undo = r.client.RemoveMember(ctx, vault, user)
			}
			detail := err.Error()
			if undo != nil {
				detail += "\n\nThe user is also left in " + vault + ": " + undo.Error()
			}
			resp.Diagnostics.AddError("Cannot remove the user from the old vault", detail)
			return
		}
	}
	plan.ID = memberID(plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, next.ID)...)
}

// leave removes the user from the vault with the given ID, if it is still
// there.
func (r *vaultMemberResource) leave(ctx context.Context, vaultID, user string) error {
	v, err := findVault(ctx, r.client, "", vaultID)
	if err != nil || v == nil {
		return err
	}
	if err := r.client.RemoveMember(ctx, v.Name, user); err != nil && !client.IsNotFound(err) {
		return err
	}
	return nil
}

func (r *vaultMemberResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state vaultMemberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	id, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The vault may have been renamed outside Terraform since the last
	// refresh; a vault that is gone took its members with it.
	v, err := findVault(ctx, r.client, state.Vault.ValueString(), id)
	if err == nil && v != nil {
		err = r.client.RemoveMember(ctx, v.Name, state.User.ValueString())
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot remove the member", err.Error())
	}
}

func (r *vaultMemberResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	vault, user, err := splitID(req.ID, "vault/email")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vault"), vault)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("user"), user)...)
}
