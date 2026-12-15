package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = (*vaultResource)(nil)
	_ resource.ResourceWithImportState = (*vaultResource)(nil)
)

type vaultResource struct{ client *client.Client }

type vaultModel struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	UnmatchedHostPolicy types.String `tfsdk:"unmatched_host_policy"`
	ProposalsEnabled    types.Bool   `tfsdk:"proposals_enabled"`
}

func newVaultResource() resource.Resource { return &vaultResource{} }

func (r *vaultResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault"
}

func (r *vaultResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A vault: credentials, the services that use them, and the agents that may use it. Import with the vault's name.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "The vault's ID.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Description: "Lower case letters, digits and -, 3 to 64 characters. Changing it renames the vault.",
				Required:    true,
			},
			"unmatched_host_policy": schema.StringAttribute{
				Description: "What the proxy does with a host that no service matches: deny (the default) or passthrough (without credentials).",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("deny"),
				Validators:  []validator.String{oneOf{"deny", "passthrough"}},
			},
			"proposals_enabled": schema.BoolAttribute{
				Description: "Whether agents may propose services and credentials, which a person approves in the Web UI. Defaults to true, as on the server; set it to false in a vault that Terraform manages, since an approved proposal changes services outside the state.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
		},
	}
}

func (r *vaultResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func vaultState(v *client.Vault) vaultModel {
	return vaultModel{
		ID:                  types.StringValue(v.ID),
		Name:                types.StringValue(v.Name),
		UnmatchedHostPolicy: types.StringValue(v.UnmatchedHostPolicy),
		ProposalsEnabled:    types.BoolValue(v.ProposalsEnabled),
	}
}

func vaultInput(plan vaultModel) client.VaultInput {
	enabled := plan.ProposalsEnabled.ValueBool()
	return client.VaultInput{
		Name:                plan.Name.ValueString(),
		UnmatchedHostPolicy: plan.UnmatchedHostPolicy.ValueString(),
		ProposalsEnabled:    &enabled,
	}
}

func (r *vaultResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan vaultModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := r.client.CreateVault(ctx, vaultInput(plan))
	if err != nil {
		resp.Diagnostics.AddError("Cannot create the vault", err.Error())
		return
	}
	state := vaultState(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vaultResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state vaultModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := findVault(ctx, r.client, state.Name.ValueString(), state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the vault", err.Error())
		return
	}
	if v == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state = vaultState(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vaultResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state vaultModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := r.client.UpdateVault(ctx, state.Name.ValueString(), vaultInput(plan))
	if err != nil {
		resp.Diagnostics.AddError("Cannot update the vault", err.Error())
		return
	}
	state = vaultState(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vaultResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state vaultModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := findVault(ctx, r.client, state.Name.ValueString(), state.ID.ValueString())
	if err == nil && v != nil {
		err = r.client.DeleteVault(ctx, v.Name)
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot delete the vault", err.Error())
	}
}

func (r *vaultResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("name"), req, resp)
}
