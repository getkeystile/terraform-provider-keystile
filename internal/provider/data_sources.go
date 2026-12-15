package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ datasource.DataSourceWithConfigure = (*vaultDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*caCertificateDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*userDataSource)(nil)
)

// keystile_vault

type vaultDataSource struct{ client *client.Client }

func newVaultDataSource() datasource.DataSource { return &vaultDataSource{} }

func (d *vaultDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault"
}

func (d *vaultDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A vault, by name.",
		Attributes: map[string]schema.Attribute{
			"id":                    schema.StringAttribute{Description: "The vault's ID.", Computed: true},
			"name":                  schema.StringAttribute{Description: "The vault's name.", Required: true},
			"unmatched_host_policy": schema.StringAttribute{Description: "deny or passthrough.", Computed: true},
			"proposals_enabled":     schema.BoolAttribute{Description: "Whether agents may send proposals.", Computed: true},
		},
	}
}

func (d *vaultDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *vaultDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config vaultModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := d.client.GetVault(ctx, config.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the vault", err.Error())
		return
	}
	state := vaultState(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// keystile_ca_certificate

type caCertificateDataSource struct{ client *client.Client }

type caCertificateModel struct {
	PEM types.String `tfsdk:"pem"`
}

func newCACertificateDataSource() datasource.DataSource { return &caCertificateDataSource{} }

func (d *caCertificateDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ca_certificate"
}

func (d *caCertificateDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The certificate of the CA that signs the proxy's certificates, for the machines that run agents to trust.",
		Attributes: map[string]schema.Attribute{
			"pem": schema.StringAttribute{Description: "The certificate in PEM.", Computed: true},
		},
	}
}

func (d *caCertificateDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *caCertificateDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	pem, err := d.client.CACertificate(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the CA certificate", err.Error())
		return
	}
	state := caCertificateModel{PEM: types.StringValue(pem)}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// keystile_user

type userDataSource struct{ client *client.Client }

type userModel struct {
	ID           types.String `tfsdk:"id"`
	Email        types.String `tfsdk:"email"`
	InstanceRole types.String `tfsdk:"instance_role"`
}

func newUserDataSource() datasource.DataSource { return &userDataSource{} }

func (d *userDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (d *userDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A user, by email, so that a keystile_vault_member refers to one that exists. Users are made in the Web UI or the Web API, not here. Needs the token of an owner.",
		Attributes: map[string]schema.Attribute{
			"id":            schema.StringAttribute{Description: "The user's ID.", Computed: true},
			"email":         schema.StringAttribute{Description: "The user's email.", Required: true},
			"instance_role": schema.StringAttribute{Description: "owner, member or no-access.", Computed: true},
		},
	}
}

func (d *userDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *userDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config userModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	users, err := d.client.ListUsers(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the users", err.Error())
		return
	}
	for _, u := range users {
		if strings.EqualFold(u.Email, config.Email.ValueString()) {
			state := userModel{
				ID:           types.StringValue(u.ID),
				Email:        config.Email,
				InstanceRole: types.StringValue(u.InstanceRole),
			}
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.Diagnostics.AddError("No such user", "no user has the email "+config.Email.ValueString())
}
