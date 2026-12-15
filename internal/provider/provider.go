// Package provider implements the keystile Terraform provider. See
// "Terraform provider" in docs/architecture.md of the keystile repository.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var _ provider.Provider = (*keystileProvider)(nil)

type keystileProvider struct {
	version string
}

type keystileProviderModel struct {
	Endpoint types.String `tfsdk:"endpoint"`
	Token    types.String `tfsdk:"token"`
}

// New returns a function that creates the provider, as providerserver.Serve
// expects.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &keystileProvider{version: version}
	}
}

func (p *keystileProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "keystile"
	resp.Version = p.version
}

func (p *keystileProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages vaults, credentials, services and agents of a keystile server. " +
			"Objects renamed outside Terraform are found again by their IDs, and the plan shows the new names: change the configuration to them.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Description: "Base URL of the keystile Web API, such as http://127.0.0.1:14321. Defaults to the KEYSTILE_ENDPOINT environment variable.",
				Optional:    true,
			},
			"token": schema.StringAttribute{
				Description: "API token of a keystile user (ks_api_...). An owner manages what is inside a vault only after joining it (keystile_vault_member). Defaults to the KEYSTILE_TOKEN environment variable.",
				Optional:    true,
				Sensitive:   true,
			},
		},
	}
}

func (p *keystileProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config keystileProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.Endpoint.IsUnknown() || config.Token.IsUnknown() {
		// Known only after apply; the resources that need the client wait.
		return
	}
	endpoint := os.Getenv("KEYSTILE_ENDPOINT")
	if !config.Endpoint.IsNull() {
		endpoint = config.Endpoint.ValueString()
	}
	token := os.Getenv("KEYSTILE_TOKEN")
	if !config.Token.IsNull() {
		token = config.Token.ValueString()
	}
	if endpoint == "" {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"), "No keystile endpoint",
			"Set endpoint in the provider configuration or KEYSTILE_ENDPOINT.")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "No keystile token",
			"Set token in the provider configuration or KEYSTILE_TOKEN to an API token (ks_api_...).")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.New(endpoint, token, "terraform-provider-keystile/"+p.version)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"), "Invalid keystile endpoint", err.Error())
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *keystileProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newVaultResource,
		newCredentialResource,
		newServiceResource,
		newAgentResource,
		newAgentVaultAccessResource,
		newVaultMemberResource,
	}
}

func (p *keystileProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newVaultDataSource,
		newCACertificateDataSource,
		newUserDataSource,
	}
}
