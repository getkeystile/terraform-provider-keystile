package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ resource.ResourceWithConfigure      = (*serviceResource)(nil)
	_ resource.ResourceWithImportState    = (*serviceResource)(nil)
	_ resource.ResourceWithValidateConfig = (*serviceResource)(nil)
)

type serviceResource struct{ client *client.Client }

func newServiceResource() resource.Resource { return &serviceResource{} }

func (r *serviceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service"
}

func (r *serviceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A service of a vault: which requests it handles and how the proxy authenticates them. " +
			"The credentials that it uses must exist first. Import with vault/name.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "vault/name.",
				Computed:    true,
			},
			"vault": schema.StringAttribute{
				Description: "The vault's name. Renaming the vault keeps the service; moving it to another vault creates it there and deletes it from the old one.",
				Required:    true,
			},
			"name": schema.StringAttribute{
				Description: "Lower case letters, digits and -. Changing it renames the service.",
				Required:    true,
			},
			"host": schema.StringAttribute{
				Description: "A host name, or *.example.com for its subdomains (not example.com itself).",
				Required:    true,
			},
			"port": schema.Int64Attribute{
				Description: "Only this port, in HTTPS or plain HTTP; HTTPS on 443 only if unset.",
				Optional:    true,
			},
			"path_prefix": schema.StringAttribute{
				Description: "Only paths that start with it, such as /v1/; any path if unset.",
				Optional:    true,
				Validators:  []validator.String{wellFormedPercent{}},
			},
			"enabled": schema.BoolAttribute{
				Description: "A disabled service denies its requests. Defaults to true.",
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
			},
			"auth": schema.SingleNestedAttribute{
				Description: "How the proxy authenticates requests. The attributes besides type belong to one type each.",
				Required:    true,
				Attributes: map[string]schema.Attribute{
					"type": schema.StringAttribute{
						Description: "bearer, basic, api_key, headers or none (no header; the service only allows the host).",
						Required:    true,
						Validators:  []validator.String{oneOf{"bearer", "basic", "api_key", "headers", "none"}},
					},
					"token": schema.StringAttribute{
						Description: "bearer: the credential key of the token.",
						Optional:    true,
					},
					"username": schema.StringAttribute{
						Description: "basic: the credential key of the user name.",
						Optional:    true,
					},
					"password": schema.StringAttribute{
						Description: "basic: the credential key of the password, if any.",
						Optional:    true,
					},
					"key": schema.StringAttribute{
						Description: "api_key: the credential key of the API key.",
						Optional:    true,
					},
					"header": schema.StringAttribute{
						Description: "api_key: the header to put the key in. Defaults to Authorization.",
						Optional:    true,
						Computed:    true,
					},
					"prefix": schema.StringAttribute{
						Description: "api_key: what goes before the key in the header. Defaults to nothing.",
						Optional:    true,
						Computed:    true,
					},
					"headers": schema.MapAttribute{
						Description: "headers: header names and templates of their values, such as \"token {{ API_TOKEN }}\".",
						Optional:    true,
						ElementType: types.StringType,
					},
				},
			},
			"substitutions": schema.ListNestedAttribute{
				Description: "Placeholders that the agent puts in requests, replaced with credential values.",
				Optional:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"key": schema.StringAttribute{
							Description: "The credential key.",
							Required:    true,
						},
						"placeholder": schema.StringAttribute{
							Description: "The text to replace, such as __stripe_key__.",
							Required:    true,
						},
						"in": schema.SetAttribute{
							Description: "Where to replace it: header, query and body. Defaults to header. In headers and the query, only in the names of substitution_headers and substitution_query_params; " +
								"with header or query here, the matching list must name some, or the apply fails.",
							Optional:    true,
							Computed:    true,
							ElementType: types.StringType,
							Default:     setdefault.StaticValue(defaultPlaces()),
						},
					},
				},
			},
			"substitution_headers": schema.ListAttribute{
				Description: "Headers where placeholders are replaced, compared case-insensitively, such as Authorization. " +
					"A request with a placeholder in another header, in the path or in another query parameter is refused. " +
					"Name only headers that the upstream does not show back in responses. Defaults to none.",
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			},
			"substitution_query_params": schema.ListAttribute{
				Description: "Query parameters where placeholders are replaced, compared case-sensitively. Defaults to none.",
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			},
		},
	}
}

// The service's own ID, besides the vault's, finds a service renamed outside
// Terraform (follow.go).
const serviceIDKey = "service_id"

func (r *serviceResource) keepIDs(ctx context.Context, p privateSetter, vaultID, serviceID string) diag.Diagnostics {
	diags := setVaultID(ctx, p, vaultID)
	diags.Append(setPrivate(ctx, p, serviceIDKey, serviceID)...)
	return diags
}

// current finds the vault and the service of the state, by their IDs when the
// private state has them; ok is false when either is gone.
func (r *serviceResource) current(ctx context.Context, state serviceModel, p privateGetter) (v *client.Vault, s *client.Service, ok bool, diags diag.Diagnostics, err error) {
	vaultID, diags := getVaultID(ctx, p)
	var serviceID string
	_, d := getPrivate(ctx, p, serviceIDKey, &serviceID)
	diags.Append(d...)
	if diags.HasError() {
		return nil, nil, false, diags, nil
	}
	if v, err = findVault(ctx, r.client, state.Vault.ValueString(), vaultID); err != nil || v == nil {
		return nil, nil, false, diags, err
	}
	s, err = findService(ctx, r.client, v.Name, state.Name.ValueString(), serviceID)
	if err != nil || s == nil {
		return nil, nil, false, diags, err
	}
	return v, s, true, diags, nil
}

func (r *serviceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *serviceResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config serviceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() || config.Auth == nil {
		return
	}
	resp.Diagnostics.Append(validateAuth(*config.Auth)...)
}

func (r *serviceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan serviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	in, diags := serviceInput(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	vault := plan.Vault.ValueString()
	v, err := r.client.GetVault(ctx, vault)
	if err != nil {
		resp.Diagnostics.AddError("Cannot create the service", err.Error())
		return
	}
	s, err := r.client.CreateService(ctx, vault, in)
	if err != nil {
		resp.Diagnostics.AddError("Cannot create the service", err.Error())
		return
	}
	state := serviceState(vault, s, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.keepIDs(ctx, resp.Private, v.ID, s.ID)...)
}

func (r *serviceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state serviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, s, ok, diags, err := r.current(ctx, state, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the service", err.Error())
		return
	}
	if !ok {
		resp.State.RemoveResource(ctx)
		return
	}
	state = serviceState(v.Name, s, state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.keepIDs(ctx, resp.Private, v.ID, s.ID)...)
}

// Update replaces the service in its vault. A move to another vault creates
// it there first and then deletes it from the old vault; if that fails, the
// new one is taken away again.
func (r *serviceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state serviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	oldVault, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	var serviceID string
	_, diags = getPrivate(ctx, req.Private, serviceIDKey, &serviceID)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	in, diags := serviceInput(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	vault := plan.Vault.ValueString()
	// A vault that is missing fails here, before anything changes.
	v, err := r.client.GetVault(ctx, vault)
	if err != nil {
		resp.Diagnostics.AddError("Cannot update the service", err.Error())
		return
	}
	var s *client.Service
	if oldVault == "" || oldVault == v.ID {
		cur, err := findService(ctx, r.client, vault, state.Name.ValueString(), serviceID)
		if err == nil && cur == nil {
			err = &client.Error{Status: http.StatusNotFound, Message: "service " + state.Name.ValueString() + " not found in vault " + vault}
		}
		if err == nil {
			s, err = r.client.ReplaceService(ctx, vault, cur.Name, in)
		}
		if err != nil {
			resp.Diagnostics.AddError("Cannot update the service", err.Error())
			return
		}
	} else {
		if s, err = r.client.CreateService(ctx, vault, in); err != nil {
			resp.Diagnostics.AddError("Cannot create the service in the new vault", err.Error())
			return
		}
		ov, err := findVault(ctx, r.client, "", oldVault)
		var old *client.Service
		if err == nil && ov != nil {
			old, err = findService(ctx, r.client, ov.Name, state.Name.ValueString(), serviceID)
		}
		if err == nil && old != nil {
			err = r.client.DeleteService(ctx, ov.Name, old.Name)
		}
		if err != nil && !client.IsNotFound(err) {
			detail := err.Error()
			if undo := r.client.DeleteService(ctx, vault, s.Name); undo != nil {
				detail += "\n\nThe service is also left in " + vault + ": " + undo.Error()
			}
			resp.Diagnostics.AddError("Cannot delete the service from the old vault", detail)
			return
		}
	}
	state = serviceState(vault, s, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.keepIDs(ctx, resp.Private, v.ID, s.ID)...)
}

func (r *serviceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state serviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The vault or the service may have been renamed outside Terraform since
	// the last refresh.
	v, s, ok, diags, err := r.current(ctx, state, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err == nil && ok {
		err = r.client.DeleteService(ctx, v.Name, s.Name)
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot delete the service", err.Error())
	}
}

func (r *serviceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	vault, name, err := splitID(req.ID, "vault/name")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vault"), vault)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), name)...)
}
