package provider

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

var (
	_ resource.ResourceWithConfigure      = (*credentialResource)(nil)
	_ resource.ResourceWithImportState    = (*credentialResource)(nil)
	_ resource.ResourceWithValidateConfig = (*credentialResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*credentialResource)(nil)
)

type credentialResource struct{ client *client.Client }

type credentialModel struct {
	ID             types.String `tfsdk:"id"`
	Vault          types.String `tfsdk:"vault"`
	Key            types.String `tfsdk:"key"`
	Value          types.String `tfsdk:"value"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
	OAuth          types.Object `tfsdk:"oauth"`
	UpdatedAt      types.String `tfsdk:"updated_at"`
}

type oauthModel struct {
	TokenURL              types.String `tfsdk:"token_url"`
	ClientID              types.String `tfsdk:"client_id"`
	TokenAuth             types.String `tfsdk:"token_auth"`
	Scopes                types.String `tfsdk:"scopes"`
	ClientSecretWO        types.String `tfsdk:"client_secret_wo"`
	RefreshTokenWO        types.String `tfsdk:"refresh_token_wo"`
	RefreshTokenWOVersion types.Int64  `tfsdk:"refresh_token_wo_version"`
}

var oauthAttrTypes = map[string]attr.Type{
	"token_url":                types.StringType,
	"client_id":                types.StringType,
	"token_auth":               types.StringType,
	"scopes":                   types.StringType,
	"client_secret_wo":         types.StringType,
	"refresh_token_wo":         types.StringType,
	"refresh_token_wo_version": types.Int64Type,
}

// oauthOf reads the oauth block, or returns nil when there is none or it is
// not known yet.
func oauthOf(ctx context.Context, o types.Object) (*oauthModel, diag.Diagnostics) {
	if o.IsNull() || o.IsUnknown() {
		return nil, nil
	}
	var m oauthModel
	diags := o.As(ctx, &m, basetypes.ObjectAsOptions{})
	return &m, diags
}

func oauthObject(ctx context.Context, m oauthModel) (types.Object, diag.Diagnostics) {
	return types.ObjectValueFrom(ctx, oauthAttrTypes, m)
}

func newCredentialResource() resource.Resource { return &credentialResource{} }

func (r *credentialResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_credential"
}

func (r *credentialResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "A credential of a vault: a static value, or an OAuth refresh token that keystile uses to refresh the access token. " +
			"keystile never returns values: a value set outside Terraform shows as a change to apply again, " +
			"found from the credential's update time. Import with vault/KEY; the next apply sets value, or value_wo if value_wo_version is set, or oauth.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "vault/KEY.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"vault": schema.StringAttribute{
				Description: "The vault's name. Renaming the vault keeps the credential. Moving it to another vault sets it there and then deletes it from the old one. " +
					"The move fails, changing nothing, when the other vault already has the key, and when a service of the old vault uses the credential: " +
					"to move both, apply with -replace=keystile_credential.NAME -replace=keystile_service.NAME. " +
					"Moving an OAuth credential needs a new refresh_token_wo and refresh_token_wo_version, as changing the oauth block does.",
				Required: true,
			},
			"key": schema.StringAttribute{
				Description:   "UPPER_SNAKE_CASE, as services refer to it.",
				Required:      true,
				PlanModifiers: replace,
			},
			"value": schema.StringAttribute{
				Description: "The value. Kept in the state, which must be protected. Set this, value_wo or oauth.",
				Optional:    true,
				Sensitive:   true,
			},
			"value_wo": schema.StringAttribute{
				Description: "The value, never kept in the state (Terraform 1.11 or later). Change value_wo_version to set it again.",
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
			},
			"value_wo_version": schema.Int64Attribute{
				Description: "Change it to set value_wo again.",
				Optional:    true,
			},
			"updated_at": schema.StringAttribute{
				Description: "When the value was last set. Refreshing an OAuth access token does not change it.",
				Computed:    true,
			},
		},
		Blocks: map[string]schema.Block{
			"oauth": schema.SingleNestedBlock{
				Description: "An OAuth credential: keystile refreshes the access token at the token endpoint before it expires, " +
					"and the proxy uses the access token as the value. Setting it refreshes once at once, so the refresh token must work. " +
					"Changing anything in it, or the credential's kind, needs a new refresh_token_wo and a new refresh_token_wo_version: " +
					"the endpoint may have rotated the one that was set.",
				Attributes: map[string]schema.Attribute{
					"token_url": schema.StringAttribute{
						Description: "Required. The token endpoint, over HTTPS.",
						Optional:    true,
					},
					"client_id": schema.StringAttribute{
						Description: "Required. The OAuth client's ID.",
						Optional:    true,
					},
					"token_auth": schema.StringAttribute{
						Description: "How the client authenticates at the token endpoint: none (the default), basic or post. basic and post need client_secret_wo.",
						Optional:    true,
					},
					"scopes": schema.StringAttribute{
						Description: "Space-separated, sent as scope when refreshing. Leave it out to keep the scopes of the grant.",
						Optional:    true,
					},
					"client_secret_wo": schema.StringAttribute{
						Description: "The client secret, never kept in the state (Terraform 1.11 or later).",
						Optional:    true,
						Sensitive:   true,
						WriteOnly:   true,
					},
					"refresh_token_wo": schema.StringAttribute{
						Description: "Required. The refresh token, never kept in the state (Terraform 1.11 or later).",
						Optional:    true,
						Sensitive:   true,
						WriteOnly:   true,
					},
					"refresh_token_wo_version": schema.Int64Attribute{
						Description: "Required. Change it to set the oauth block again, with refresh_token_wo and client_secret_wo.",
						Optional:    true,
					},
				},
			},
		},
	}
}

func (r *credentialResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *credentialResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config credentialModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.Value.IsUnknown() || config.ValueWO.IsUnknown() || config.OAuth.IsUnknown() {
		return
	}
	set := 0
	for _, null := range []bool{config.Value.IsNull(), config.ValueWO.IsNull(), config.OAuth.IsNull()} {
		if !null {
			set++
		}
	}
	if set != 1 {
		resp.Diagnostics.AddAttributeError(path.Root("value"), "Set one value",
			"Set exactly one of value, value_wo and oauth.")
	}
	if !config.ValueWOVersion.IsNull() && config.ValueWO.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("value_wo_version"), "value_wo_version without value_wo",
			"value_wo_version only makes sense with value_wo.")
	}
	o, diags := oauthOf(ctx, config.OAuth)
	resp.Diagnostics.Append(diags...)
	if o != nil {
		validateOAuth(o, &resp.Diagnostics)
	}
}

// validateOAuth checks the oauth block as the server would, so that a plan
// shows the mistake.
func validateOAuth(o *oauthModel, diags *diag.Diagnostics) {
	at := func(name string) path.Path { return path.Root("oauth").AtName(name) }
	for name, v := range map[string]types.String{
		"token_url": o.TokenURL, "client_id": o.ClientID, "refresh_token_wo": o.RefreshTokenWO,
	} {
		if v.IsNull() {
			diags.AddAttributeError(at(name), "Missing "+name, name+" is required in oauth.")
		}
	}
	if o.RefreshTokenWOVersion.IsNull() {
		diags.AddAttributeError(at("refresh_token_wo_version"), "Missing refresh_token_wo_version",
			"Set refresh_token_wo_version, and change it whenever the oauth block is to be set again.")
	}
	// The server trims these and writes the URL again in its own spelling, so
	// a value that it would change would show as a change in every plan.
	for name, v := range map[string]types.String{
		"token_url": o.TokenURL, "client_id": o.ClientID, "scopes": o.Scopes,
	} {
		if !v.IsNull() && !v.IsUnknown() && strings.TrimSpace(v.ValueString()) != v.ValueString() {
			diags.AddAttributeError(at(name), "Spaces around "+name, name+" must not start or end with a space.")
		}
	}
	if !o.TokenURL.IsNull() && !o.TokenURL.IsUnknown() {
		raw := o.TokenURL.ValueString()
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" || !plainURL(raw) {
			diags.AddAttributeError(at("token_url"), "Invalid token_url",
				"token_url must be an https URL, without spaces, control characters or characters to escape.")
		}
	}
	if o.TokenAuth.IsUnknown() || o.ClientSecretWO.IsUnknown() {
		return
	}
	auth := o.TokenAuth.ValueString()
	if o.TokenAuth.IsNull() {
		auth = "none"
	}
	switch {
	case auth != "none" && auth != "basic" && auth != "post":
		diags.AddAttributeError(at("token_auth"), "Invalid token_auth", "token_auth is none, basic or post.")
	case auth == "none" && !o.ClientSecretWO.IsNull():
		diags.AddAttributeError(at("client_secret_wo"), "client_secret_wo without token_auth",
			"client_secret_wo needs token_auth basic or post.")
	case auth != "none" && o.ClientSecretWO.IsNull():
		diags.AddAttributeError(at("client_secret_wo"), "Missing client_secret_wo",
			"token_auth basic and post need client_secret_wo.")
	}
}

// ModifyPlan asks for a new refresh token when the oauth block changes, or
// the credential moves to another vault: the one in the configuration may
// have been rotated by the endpoint since it was set. Changing between a
// value and oauth sets the credential again in place: replacing it would
// delete it first, which a service that uses it refuses. A change of the
// vault is in place too (see Update), and leaves the ID, which has the
// vault's name, unknown.
func (r *credentialResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.modifyPlan(ctx, req, req.Private, resp)
}

// modifyPlan is ModifyPlan, with the private state apart so that a test can
// give it one.
func (r *credentialResource) modifyPlan(ctx context.Context, req resource.ModifyPlanRequest, private privateGetter, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var state, plan credentialModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	vaultChanged := !state.Vault.Equal(plan.Vault)
	if !resp.Diagnostics.HasError() && vaultChanged {
		// The vault's name is in the ID.
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), types.StringUnknown())...)
	}
	if resp.Diagnostics.HasError() || plan.OAuth.IsUnknown() {
		return
	}
	before, diags := oauthOf(ctx, state.OAuth)
	resp.Diagnostics.Append(diags...)
	after, diags := oauthOf(ctx, plan.OAuth)
	resp.Diagnostics.Append(diags...)
	if before == nil || after == nil || !before.RefreshTokenWOVersion.Equal(after.RefreshTokenWOVersion) {
		return
	}
	changed := !before.TokenURL.Equal(after.TokenURL) || !before.ClientID.Equal(after.ClientID) ||
		!sameTokenAuth(before.TokenAuth, after.TokenAuth) || !sameScopes(before.Scopes, after.Scopes)
	if changed {
		resp.Diagnostics.AddAttributeError(path.Root("oauth").AtName("refresh_token_wo_version"),
			"Set a new refresh token",
			"The oauth block changed, and keystile sets it again with refresh_token_wo, which the token endpoint "+
				"may have rotated since. Set a refresh token that works in refresh_token_wo, and change refresh_token_wo_version.")
		return
	}
	if !vaultChanged || r.client == nil || plan.Vault.IsUnknown() {
		return
	}
	old, diags := getVaultID(ctx, private)
	resp.Diagnostics.Append(diags...)
	// A vault that is not there yet may be a managed vault being renamed: this
	// runs again during apply, after that vault's change, and Update checks
	// once more.
	if moved, err := movedVault(ctx, r.client, plan.Vault.ValueString(), old); err == nil && moved {
		resp.Diagnostics.AddAttributeError(path.Root("oauth").AtName("refresh_token_wo_version"),
			"Set a new refresh token", movedOAuthDetail)
	}
}

const movedOAuthDetail = "The credential moves to another vault, which keystile sets with refresh_token_wo, and the old vault's credential, " +
	"with the refresh token that the token endpoint may have rotated since, is deleted. " +
	"Set a refresh token that works in refresh_token_wo, and change refresh_token_wo_version."

// movedVault reports whether the vault called name is another vault than the
// one with the ID id: false when it does not exist (yet) or id is not known.
func movedVault(ctx context.Context, c *client.Client, name, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	v, err := c.GetVault(ctx, name)
	if client.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return v.ID != id, nil
}

func sameTokenAuth(a, b types.String) bool {
	norm := func(s types.String) string {
		if s.IsNull() {
			return "none"
		}
		return s.ValueString()
	}
	return a.IsUnknown() == b.IsUnknown() && norm(a) == norm(b)
}

func sameScopes(a, b types.String) bool {
	return a.IsUnknown() == b.IsUnknown() && a.ValueString() == b.ValueString()
}

// value is the value to set: value from the plan, or value_wo from the
// configuration, since write-only values are never in the plan.
func (r *credentialResource) value(ctx context.Context, plan credentialModel, config credentialModel) string {
	if !plan.Value.IsNull() {
		return plan.Value.ValueString()
	}
	return config.ValueWO.ValueString()
}

func formatTime(t time.Time) types.String {
	return types.StringValue(t.UTC().Format(time.RFC3339Nano))
}

func optional(s types.String) *string {
	if s.IsNull() || s.ValueString() == "" {
		return nil
	}
	v := s.ValueString()
	return &v
}

// set sets the credential, and returns the state and the vault's ID.
func (r *credentialResource) set(ctx context.Context, plan, config credentialModel) (credentialModel, string, error) {
	vault, key := plan.Vault.ValueString(), plan.Key.ValueString()
	v, err := r.client.GetVault(ctx, vault)
	if err != nil {
		return plan, "", err
	}
	if p, diags := oauthOf(ctx, plan.OAuth); p != nil {
		if diags.HasError() {
			return plan, "", fmt.Errorf("cannot read the oauth block")
		}
		// Write-only values are only in the configuration.
		c, _ := oauthOf(ctx, config.OAuth)
		in := client.OAuthInput{
			TokenURL:  p.TokenURL.ValueString(),
			ClientID:  p.ClientID.ValueString(),
			TokenAuth: optional(p.TokenAuth),
			Scopes:    optional(p.Scopes),
		}
		if c != nil {
			in.ClientSecret = optional(c.ClientSecretWO)
			in.RefreshToken = c.RefreshTokenWO.ValueString()
		}
		err = r.client.SetOAuthCredential(ctx, vault, key, in)
		p.ClientSecretWO = types.StringNull()
		p.RefreshTokenWO = types.StringNull()
		var d diag.Diagnostics
		plan.OAuth, d = oauthObject(ctx, *p)
		if err == nil && d.HasError() {
			err = fmt.Errorf("cannot keep the oauth block")
		}
	} else {
		err = r.client.SetCredential(ctx, vault, key, r.value(ctx, plan, config))
	}
	if err != nil {
		return plan, "", err
	}
	c, err := r.client.GetCredential(ctx, vault, key)
	if err != nil {
		return plan, "", err
	}
	plan.ID = types.StringValue(vault + "/" + key)
	plan.ValueWO = types.StringNull()
	plan.UpdatedAt = formatTime(c.UpdatedAt)
	return plan, v.ID, nil
}

func (r *credentialResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config credentialModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state, vaultID, err := r.set(ctx, plan, config)
	if err != nil {
		resp.Diagnostics.AddError("Cannot set the credential", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, vaultID)...)
}

func (r *credentialResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state credentialModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	id, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := findVault(ctx, r.client, state.Vault.ValueString(), id)
	var c *client.Credential
	if err == nil && v != nil {
		c, err = r.client.GetCredential(ctx, v.Name, state.Key.ValueString())
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot read the credential", err.Error())
		return
	}
	if v == nil || err != nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Vault = types.StringValue(v.Name)
	updated := formatTime(c.UpdatedAt)
	if !state.UpdatedAt.IsNull() && !state.UpdatedAt.Equal(updated) {
		// Set outside Terraform: forget the value, so that the plan sets it
		// again.
		state.Value = types.StringNull()
	}
	resp.Diagnostics.Append(readOAuth(ctx, &state, c)...)
	if resp.Diagnostics.HasError() {
		return
	}
	state.ID = types.StringValue(v.Name + "/" + state.Key.ValueString())
	state.UpdatedAt = updated
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, v.ID)...)
}

// Update sets the credential again when its value or oauth block changed. A
// vault renamed (the same ID) only changes the state. A move to another vault
// sets the credential there first and then deletes it from the old vault; if
// that is refused, as when a service of the old vault uses it, the new one is
// taken away again. A move stops before anything changes when the other vault
// already has the key, or an OAuth credential has no new refresh token.
func (r *credentialResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, config credentialModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	old, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	vault, key := plan.Vault.ValueString(), plan.Key.ValueString()
	// A vault that is missing fails here, before anything changes.
	next, err := r.client.GetVault(ctx, vault)
	if err != nil {
		resp.Diagnostics.AddError("Cannot set the credential", err.Error())
		return
	}
	moving := old != "" && old != next.ID
	if !moving && plan.Value.Equal(state.Value) && plan.ValueWOVersion.Equal(state.ValueWOVersion) && plan.OAuth.Equal(state.OAuth) {
		c, err := r.client.GetCredential(ctx, vault, key)
		if err != nil {
			resp.Diagnostics.AddError("Cannot read the credential", err.Error())
			return
		}
		plan.ID = types.StringValue(vault + "/" + key)
		plan.ValueWO = types.StringNull()
		plan.UpdatedAt = formatTime(c.UpdatedAt)
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		resp.Diagnostics.Append(setVaultID(ctx, resp.Private, next.ID)...)
		return
	}
	if moving {
		if p, _ := oauthOf(ctx, plan.OAuth); p != nil {
			if s, _ := oauthOf(ctx, state.OAuth); s != nil && s.RefreshTokenWOVersion.Equal(p.RefreshTokenWOVersion) {
				resp.Diagnostics.AddAttributeError(path.Root("oauth").AtName("refresh_token_wo_version"),
					"Set a new refresh token", movedOAuthDetail)
				return
			}
		}
		// Setting it would overwrite the other vault's credential, which could
		// not be put back if the old vault then refused to let go of this one.
		_, err := r.client.GetCredential(ctx, vault, key)
		if err == nil {
			resp.Diagnostics.AddError("Cannot move the credential",
				"The vault "+vault+" already has a credential "+key+", and nothing was changed. "+
					"Delete that one first, or import it as a resource of its own and keep this one in its vault.")
			return
		}
		if !client.IsNotFound(err) {
			resp.Diagnostics.AddError("Cannot set the credential", err.Error())
			return
		}
	}
	newState, vaultID, err := r.set(ctx, plan, config)
	if err != nil {
		resp.Diagnostics.AddError("Cannot set the credential", err.Error())
		return
	}
	if moving {
		ov, err := findVault(ctx, r.client, "", old)
		if err == nil && ov != nil {
			err = r.client.DeleteCredential(ctx, ov.Name, state.Key.ValueString())
		}
		if err != nil && !client.IsNotFound(err) {
			detail := err.Error() + "\n\nNothing was changed. A service of the old vault that uses the credential stops the move: " +
				"to move both, apply with -replace=keystile_credential.NAME -replace=keystile_service.NAME."
			if undo := r.client.DeleteCredential(ctx, vault, key); undo != nil {
				detail = err.Error() + "\n\nThe credential is also left in " + vault + ": " + undo.Error()
			}
			resp.Diagnostics.AddError("Cannot delete the credential from the old vault", detail)
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
	resp.Diagnostics.Append(setVaultID(ctx, resp.Private, vaultID)...)
}

func (r *credentialResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state credentialModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	id, diags := getVaultID(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The vault may have been renamed outside Terraform since the last
	// refresh; a vault that is gone took its credentials with it.
	v, err := findVault(ctx, r.client, state.Vault.ValueString(), id)
	if err == nil && v != nil {
		err = r.client.DeleteCredential(ctx, v.Name, state.Key.ValueString())
	}
	if err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Cannot delete the credential", err.Error())
	}
}

func (r *credentialResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	vault, key, err := splitID(req.ID, "vault/KEY")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vault"), vault)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("key"), key)...)
}

// readOAuth puts the server's oauth fields in the state, keeping the
// configuration's spelling of the defaults, so that a change outside
// Terraform shows in the plan. A credential that is not OAuth on the server
// has no oauth block, and one that is OAuth no value.
func readOAuth(ctx context.Context, state *credentialModel, c *client.Credential) diag.Diagnostics {
	if c.OAuth == nil {
		state.OAuth = types.ObjectNull(oauthAttrTypes)
		return nil
	}
	state.Value = types.StringNull()
	old, diags := oauthOf(ctx, state.OAuth)
	if diags.HasError() {
		return diags
	}
	m := oauthModel{
		ClientSecretWO:        types.StringNull(),
		RefreshTokenWO:        types.StringNull(),
		RefreshTokenWOVersion: types.Int64Null(),
		TokenAuth:             types.StringNull(),
		Scopes:                types.StringNull(),
	}
	if old != nil {
		m.RefreshTokenWOVersion = old.RefreshTokenWOVersion
		m.TokenAuth = old.TokenAuth
		m.Scopes = old.Scopes
	}
	m.TokenURL = types.StringValue(c.OAuth.TokenURL)
	m.ClientID = types.StringValue(c.OAuth.ClientID)
	if !sameTokenAuth(m.TokenAuth, types.StringValue(c.OAuth.TokenAuth)) {
		m.TokenAuth = types.StringValue(c.OAuth.TokenAuth)
	}
	scopes := types.StringNull()
	if c.OAuth.Scopes != nil {
		scopes = types.StringValue(*c.OAuth.Scopes)
	}
	if !sameScopes(m.Scopes, scopes) {
		m.Scopes = scopes
	}
	state.OAuth, diags = oauthObject(ctx, m)
	return diags
}

// plainURL reports whether s has only the characters that a URL keeps as
// they are: no spaces, control characters, non-ASCII characters or ones
// such as < > " { } | \ ^ ` that get escaped.
func plainURL(s string) bool {
	for _, c := range []byte(s) {
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}", c) >= 0 {
			return false
		}
	}
	return true
}
