package provider

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

func strp(s string) *string { return &s }

func places(ps ...string) types.Set {
	vs := make([]attr.Value, len(ps))
	for i, p := range ps {
		vs[i] = types.StringValue(p)
	}
	return types.SetValueMust(types.StringType, vs)
}

func TestServiceInputBearer(t *testing.T) {
	m := serviceModel{
		Name:       types.StringValue("github"),
		Host:       types.StringValue("api.github.com"),
		Port:       types.Int64Value(443),
		PathPrefix: types.StringNull(),
		Enabled:    types.BoolValue(true),
		Auth: &authModel{
			Type:   types.StringValue("bearer"),
			Token:  types.StringValue("GITHUB_TOKEN"),
			Header: types.StringUnknown(),
			Prefix: types.StringUnknown(),
		},
		Substitutions: []substitutionModel{{
			Key:         types.StringValue("GITHUB_TOKEN"),
			Placeholder: types.StringValue("__gh__"),
			In:          places("query", "header"),
		}},
		SubstitutionHeaders:     types.ListValueMust(types.StringType, []attr.Value{types.StringValue("X-Api-Key")}),
		SubstitutionQueryParams: types.ListValueMust(types.StringType, []attr.Value{types.StringValue("key")}),
	}
	in, diags := serviceInput(context.Background(), m)
	if diags.HasError() {
		t.Fatal(diags)
	}
	got, _ := json.Marshal(in)
	want := `{"name":"github","host":"api.github.com","port":443,"path_prefix":null,` +
		`"auth":{"type":"bearer","token":"GITHUB_TOKEN"},` +
		`"substitutions":[{"key":"GITHUB_TOKEN","placeholder":"__gh__","in":["header","query"]}],` +
		`"substitution_headers":["X-Api-Key"],"substitution_query_params":["key"],"enabled":true}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestServiceInputHeadersAndNoSubstitutions(t *testing.T) {
	headers := types.MapValueMust(types.StringType, map[string]attr.Value{
		"X-Api-Key": types.StringValue("{{ API_KEY }}"),
	})
	m := serviceModel{
		Name:    types.StringValue("api"),
		Host:    types.StringValue("*.example.com"),
		Port:    types.Int64Null(),
		Enabled: types.BoolValue(false),
		Auth:    &authModel{Type: types.StringValue("headers"), Headers: headers},
	}
	in, diags := serviceInput(context.Background(), m)
	if diags.HasError() {
		t.Fatal(diags)
	}
	got, _ := json.Marshal(in)
	want := `{"name":"api","host":"*.example.com","port":null,"path_prefix":null,` +
		`"auth":{"type":"headers","headers":{"X-Api-Key":"{{ API_KEY }}"}},"substitutions":[],` +
		`"substitution_headers":[],"substitution_query_params":[],"enabled":false}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestServiceStateKeepsEquivalentValues(t *testing.T) {
	s := &client.Service{ServiceInput: client.ServiceInput{
		Name:       "github",
		Host:       "api.github.com",
		PathPrefix: strp("/v1/~me/"),
		Auth:       client.Auth{Type: "api_key", Key: "K", Header: strp("Authorization"), Prefix: strp("")},
		Enabled:    true,
	}}
	prev := serviceModel{
		Host:          types.StringValue("API.GitHub.com"),
		PathPrefix:    types.StringValue("/v1/%7eme/"),
		Substitutions: []substitutionModel{},
	}
	m := serviceState("prod", s, prev)
	if m.ID.ValueString() != "prod/github" {
		t.Errorf("id %s", m.ID)
	}
	if m.Host.ValueString() != "API.GitHub.com" {
		t.Errorf("host %s", m.Host)
	}
	if m.PathPrefix.ValueString() != "/v1/%7eme/" {
		t.Errorf("path_prefix %s", m.PathPrefix)
	}
	if m.Substitutions == nil || len(m.Substitutions) != 0 {
		t.Errorf("an empty list in the configuration stays empty: %v", m.Substitutions)
	}
	if m.Auth.Header.ValueString() != "Authorization" || m.Auth.Prefix.ValueString() != "" || !m.Auth.Token.IsNull() {
		t.Errorf("auth %+v", m.Auth)
	}
	if !m.Port.IsNull() {
		t.Errorf("port %s", m.Port)
	}
}

func TestServiceStateTakesChangedValues(t *testing.T) {
	s := &client.Service{ServiceInput: client.ServiceInput{
		Name:       "github",
		Host:       "api2.github.com",
		PathPrefix: strp("/v2/"),
		Auth:       client.Auth{Type: "basic", Username: "U"},
		Substitutions: []client.Substitution{
			{Key: "K", Placeholder: "__k__", In: []string{"header", "query"}},
		},
		SubstitutionHeaders: []string{"authorization"},
	}}
	prev := serviceModel{Host: types.StringValue("api.github.com"), PathPrefix: types.StringValue("/v1/")}
	m := serviceState("prod", s, prev)
	if m.Host.ValueString() != "api2.github.com" || m.PathPrefix.ValueString() != "/v2/" {
		t.Errorf("host %s path_prefix %s", m.Host, m.PathPrefix)
	}
	if !m.Auth.Password.IsNull() || !m.Auth.Header.IsNull() || m.Auth.Username.ValueString() != "U" {
		t.Errorf("auth %+v", m.Auth)
	}
	if len(m.Substitutions) != 1 || !m.Substitutions[0].In.Equal(places("query", "header")) {
		t.Errorf("substitutions %+v", m.Substitutions)
	}
	if !m.SubstitutionHeaders.Equal(types.ListValueMust(types.StringType, []attr.Value{types.StringValue("authorization")})) ||
		!m.SubstitutionQueryParams.Equal(types.ListValueMust(types.StringType, []attr.Value{})) {
		t.Errorf("names %s %s", m.SubstitutionHeaders, m.SubstitutionQueryParams)
	}
	if m.Enabled.ValueBool() {
		t.Errorf("enabled")
	}
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		"/v1/":        "/v1/",
		"/%7euser/":   "/~user/",
		"/a%2fb":      "/a%2Fb",
		"/%41%42":     "/AB",
		"/bad%zz":     "/bad%zz",
		"/end%4":      "/end%4",
		"/%e3%81%82/": "/%E3%81%82/",
		// A stray % pins the case that fuzzing found: %41 would make %7A,
		// which a second pass would decode again. Around a stray %, nothing
		// is decoded, as on the server, which refuses such a prefix.
		"/%7%41":         "/%7%41",
		"/a/%2%45%2%45/": "/a/%2%45%2%45/",
		"/bad%zz%41":     "/bad%zz%41",
	} {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
		if again := normalizePath(want); again != want {
			t.Errorf("normalizePath(%q) = %q, not idempotent", want, again)
		}
	}
}

func TestWellFormedPercent(t *testing.T) {
	for in, want := range map[string]bool{
		"/v1/":           true,
		"/a%2fb":         true,
		"/a%25":          true,
		"/bad%zz":        false,
		"/end%4":         false,
		"/end%":          false,
		"/%7%41":         false,
		"/a/%2%45%2%45/": false,
	} {
		var resp validator.StringResponse
		wellFormedPercent{}.ValidateString(context.Background(),
			validator.StringRequest{Path: path.Root("path_prefix"), ConfigValue: types.StringValue(in)}, &resp)
		if got := !resp.Diagnostics.HasError(); got != want {
			t.Errorf("%q: valid %v, want %v", in, got, want)
		}
	}
	var resp validator.StringResponse
	wellFormedPercent{}.ValidateString(context.Background(),
		validator.StringRequest{Path: path.Root("path_prefix"), ConfigValue: types.StringNull()}, &resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("null: %v", resp.Diagnostics)
	}
}

func TestValidateAuth(t *testing.T) {
	null := types.StringNull()
	base := func(ty string) authModel {
		return authModel{Type: types.StringValue(ty), Token: null, Username: null, Password: null,
			Key: null, Header: null, Prefix: null, Headers: types.MapNull(types.StringType)}
	}
	ok := base("bearer")
	ok.Token = types.StringValue("T")
	if d := validateAuth(ok); d.HasError() {
		t.Errorf("bearer with token: %v", d)
	}
	other := ok
	other.Username = types.StringValue("U")
	if d := validateAuth(other); !d.HasError() {
		t.Error("bearer with username passed")
	}
	if d := validateAuth(base("basic")); !d.HasError() {
		t.Error("basic without username passed")
	}
	unknown := base("api_key")
	unknown.Key = types.StringUnknown()
	unknown.Header = types.StringUnknown()
	if d := validateAuth(unknown); d.HasError() {
		t.Errorf("unknown values: %v", d)
	}
	if d := validateAuth(base("none")); d.HasError() {
		t.Errorf("none: %v", d)
	}
}
