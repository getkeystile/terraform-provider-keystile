package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// The service resource's model and its conversion to and from the API. The
// server normalizes some values (host case, percent-encodings in the path
// prefix, the order of substitution places); the conversion keeps what the
// configuration says when the server's value is the same after
// normalization, so that plans show no change.

type serviceModel struct {
	ID                      types.String        `tfsdk:"id"`
	Vault                   types.String        `tfsdk:"vault"`
	Name                    types.String        `tfsdk:"name"`
	Host                    types.String        `tfsdk:"host"`
	Port                    types.Int64         `tfsdk:"port"`
	PathPrefix              types.String        `tfsdk:"path_prefix"`
	Auth                    *authModel          `tfsdk:"auth"`
	Substitutions           []substitutionModel `tfsdk:"substitutions"`
	SubstitutionHeaders     types.List          `tfsdk:"substitution_headers"`
	SubstitutionQueryParams types.List          `tfsdk:"substitution_query_params"`
	Enabled                 types.Bool          `tfsdk:"enabled"`
}

type authModel struct {
	Type     types.String `tfsdk:"type"`
	Token    types.String `tfsdk:"token"`
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
	Key      types.String `tfsdk:"key"`
	Header   types.String `tfsdk:"header"`
	Prefix   types.String `tfsdk:"prefix"`
	Headers  types.Map    `tfsdk:"headers"`
}

type substitutionModel struct {
	Key         types.String `tfsdk:"key"`
	Placeholder types.String `tfsdk:"placeholder"`
	In          types.Set    `tfsdk:"in"`
}

// authAttributes are the attributes of auth that each type takes, the
// required ones first.
var authAttributes = map[string]struct{ required, optional []string }{
	"bearer":  {required: []string{"token"}},
	"basic":   {required: []string{"username"}, optional: []string{"password"}},
	"api_key": {required: []string{"key"}, optional: []string{"header", "prefix"}},
	"headers": {required: []string{"headers"}},
	"none":    {},
}

// validateAuth checks that auth sets the attributes of its type and no
// others: the server ignores the others, which would leave them out of the
// state and fail the apply.
func validateAuth(a authModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if a.Type.IsNull() || a.Type.IsUnknown() {
		return diags
	}
	ty := a.Type.ValueString()
	attrs, ok := authAttributes[ty]
	if !ok {
		return diags
	}
	values := map[string]attr.Value{
		"token": a.Token, "username": a.Username, "password": a.Password, "key": a.Key,
		"header": a.Header, "prefix": a.Prefix, "headers": a.Headers,
	}
	allowed := map[string]bool{}
	for _, n := range attrs.required {
		allowed[n] = true
		if values[n].IsNull() {
			diags.AddAttributeError(path.Root("auth").AtName(n), "Missing auth attribute",
				fmt.Sprintf("auth of type %s needs %s.", ty, n))
		}
	}
	for _, n := range attrs.optional {
		allowed[n] = true
	}
	for _, n := range []string{"token", "username", "password", "key", "header", "prefix", "headers"} {
		if !allowed[n] && !values[n].IsNull() && !values[n].IsUnknown() {
			diags.AddAttributeError(path.Root("auth").AtName(n), "Auth attribute of another type",
				fmt.Sprintf("auth of type %s does not take %s.", ty, n))
		}
	}
	return diags
}

func defaultPlaces() types.Set {
	return types.SetValueMust(types.StringType, []attr.Value{types.StringValue("header")})
}

// names is a list of strings from the plan; null or unknown is empty.
func names(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	out := []string{}
	if !l.IsNull() && !l.IsUnknown() {
		diags.Append(l.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func namesState(l []string) types.List {
	values := make([]attr.Value, 0, len(l))
	for _, n := range l {
		values = append(values, types.StringValue(n))
	}
	return types.ListValueMust(types.StringType, values)
}

// serviceInput is the API's form of the planned service.
func serviceInput(ctx context.Context, m serviceModel) (client.ServiceInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	in := client.ServiceInput{
		Name:          m.Name.ValueString(),
		Host:          m.Host.ValueString(),
		PathPrefix:    stringPointer(m.PathPrefix),
		Enabled:       m.Enabled.IsNull() || m.Enabled.IsUnknown() || m.Enabled.ValueBool(),
		Substitutions: []client.Substitution{},
	}
	in.SubstitutionHeaders = names(ctx, m.SubstitutionHeaders, &diags)
	in.SubstitutionQueryParams = names(ctx, m.SubstitutionQueryParams, &diags)
	if !m.Port.IsNull() && !m.Port.IsUnknown() {
		p := m.Port.ValueInt64()
		in.Port = &p
	}
	a := m.Auth
	if a == nil {
		a = &authModel{}
	}
	in.Auth = client.Auth{Type: a.Type.ValueString()}
	switch in.Auth.Type {
	case "bearer":
		in.Auth.Token = a.Token.ValueString()
	case "basic":
		in.Auth.Username = a.Username.ValueString()
		in.Auth.Password = stringPointer(a.Password)
	case "api_key":
		in.Auth.Key = a.Key.ValueString()
		in.Auth.Header = stringPointer(a.Header)
		in.Auth.Prefix = stringPointer(a.Prefix)
	case "headers":
		headers := map[string]string{}
		if !a.Headers.IsNull() && !a.Headers.IsUnknown() {
			diags.Append(a.Headers.ElementsAs(ctx, &headers, false)...)
		}
		in.Auth.Headers = headers
	}
	for _, s := range m.Substitutions {
		sub := client.Substitution{Key: s.Key.ValueString(), Placeholder: s.Placeholder.ValueString()}
		if !s.In.IsNull() && !s.In.IsUnknown() {
			diags.Append(s.In.ElementsAs(ctx, &sub.In, false)...)
			sort.Strings(sub.In)
		}
		in.Substitutions = append(in.Substitutions, sub)
	}
	return in, diags
}

// serviceState is the state for a service that the API returned, given the
// plan or the previous state.
func serviceState(vault string, s *client.Service, prev serviceModel) serviceModel {
	m := serviceModel{
		ID:         types.StringValue(vault + "/" + s.Name),
		Vault:      types.StringValue(vault),
		Name:       types.StringValue(s.Name),
		Host:       types.StringValue(s.Host),
		Port:       types.Int64Null(),
		PathPrefix: optionalString(s.PathPrefix),
		Enabled:    types.BoolValue(s.Enabled),

		SubstitutionHeaders:     namesState(s.SubstitutionHeaders),
		SubstitutionQueryParams: namesState(s.SubstitutionQueryParams),
	}
	if !prev.Host.IsNull() && strings.EqualFold(prev.Host.ValueString(), s.Host) {
		m.Host = prev.Host
	}
	if s.Port != nil {
		m.Port = types.Int64Value(*s.Port)
	}
	if s.PathPrefix != nil && !prev.PathPrefix.IsNull() &&
		normalizePath(prev.PathPrefix.ValueString()) == *s.PathPrefix {
		m.PathPrefix = prev.PathPrefix
	}
	auth := authState(s.Auth)
	m.Auth = &auth
	if len(s.Substitutions) == 0 {
		if prev.Substitutions != nil && len(prev.Substitutions) == 0 {
			m.Substitutions = []substitutionModel{}
		}
	} else {
		for _, sub := range s.Substitutions {
			places := make([]attr.Value, 0, len(sub.In))
			for _, p := range sub.In {
				places = append(places, types.StringValue(p))
			}
			m.Substitutions = append(m.Substitutions, substitutionModel{
				Key:         types.StringValue(sub.Key),
				Placeholder: types.StringValue(sub.Placeholder),
				In:          types.SetValueMust(types.StringType, places),
			})
		}
	}
	return m
}

func authState(a client.Auth) authModel {
	m := authModel{
		Type:     types.StringValue(a.Type),
		Token:    types.StringNull(),
		Username: types.StringNull(),
		Password: types.StringNull(),
		Key:      types.StringNull(),
		Header:   types.StringNull(),
		Prefix:   types.StringNull(),
		Headers:  types.MapNull(types.StringType),
	}
	switch a.Type {
	case "bearer":
		m.Token = types.StringValue(a.Token)
	case "basic":
		m.Username = types.StringValue(a.Username)
		m.Password = optionalString(a.Password)
	case "api_key":
		m.Key = types.StringValue(a.Key)
		m.Header = optionalString(a.Header)
		m.Prefix = optionalString(a.Prefix)
	case "headers":
		values := make(map[string]attr.Value, len(a.Headers))
		for k, v := range a.Headers {
			values[k] = types.StringValue(v)
		}
		m.Headers = types.MapValueMust(types.StringType, values)
	}
	return m
}

// wellFormedPath reports whether every % of s is followed by two hex digits
// (RFC 3986, section 2.1). The server refuses a path prefix that is not.
func wellFormedPath(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) {
			return false
		}
		if _, ok := hexValue(s[i+1]); !ok {
			return false
		}
		if _, ok := hexValue(s[i+2]); !ok {
			return false
		}
		i += 2
	}
	return true
}

// normalizePath is the server's normalization of a path prefix: it decodes
// percent-encoded unreserved characters and puts the hex digits of the other
// percent-encodings in upper case. A path that is not well formed is
// returned as it is, as the server does, so that normalizing twice changes
// nothing: decoding around a stray % could make a new encoding.
func normalizePath(s string) string {
	if !wellFormedPath(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			h, okh := hexValue(s[i+1])
			l, okl := hexValue(s[i+2])
			if okh && okl {
				c := byte(h*16 + l)
				if isUnreserved(c) {
					b.WriteByte(c)
				} else {
					b.WriteByte('%')
					b.WriteString(strings.ToUpper(s[i+1 : i+3]))
				}
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexValue(c byte) (int, bool) {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0'), true
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

func isUnreserved(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
