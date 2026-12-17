package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// clientFrom takes the client that the provider's Configure made.
func clientFrom(data any, diags *diag.Diagnostics) *client.Client {
	if data == nil {
		return nil
	}
	c, ok := data.(*client.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("Expected *client.Client, got %T.", data))
		return nil
	}
	return c
}

// splitID splits an import ID of the form "a/b".
func splitID(id, what string) (string, string, error) {
	a, b, ok := strings.Cut(id, "/")
	if !ok || a == "" || b == "" || strings.Contains(b, "/") {
		return "", "", fmt.Errorf("expected an ID of the form %s, got %q", what, id)
	}
	return a, b, nil
}

func optionalString(s *string) types.String {
	if s == nil {
		return types.StringNull()
	}
	return types.StringValue(*s)
}

func stringPointer(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

// oneOf validates that a string is one of a few values.
type oneOf []string

func (o oneOf) Description(_ context.Context) string {
	return "one of " + strings.Join(o, ", ")
}

func (o oneOf) MarkdownDescription(c context.Context) string { return o.Description(c) }

func (o oneOf) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	v := req.ConfigValue.ValueString()
	for _, x := range o {
		if v == x {
			return
		}
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid value",
		fmt.Sprintf("%q is not %s.", v, o.Description(context.Background())))
}

// wellFormedPercent validates that every % of a string is followed by two
// hex digits, as the server requires of a path prefix.
type wellFormedPercent struct{}

func (wellFormedPercent) Description(_ context.Context) string {
	return "every % followed by two hex digits; write a % as %25"
}

func (v wellFormedPercent) MarkdownDescription(c context.Context) string { return v.Description(c) }

func (v wellFormedPercent) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if p := req.ConfigValue.ValueString(); !wellFormedPath(p) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid path prefix",
			fmt.Sprintf("%q has a %% that two hex digits do not follow; write a %% as %%25.", p))
	}
}
