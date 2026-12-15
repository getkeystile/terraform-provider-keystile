package provider

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

type fakePrivate map[string][]byte

func (p fakePrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return p[key], nil
}

// TestCredentialMoveNeedsRefreshToken plans a change of an OAuth
// credential's vault, which fakeVaults knows by name and ID.
func TestCredentialMoveNeedsRefreshToken(t *testing.T) {
	ctx := context.Background()
	r := &credentialResource{client: fakeVaults(t)}
	var sr resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sr)
	s := sr.Schema
	empty := tftypes.NewValue(s.Type().TerraformType(ctx), nil)
	model := func(vault string, oauth bool, version int64) credentialModel {
		m := credentialModel{
			ID: types.StringValue(vault + "/TOKEN"), Vault: types.StringValue(vault), Key: types.StringValue("TOKEN"),
			Value: types.StringNull(), ValueWO: types.StringNull(), ValueWOVersion: types.Int64Null(),
			OAuth: types.ObjectNull(oauthAttrTypes), UpdatedAt: types.StringValue("2026-01-01T00:00:00Z"),
		}
		if !oauth {
			m.Value = types.StringValue("static")
			return m
		}
		o, d := oauthObject(ctx, oauthModel{
			TokenURL: types.StringValue("https://auth.example.com/token"), ClientID: types.StringValue("client"),
			TokenAuth: types.StringNull(), Scopes: types.StringNull(),
			ClientSecretWO: types.StringNull(), RefreshTokenWO: types.StringNull(),
			RefreshTokenWOVersion: types.Int64Value(version),
		})
		if d.HasError() {
			t.Fatal(d)
		}
		m.OAuth = o
		return m
	}
	id, err := json.Marshal("v1")
	if err != nil {
		t.Fatal(err)
	}
	private := fakePrivate{vaultIDKey: id}
	for _, tc := range []struct {
		name         string
		from, to     string
		oauth        bool
		fromV, toV   int64
		private      fakePrivate
		wantNewToken bool
	}{
		{"moved", "prod", "old", true, 1, 1, private, true},
		{"moved with a new token", "prod", "old", true, 1, 2, private, false},
		{"renamed", "prod", "next", true, 1, 1, private, false},
		{"to a vault not made yet", "prod", "new", true, 1, 1, private, false},
		{"no vault ID, as after an import", "prod", "old", true, 1, 1, fakePrivate{}, false},
		{"a static value", "prod", "old", false, 0, 0, private, false},
		{"the same vault", "next", "next", true, 1, 1, private, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tfsdk.State{Schema: s, Raw: empty}
			plan := tfsdk.Plan{Schema: s, Raw: empty}
			if d := state.Set(ctx, model(tc.from, tc.oauth, tc.fromV)); d.HasError() {
				t.Fatal(d)
			}
			if d := plan.Set(ctx, model(tc.to, tc.oauth, tc.toV)); d.HasError() {
				t.Fatal(d)
			}
			req := resource.ModifyPlanRequest{State: state, Plan: plan, Config: tfsdk.Config{Schema: s, Raw: plan.Raw}}
			resp := resource.ModifyPlanResponse{Plan: plan}
			r.modifyPlan(ctx, req, tc.private, &resp)
			got := false
			for _, d := range resp.Diagnostics.Errors() {
				if d.Summary() == "Set a new refresh token" {
					got = true
				} else {
					t.Errorf("unexpected error: %s: %s", d.Summary(), d.Detail())
				}
			}
			if got != tc.wantNewToken {
				t.Errorf("asks for a new refresh token: %v, want %v", got, tc.wantNewToken)
			}
		})
	}
}
