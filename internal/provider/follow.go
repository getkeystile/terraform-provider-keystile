package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/getkeystile/keystile/terraform-provider-keystile/internal/client"
)

// The Web API names objects by their names, which a person can change in the
// Web UI or with the API. The resources keep the IDs of the objects that they
// name, and find them again by ID when a name is gone, so that a rename
// outside Terraform is not taken for a deletion: Read puts the current names
// in the state, and Delete deletes what is there now. Only an object whose ID
// is gone has been deleted. The Web API has no paths with IDs, so looking up
// an ID goes through a list.

// findVault finds the vault with the name, or, when there is none or it has
// another ID, the vault with the ID. Either may be empty. It returns nil when
// there is no such vault.
func findVault(ctx context.Context, c *client.Client, name, id string) (*client.Vault, error) {
	if name != "" {
		v, err := c.GetVault(ctx, name)
		if err != nil && !client.IsNotFound(err) {
			return nil, err
		}
		if err == nil && (id == "" || v.ID == id) {
			return v, nil
		}
	}
	if id == "" {
		return nil, nil
	}
	vs, err := c.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	for i := range vs {
		if vs[i].ID == id {
			return &vs[i], nil
		}
	}
	return nil, nil
}

// findAgent is findVault for agents.
func findAgent(ctx context.Context, c *client.Client, name, id string) (*client.Agent, error) {
	if name != "" {
		a, err := c.GetAgent(ctx, name)
		if err != nil && !client.IsNotFound(err) {
			return nil, err
		}
		if err == nil && (id == "" || a.ID == id) {
			return a, nil
		}
	}
	if id == "" {
		return nil, nil
	}
	as, err := c.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	for i := range as {
		if as[i].ID == id {
			return &as[i], nil
		}
	}
	return nil, nil
}

// findService is findVault for the services of a vault.
func findService(ctx context.Context, c *client.Client, vault, name, id string) (*client.Service, error) {
	if name != "" {
		s, err := c.GetService(ctx, vault, name)
		if err != nil && !client.IsNotFound(err) {
			return nil, err
		}
		if err == nil && (id == "" || s.ID == id) {
			return s, nil
		}
	}
	if id == "" {
		return nil, nil
	}
	ss, err := c.ListServices(ctx, vault)
	if err != nil {
		return nil, err
	}
	for i := range ss {
		if ss[i].ID == id {
			return &ss[i], nil
		}
	}
	return nil, nil
}

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// getPrivate reads a JSON value of the private state into v; ok is false
// when there is none, as in a state written by an older provider or by an
// import.
func getPrivate(ctx context.Context, p privateGetter, key string, v any) (ok bool, diags diag.Diagnostics) {
	b, diags := p.GetKey(ctx, key)
	if diags.HasError() || len(b) == 0 {
		return false, diags
	}
	return json.Unmarshal(b, v) == nil, diags
}

func setPrivate(ctx context.Context, p privateSetter, key string, v any) diag.Diagnostics {
	b, err := json.Marshal(v)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Cannot keep the IDs in the private state", err.Error())
		return diags
	}
	return p.SetKey(ctx, key, b)
}

// The private state of the resources that name a vault: the vault's ID, as a
// JSON string.

const vaultIDKey = "vault_id"

func getVaultID(ctx context.Context, p privateGetter) (string, diag.Diagnostics) {
	var id string
	_, diags := getPrivate(ctx, p, vaultIDKey, &id)
	return id, diags
}

func setVaultID(ctx context.Context, p privateSetter, id string) diag.Diagnostics {
	return setPrivate(ctx, p, vaultIDKey, id)
}
