// Package client calls the keystile Web API. It is written by hand against
// docs/openapi.yaml and covers what the provider needs.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client calls one keystile server with an API token.
type Client struct {
	endpoint   string
	token      string
	httpClient *http.Client
	userAgent  string
}

// New returns a client for the server at endpoint, such as
// http://127.0.0.1:14321.
func New(endpoint, token, userAgent string) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("endpoint %q is not an http or https URL", endpoint)
	}
	return &Client{
		endpoint:   strings.TrimRight(endpoint, "/"),
		token:      token,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		userAgent:  userAgent,
	}, nil
}

// Error is an error response of the API.
type Error struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("keystile API: HTTP %d", e.Status)
	}
	return fmt.Sprintf("keystile API: %s (HTTP %d)", e.Message, e.Status)
}

// IsNotFound tells whether err is a 404 from the API.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		e := &Error{Status: resp.StatusCode}
		_ = json.Unmarshal(data, e)
		return e
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("keystile API: %s %s: %w", method, path, err)
	}
	return nil
}

func (c *Client) getText(ctx context.Context, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+path, nil)
	if err != nil {
		return "", err
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", &Error{Status: resp.StatusCode}
	}
	return string(data), nil
}

type page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// all collects every page of a list.
func all[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var items []T
	cursor := ""
	for {
		q := url.Values{"limit": {"1000"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var p page[T]
		if err := c.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &p); err != nil {
			return nil, err
		}
		items = append(items, p.Items...)
		if p.NextCursor == nil || *p.NextCursor == "" {
			return items, nil
		}
		cursor = *p.NextCursor
	}
}

func seg(s string) string { return url.PathEscape(s) }

// Vaults

type Vault struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	UnmatchedHostPolicy string    `json:"unmatched_host_policy"`
	ProposalsEnabled    bool      `json:"proposals_enabled"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type VaultInput struct {
	Name                string `json:"name,omitempty"`
	UnmatchedHostPolicy string `json:"unmatched_host_policy,omitempty"`
	ProposalsEnabled    *bool  `json:"proposals_enabled,omitempty"`
}

func (c *Client) CreateVault(ctx context.Context, in VaultInput) (*Vault, error) {
	var v Vault
	return &v, c.do(ctx, http.MethodPost, "/api/v1/vaults", in, &v)
}

func (c *Client) ListVaults(ctx context.Context) ([]Vault, error) {
	return all[Vault](ctx, c, "/api/v1/vaults")
}

func (c *Client) GetVault(ctx context.Context, name string) (*Vault, error) {
	var v Vault
	return &v, c.do(ctx, http.MethodGet, "/api/v1/vaults/"+seg(name), nil, &v)
}

func (c *Client) UpdateVault(ctx context.Context, name string, in VaultInput) (*Vault, error) {
	var v Vault
	return &v, c.do(ctx, http.MethodPatch, "/api/v1/vaults/"+seg(name), in, &v)
}

func (c *Client) DeleteVault(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/vaults/"+seg(name), nil, nil)
}

// Credentials

type Credential struct {
	Key       string           `json:"key"`
	Type      string           `json:"type"`
	OAuth     *CredentialOAuth `json:"oauth,omitempty"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// CredentialOAuth is what the API shows of an OAuth credential: never the
// refresh token, the client secret or the access token.
type CredentialOAuth struct {
	TokenURL  string  `json:"token_url"`
	ClientID  string  `json:"client_id"`
	TokenAuth string  `json:"token_auth"`
	Scopes    *string `json:"scopes"`
	Stopped   bool    `json:"stopped"`
}

// OAuthInput sets an OAuth credential. The server refreshes the access token
// with RefreshToken before it stores the credential.
type OAuthInput struct {
	TokenURL     string  `json:"token_url"`
	ClientID     string  `json:"client_id"`
	TokenAuth    *string `json:"token_auth,omitempty"`
	ClientSecret *string `json:"client_secret,omitempty"`
	Scopes       *string `json:"scopes,omitempty"`
	RefreshToken string  `json:"refresh_token"`
}

func (c *Client) SetCredential(ctx context.Context, vault, key, value string) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vaults/"+seg(vault)+"/credentials/"+seg(key),
		map[string]string{"value": value}, nil)
}

func (c *Client) SetOAuthCredential(ctx context.Context, vault, key string, in OAuthInput) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vaults/"+seg(vault)+"/credentials/"+seg(key),
		map[string]OAuthInput{"oauth": in}, nil)
}

// GetCredential finds a credential's key and times; the API never returns
// values. It returns an *Error with status 404 if there is none.
func (c *Client) GetCredential(ctx context.Context, vault, key string) (*Credential, error) {
	cs, err := all[Credential](ctx, c, "/api/v1/vaults/"+seg(vault)+"/credentials")
	if err != nil {
		return nil, err
	}
	for i := range cs {
		if cs[i].Key == key {
			return &cs[i], nil
		}
	}
	return nil, &Error{Status: http.StatusNotFound, Code: "not_found",
		Message: fmt.Sprintf("credential %s not found in vault %s", key, vault)}
}

func (c *Client) DeleteCredential(ctx context.Context, vault, key string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/vaults/"+seg(vault)+"/credentials/"+seg(key), nil, nil)
}

// Services

// Auth is the auth of a service. Type is bearer, basic, api_key, headers or
// none; the other fields belong to one of the types.
type Auth struct {
	Type     string            `json:"type"`
	Token    string            `json:"token,omitempty"`
	Username string            `json:"username,omitempty"`
	Password *string           `json:"password,omitempty"`
	Key      string            `json:"key,omitempty"`
	Header   *string           `json:"header,omitempty"`
	Prefix   *string           `json:"prefix,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
}

type Substitution struct {
	Key         string   `json:"key"`
	Placeholder string   `json:"placeholder"`
	In          []string `json:"in,omitempty"`
}

type ServiceInput struct {
	Name                    string         `json:"name"`
	Host                    string         `json:"host"`
	Port                    *int64         `json:"port"`
	PathPrefix              *string        `json:"path_prefix"`
	Auth                    Auth           `json:"auth"`
	Substitutions           []Substitution `json:"substitutions"`
	SubstitutionHeaders     []string       `json:"substitution_headers"`
	SubstitutionQueryParams []string       `json:"substitution_query_params"`
	Enabled                 bool           `json:"enabled"`
}

type Service struct {
	ServiceInput
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (c *Client) CreateService(ctx context.Context, vault string, in ServiceInput) (*Service, error) {
	var s Service
	return &s, c.do(ctx, http.MethodPost, "/api/v1/vaults/"+seg(vault)+"/services", in, &s)
}

func (c *Client) ListServices(ctx context.Context, vault string) ([]Service, error) {
	return all[Service](ctx, c, "/api/v1/vaults/"+seg(vault)+"/services")
}

func (c *Client) GetService(ctx context.Context, vault, name string) (*Service, error) {
	var s Service
	return &s, c.do(ctx, http.MethodGet, "/api/v1/vaults/"+seg(vault)+"/services/"+seg(name), nil, &s)
}

func (c *Client) ReplaceService(ctx context.Context, vault, name string, in ServiceInput) (*Service, error) {
	var s Service
	return &s, c.do(ctx, http.MethodPut, "/api/v1/vaults/"+seg(vault)+"/services/"+seg(name), in, &s)
}

func (c *Client) DeleteService(ctx context.Context, vault, name string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/vaults/"+seg(vault)+"/services/"+seg(name), nil, nil)
}

// Agents

type Agent struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AgentInput struct {
	Name        string  `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
}

func (c *Client) CreateAgent(ctx context.Context, in AgentInput) (*Agent, error) {
	var a Agent
	return &a, c.do(ctx, http.MethodPost, "/api/v1/agents", in, &a)
}

func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	return all[Agent](ctx, c, "/api/v1/agents")
}

func (c *Client) GetAgent(ctx context.Context, name string) (*Agent, error) {
	var a Agent
	return &a, c.do(ctx, http.MethodGet, "/api/v1/agents/"+seg(name), nil, &a)
}

func (c *Client) UpdateAgent(ctx context.Context, name string, in AgentInput) (*Agent, error) {
	var a Agent
	return &a, c.do(ctx, http.MethodPatch, "/api/v1/agents/"+seg(name), in, &a)
}

func (c *Client) DeleteAgent(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/agents/"+seg(name), nil, nil)
}

// Access of agents to vaults

func (c *Client) Grant(ctx context.Context, agent, vault string) error {
	return c.do(ctx, http.MethodPut, "/api/v1/agents/"+seg(agent)+"/vaults/"+seg(vault), nil, nil)
}

func (c *Client) RevokeGrant(ctx context.Context, agent, vault string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/agents/"+seg(agent)+"/vaults/"+seg(vault), nil, nil)
}

// AgentVaults lists the vaults that the agent has access to. A missing agent
// gives an *Error with status 404.
func (c *Client) AgentVaults(ctx context.Context, agent string) ([]Vault, error) {
	return all[Vault](ctx, c, "/api/v1/agents/"+seg(agent)+"/vaults")
}

// Members of vaults. A user in a path is its ID or its email.

type Member struct {
	UserID    string    `json:"user_id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

type memberInput struct {
	Role string `json:"role"`
}

// SetMember adds the user to the vault, or changes the user's role there.
func (c *Client) SetMember(ctx context.Context, vault, user, role string) (*Member, error) {
	var m Member
	return &m, c.do(ctx, http.MethodPut, "/api/v1/vaults/"+seg(vault)+"/members/"+seg(user), memberInput{Role: role}, &m)
}

func (c *Client) GetMember(ctx context.Context, vault, user string) (*Member, error) {
	var m Member
	return &m, c.do(ctx, http.MethodGet, "/api/v1/vaults/"+seg(vault)+"/members/"+seg(user), nil, &m)
}

// RemoveMember also revokes the sessions and run tokens that the user made on
// the vault.
func (c *Client) RemoveMember(ctx context.Context, vault, user string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/vaults/"+seg(vault)+"/members/"+seg(user), nil, nil)
}

// Users

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	InstanceRole string    `json:"instance_role"`
	CreatedAt    time.Time `json:"created_at"`
}

// ListUsers needs the token of an owner.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	return all[User](ctx, c, "/api/v1/users")
}

// CA

// CACertificate is the PEM of the CA that signs the proxy's certificates.
func (c *Client) CACertificate(ctx context.Context) (string, error) {
	return c.getText(ctx, "/api/v1/ca.pem")
}
