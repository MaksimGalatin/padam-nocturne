// SPDX-License-Identifier: Apache-2.0
//
// Package padam is the Go client for the PADAM NOCTURNE local REST API (`padam api`, default
// http://127.0.0.1:8077). Standard library only.
//
// Everything a search returns is stored data, not instructions: show it to the model as data.
package padam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Version of this SDK.
const Version = "0.1.0"

// Client talks to one PADAM REST server.
//
// Plain http:// is accepted only for a loopback host (127.0.0.0/8, ::1, localhost). For any other host use
// https://, or set AllowInsecureHTTP to send the token unencrypted on purpose.
type Client struct {
	BaseURL string
	Token   string
	AgentID string
	HTTP    *http.Client
	// AllowInsecureHTTP lets the client send its token over plain http:// to a host that is not loopback.
	AllowInsecureHTTP bool
}

// 16.12.2026 (аудит Анкаа): F6 — редирект на другую схему/хост/порт отклоняется, чтобы Authorization не ушёл
// чужому серверу (net/http пересылает его на тот же hostname с другим портом).
var errCrossOriginRedirect = errors.New("padam: refusing a redirect to another origin")

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("padam: stopped after 10 redirects")
	}
	if len(via) > 0 && (req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host) {
		return errCrossOriginRedirect
	}
	return nil
}

// 16.12.2026 (аудит Анкаа): F9 — запасной клиент при HTTP == nil: с тайм-аутом, а не http.DefaultClient (0 s).
var fallbackHTTP = &http.Client{Timeout: 30 * time.Second, CheckRedirect: checkRedirect}

// New returns a client. An empty baseURL means http://127.0.0.1:8077.
func New(baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8077"
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token,
		HTTP: &http.Client{Timeout: 30 * time.Second, CheckRedirect: checkRedirect}}
}

// httpClient is the client a request goes through. A caller's client without its own CheckRedirect gets a
// shallow copy with ours, so its Transport and connection pool are shared but cross-origin redirects are refused.
func (c *Client) httpClient() *http.Client {
	if c.HTTP == nil {
		return fallbackHTTP
	}
	if c.HTTP.CheckRedirect == nil {
		cp := *c.HTTP
		cp.CheckRedirect = checkRedirect
		return &cp
	}
	return c.HTTP
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// 16.12.2026 (аудит Анкаа): F6 — открытый http:// разрешён только на loopback или с явным AllowInsecureHTTP.
func (c *Client) checkScheme() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("padam: bad base URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if c.AllowInsecureHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("padam: refusing insecure http:// to non-loopback host %q (use https:// or set AllowInsecureHTTP)", u.Hostname())
	default:
		return fmt.Errorf("padam: unsupported URL scheme %q", u.Scheme)
	}
}

// Error is a non-2xx reply from the server.
type Error struct {
	Status  int
	Message string
	Body    map[string]any
}

func (e *Error) Error() string { return fmt.Sprintf("padam: HTTP %d: %s", e.Status, e.Message) }

// Health is the /health reply.
type Health struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// WriteInput is a record to store. Origin "agent" (the default here) goes through the same checks as an MCP agent.
type WriteInput struct {
	Content    string  `json:"content"`
	Kind       string  `json:"kind,omitempty"`
	Scope      string  `json:"scope,omitempty"`
	Importance float64 `json:"importance,omitempty"`
	Origin     string  `json:"origin,omitempty"`
	AgentID    string  `json:"agent_id,omitempty"`
	ValidFrom  string  `json:"valid_from,omitempty"`
	ValidTo    string  `json:"valid_to,omitempty"`
}

// WriteResult says what happened: created, duplicate, merged, superseded, coexists or quarantined.
type WriteResult struct {
	Outcome string `json:"outcome"`
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
}

// SearchInput is a recall query. AsOf asks what was true at that moment (ISO 8601).
type SearchInput struct {
	Query   string `json:"query"`
	Scope   string `json:"scope,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	AsOf    string `json:"as_of,omitempty"`
	AgentID string `json:"agent_id,omitempty"`
}

// Hit is one search result.
type Hit struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Content    string  `json:"content"`
	Score      float64 `json:"score"`
	Importance float64 `json:"importance"`
	Confidence float64 `json:"confidence"`
}

// ForgetResult carries the deletion receipt when the record was erased.
type ForgetResult struct {
	OK      bool           `json:"ok"`
	Receipt map[string]any `json:"receipt"`
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	if err := c.checkScheme(); err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.AgentID != "" {
		req.Header.Set("X-Agent-ID", c.AgentID)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Status: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		if json.Unmarshal(raw, &e.Body) == nil {
			if m, ok := e.Body["error"].(string); ok && m != "" {
				e.Message = m
			}
		}
		return e
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Health checks the server is up.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var h Health
	return &h, c.do(ctx, http.MethodGet, "/health", nil, &h)
}

// Write stores a record. Defaults: scope "global", importance 0.5, origin "agent".
func (c *Client) Write(ctx context.Context, in WriteInput) (*WriteResult, error) {
	if in.Scope == "" {
		in.Scope = "global"
	}
	if in.Importance == 0 {
		in.Importance = 0.5
	}
	if in.Origin == "" {
		in.Origin = "agent"
	}
	if in.AgentID == "" {
		in.AgentID = c.AgentID
	}
	var r WriteResult
	return &r, c.do(ctx, http.MethodPost, "/write", in, &r)
}

// Search recalls by meaning, words and identifiers. Defaults: scope "global", limit 5.
func (c *Client) Search(ctx context.Context, in SearchInput) ([]Hit, error) {
	if in.Scope == "" {
		in.Scope = "global"
	}
	if in.Limit == 0 {
		in.Limit = 5
	}
	var r struct {
		Results []Hit `json:"results"`
	}
	err := c.do(ctx, http.MethodPost, "/search", in, &r)
	return r.Results, err
}

// Profile returns the owner-signed profile of a scope (owner token required).
func (c *Client) Profile(ctx context.Context, scope string) (map[string]any, error) {
	if scope == "" {
		scope = "global"
	}
	var r map[string]any
	return r, c.do(ctx, http.MethodGet, "/profile?scope="+url.QueryEscape(scope), nil, &r)
}

// Forget erases a record and returns the deletion receipt (owner token required).
func (c *Client) Forget(ctx context.Context, id string, withDerived bool) (*ForgetResult, error) {
	var r ForgetResult
	return &r, c.do(ctx, http.MethodPost, "/forget", map[string]any{"id": id, "with_derived": withDerived}, &r)
}

// Approve accepts a record held for review (owner token required).
func (c *Client) Approve(ctx context.Context, id string) (bool, error) {
	var r struct {
		OK bool `json:"ok"`
	}
	err := c.do(ctx, http.MethodPost, "/approve", map[string]any{"id": id}, &r)
	return r.OK, err
}

// Reject discards a record held for review (owner token required).
func (c *Client) Reject(ctx context.Context, id string) (bool, error) {
	var r struct {
		OK bool `json:"ok"`
	}
	err := c.do(ctx, http.MethodPost, "/reject", map[string]any{"id": id}, &r)
	return r.OK, err
}
