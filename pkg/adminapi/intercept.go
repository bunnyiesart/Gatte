package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// FeatureIntercept: GET /v1/intercepts and POST /v1/intercepts/{id}/forward
// |drop (design/adr/0070). The interceptor's inspect and modify-before-forward
// over the management socket. Listed only when the gateway's loopback
// intercept channel is configured ([hold] intercept_socket); without it, a
// held call is still approved or denied through FeatureHolds.
const FeatureIntercept = "intercept"

// MaxInterceptReplacementBytes bounds the edited argument body a forward may
// carry, matching the gateway's own cap (design/adr/0070 Decisão 3). The
// management socket raises its body limit by this for the forward route.
const MaxInterceptReplacementBytes = 1 << 20

// Intercept is one parked call with its plaintext argument body, as the
// interceptor serves it (design/adr/0070 Decisão 2). Unlike PendingHold, it
// carries the arguments: the console shows and edits them, and they are never
// persisted.
type Intercept struct {
	ID       string          `json:"id"`
	Subject  string          `json:"subject"`
	Tool     string          `json:"tool"`
	Upstream string          `json:"upstream"`
	Args     json.RawMessage `json:"args"`
	Created  time.Time       `json:"created"`
	Deadline time.Time       `json:"deadline"`
}

// Intercepts answers GET /v1/intercepts. The list is never nil.
type Intercepts struct {
	Intercepts []Intercept `json:"intercepts"`
}

// ForwardInterceptRequest is the body of a forward. An empty Replacement
// forwards the call unchanged; a non-empty one forwards it with those edited
// arguments (design/adr/0070 Decisão 3).
type ForwardInterceptRequest struct {
	Replacement json.RawMessage `json:"replacement,omitempty"`
}

// Intercepts reads the active intercepts, with their plaintext arguments, over
// the gateway's live loopback channel.
func (c *Client) Intercepts(ctx context.Context) (Intercepts, error) {
	var out Intercepts
	err := c.do(ctx, http.MethodGet, "/v1/intercepts", nil, nil, &out)
	return out, err
}

// ForwardIntercept clears the intercept named by id to forward, with
// replacement as its edited arguments when non-empty.
func (c *Client) ForwardIntercept(ctx context.Context, id string, replacement json.RawMessage) error {
	return c.do(ctx, http.MethodPost, "/v1/intercepts/"+url.PathEscape(id)+"/forward", nil,
		ForwardInterceptRequest{Replacement: replacement}, nil)
}

// DropIntercept refuses the intercept named by id, failing closed.
func (c *Client) DropIntercept(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/v1/intercepts/"+url.PathEscape(id)+"/drop", nil, struct{}{}, nil)
}
