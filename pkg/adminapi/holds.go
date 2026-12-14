package adminapi

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// FeatureHolds: GET /v1/holds and POST /v1/holds/{id}/approve|deny
// (design/adr/0066), since 1.12.0. The pending-hold queue and the operator's
// decision on one parked sensitive call.
const FeatureHolds = "holds"

// RefusalHoldNotPending is a hold decision's refusal when no hold with that
// id is still pending: it was already decided, expired, or the gateway
// restarted (design/adr/0066). Nothing changed.
const RefusalHoldNotPending = "hold_not_pending"

// PendingHold is one sensitive call parked for an operator's decision. It
// never carries the plaintext arguments, only a hash of them: an acts-tool's
// arguments carry IOCs and case data (design/adr/0066 Decisão 4).
type PendingHold struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject"`
	Tool     string    `json:"tool"`
	Upstream string    `json:"upstream"`
	ArgsHash string    `json:"args_hash"`
	Created  time.Time `json:"created"`
	Deadline time.Time `json:"deadline"`
}

// PendingHolds answers GET /v1/holds.
type PendingHolds struct {
	Holds []PendingHold `json:"holds"`
}

// PendingHolds reads the queue of parked sensitive calls, offline from the
// serving process (the durable mirror, design/adr/0066 Decisão 4).
func (c *Client) PendingHolds(ctx context.Context) (PendingHolds, error) {
	var out PendingHolds
	err := c.do(ctx, http.MethodGet, "/v1/holds", nil, nil, &out)
	return out, err
}

// ApproveHold clears the held call named by id to forward. The answer is a
// ServeRequest, as reload and redial are: a hold that is no longer pending
// comes back as a refused one (RefusalHoldNotPending).
func (c *Client) ApproveHold(ctx context.Context, id string) (ServeRequest, error) {
	var out ServeRequest
	err := c.do(ctx, http.MethodPost, "/v1/holds/"+url.PathEscape(id)+"/approve", nil, struct{}{}, &out)
	return out, err
}

// DenyHold refuses the held call named by id, the fail-closed decision.
func (c *Client) DenyHold(ctx context.Context, id string) (ServeRequest, error) {
	var out ServeRequest
	err := c.do(ctx, http.MethodPost, "/v1/holds/"+url.PathEscape(id)+"/deny", nil, struct{}{}, &out)
	return out, err
}
