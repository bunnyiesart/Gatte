package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Client reaches the intercept channel over its loopback UNIX socket. It is
// used in-process by the CLI and by the management backend's proxy; both dial
// the socket serve opened, so the plaintext body never leaves memory for a
// store (ADR-0070 Decisão 2).
type Client struct {
	http *http.Client
}

// NewClient returns a Client dialing the socket at path. "http://unix" is a
// placeholder authority: the transport ignores it and dials the socket.
func NewClient(path string) *Client {
	return &Client{http: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}}
}

// List is every active intercept, with its plaintext argument body.
func (c *Client) List(ctx context.Context) ([]Intercept, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/intercepts", nil)
	if err != nil {
		return nil, err
	}
	var out listResponse
	if err := c.do(req, &out); err != nil {
		return nil, err
	}
	return out.Intercepts, nil
}

// Forward clears the intercept named by id to forward, with replacement as its
// edited arguments when non-empty, attributed to operator.
func (c *Client) Forward(ctx context.Context, id, operator string, replacement json.RawMessage) error {
	body, err := json.Marshal(forwardRequest{Operator: operator, Replacement: replacement})
	if err != nil {
		return err
	}
	return c.post(ctx, "/intercepts/"+id+"/forward", body)
}

// Drop refuses the intercept named by id, attributed to operator.
func (c *Client) Drop(ctx context.Context, id, operator string) error {
	body, err := json.Marshal(dropRequest{Operator: operator})
	if err != nil {
		return err
	}
	return c.post(ctx, "/intercepts/"+id+"/drop", body)
}

func (c *Client) post(ctx context.Context, path string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, nil)
}

// maxResponse bounds how much of a server ANSWER the client reads. This is a
// different, far larger bound than maxBody (the forward/drop REQUEST body): the
// List answer carries every active intercept's plaintext arguments, so its size
// is the whole hold registry, not one edited call. The channel is the gateway's
// own trusted loopback socket, so a generous ceiling is safe; it only exists so
// a legitimately large list is never silently truncated into an undecodable
// JSON array -- an answer past it is an explicit error, not a quiet cut. A var,
// not a const, only so a test can lower it to exercise the truncation-refusal
// path without producing a 64 MiB body.
var maxResponse int64 = 64 << 20

// do sends req, decodes a 2xx body into out (when non-nil), and maps an error
// status to a sentinel. A dial failure is ErrUnavailable: serve is not
// running, the interceptor is off, or the socket is unreachable.
func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Read one byte past the ceiling so a response AT the ceiling is caught as
	// truncated rather than decoded short (ADR-0070 Decisão 2: the operator must
	// never be shown a silently-shortened list of parked calls).
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if int64(len(data)) > maxResponse {
		return fmt.Errorf("intercept: the answer exceeded %d bytes; it was not decoded", maxResponse)
	}
	if resp.StatusCode/100 != 2 {
		return mapErr(resp.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("intercept: decoding the answer: %w", err)
	}
	return nil
}

// mapErr turns an error status and its body into a sentinel.
func mapErr(status int, data []byte) error {
	var e errorBody
	_ = json.Unmarshal(data, &e)
	switch e.Code {
	case codeNotFound:
		return ErrNotFound
	case codeBadReplacement:
		return ErrBadReplacement
	}
	msg := e.Message
	if msg == "" {
		msg = fmt.Sprintf("status %d", status)
	}
	return fmt.Errorf("intercept: %s", msg)
}
