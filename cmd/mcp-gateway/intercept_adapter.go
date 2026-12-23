package main

// interceptAdapter wires the gateway's loopback intercept client
// (internal/intercept) to the management service's InterceptPort
// (design/adr/0070). It lives in the composition root so neither the admin
// package nor its socket depends on the gateway: this is the one place that
// knows both the intercept client's types and errors and the adminapi ones,
// and it translates between them.

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/intercept"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// interceptPortFor reads the configured intercept-socket path once and builds
// the port, or returns nil when the config cannot be read or names no socket
// (the feature is then off, and whoami omits it).
func interceptPortFor(loadCfg func() (*config.Config, error)) admin.InterceptPort {
	cfg, err := loadCfg()
	if err != nil {
		return nil
	}
	return newInterceptPort(cfg.Hold.InterceptSocket)
}

type interceptAdapter struct{ c *intercept.Client }

var _ admin.InterceptPort = interceptAdapter{}

// newInterceptPort builds the port over the socket at path, or returns nil
// when no path is configured, which leaves the interceptor feature off.
func newInterceptPort(path string) admin.InterceptPort {
	if path == "" {
		return nil
	}
	return interceptAdapter{c: intercept.NewClient(path)}
}

func (a interceptAdapter) List(ctx context.Context) ([]adminapi.Intercept, error) {
	its, err := a.c.List(ctx)
	if err != nil {
		return nil, mapInterceptErr(err)
	}
	out := make([]adminapi.Intercept, 0, len(its))
	for _, it := range its {
		out = append(out, adminapi.Intercept{
			ID: it.ID, Subject: it.Subject, Tool: it.Tool, Upstream: it.Upstream,
			Args: it.Args, Created: it.Created, Deadline: it.Deadline,
		})
	}
	return out, nil
}

func (a interceptAdapter) Forward(ctx context.Context, id, operator string, replacement json.RawMessage) error {
	return mapInterceptErr(a.c.Forward(ctx, id, operator, replacement))
}

func (a interceptAdapter) Drop(ctx context.Context, id, operator string) error {
	return mapInterceptErr(a.c.Drop(ctx, id, operator))
}

// mapInterceptErr turns a channel error into the adminapi.Error the socket
// returns, so a front sees a typed refusal rather than a raw message.
func mapInterceptErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, intercept.ErrNotFound):
		return adminapi.NewError(adminapi.CodeNotFound, "no active intercept with that id; it was decided, expired, or the gateway restarted")
	case errors.Is(err, intercept.ErrBadReplacement):
		return adminapi.NewError(adminapi.CodeInvalidArgument, "the edited arguments are not valid JSON")
	case errors.Is(err, intercept.ErrUnavailable):
		return adminapi.NewError(adminapi.CodeServeNotRunning, "the interceptor channel is unreachable: is the gateway running with [hold] intercept_socket set?")
	default:
		return adminapi.NewError(adminapi.CodeInternal, "%v", err)
	}
}
