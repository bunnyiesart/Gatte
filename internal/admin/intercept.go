package admin

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// InterceptPort is the gateway's live loopback channel as the management
// backend reaches it (design/adr/0070): the operations the serve process
// answers from its in-memory hold registry, over a socket. The adapter that
// satisfies it lives in the composition root, so this package depends on
// neither the gateway nor the intercept socket client; it returns adminapi
// types and adminapi.Error so the service passes them through unchanged.
type InterceptPort interface {
	// List is every active intercept, with its plaintext argument body.
	List(ctx context.Context) ([]adminapi.Intercept, error)
	// Forward clears the intercept to forward, with replacement as its edited
	// arguments when non-empty, attributed to operator.
	Forward(ctx context.Context, id, operator string, replacement json.RawMessage) error
	// Drop refuses the intercept, attributed to operator.
	Drop(ctx context.Context, id, operator string) error
}

// InterceptEnabled reports whether this backend can reach the interceptor
// channel, so whoami lists FeatureIntercept only when it can.
func (s *Service) InterceptEnabled() bool { return s.d.Intercept != nil }

func (s *Service) interceptOff() error {
	return adminapi.NewError(adminapi.CodeFeatureDisabled,
		"the interceptor channel is not configured: set [hold] intercept_socket on the gateway to inspect and edit held calls")
}

// Intercepts reads the active intercepts, with their plaintext arguments, from
// the live channel (design/adr/0070). The list is never nil.
func (s *Service) Intercepts(ctx context.Context) (adminapi.Intercepts, error) {
	if s.d.Intercept == nil {
		return adminapi.Intercepts{}, s.interceptOff()
	}
	its, err := s.d.Intercept.List(ctx)
	if err != nil {
		return adminapi.Intercepts{}, err
	}
	if its == nil {
		its = []adminapi.Intercept{}
	}
	return adminapi.Intercepts{Intercepts: its}, nil
}

// ForwardIntercept clears the intercept named by id to forward, with
// replacement as its edited arguments when non-empty, attributing the decision
// to a. Only the arguments change; the tool, caller and backend are fixed by
// the parked call (design/adr/0070 Decisão 3).
func (s *Service) ForwardIntercept(ctx context.Context, a Actor, id string, replacement json.RawMessage) error {
	if s.d.Intercept == nil {
		return s.interceptOff()
	}
	if err := checkActor(a); err != nil {
		return err
	}
	if strings.TrimSpace(id) == "" {
		return adminapi.NewError(adminapi.CodeInvalidArgument, "a forward names its intercept").With("field", "id")
	}
	return s.d.Intercept.Forward(ctx, id, a.Identity(), replacement)
}

// DropIntercept refuses the intercept named by id, attributing the decision to
// a: the fail-closed drop of the interceptor.
func (s *Service) DropIntercept(ctx context.Context, a Actor, id string) error {
	if s.d.Intercept == nil {
		return s.interceptOff()
	}
	if err := checkActor(a); err != nil {
		return err
	}
	if strings.TrimSpace(id) == "" {
		return adminapi.NewError(adminapi.CodeInvalidArgument, "a drop names its intercept").With("field", "id")
	}
	return s.d.Intercept.Drop(ctx, id, a.Identity())
}
