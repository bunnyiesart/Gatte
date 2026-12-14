package admin

import (
	"context"
	"strings"

	"github.com/bunnyiesart/Gatte/internal/control"
	"github.com/bunnyiesart/Gatte/internal/holds"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// HoldReader is the offline mirror read of the pending-hold queue (ADR-0066
// Decisão 4): operational state, read without the serving process. The live
// registry is authoritative; this is the durable reflection.
type HoldReader interface {
	List(ctx context.Context) ([]holds.View, error)
}

// PendingHolds is the queue of parked sensitive calls, read from the mirror
// (design/adr/0066 Decisão 4). The list is never nil, so an empty queue is
// an empty array rather than a missing field.
func (s *Service) PendingHolds(ctx context.Context) (adminapi.PendingHolds, error) {
	if err := need(s.d.Holds != nil, "holds store"); err != nil {
		return adminapi.PendingHolds{}, err
	}
	rows, err := s.d.Holds.List(ctx)
	if err != nil {
		return adminapi.PendingHolds{}, s.storeErr("pending holds", err)
	}
	out := make([]adminapi.PendingHold, 0, len(rows))
	for _, v := range rows {
		out = append(out, adminapi.PendingHold{
			ID: v.ID, Subject: v.Subject, Tool: v.Tool, Upstream: v.Upstream,
			ArgsHash: v.ArgsHash, Created: v.Created, Deadline: v.Deadline,
		})
	}
	return adminapi.PendingHolds{Holds: out}, nil
}

// ApproveHold asks the running gateway process to clear the held call named
// by id to forward, attributing the decision to a. It reuses the serve-control
// path (design/adr/0044): the decision is a row serve takes on SIGHUP, which
// is also how a serve that is not running, or an id that is no longer pending,
// comes back cleanly -- the former as CodeServeNotRunning, the latter as the
// refused ServeRequest serve writes (RefusalHoldNotPending).
func (s *Service) ApproveHold(ctx context.Context, a Actor, id string) (adminapi.ServeRequest, error) {
	return s.holdDecision(ctx, a, control.KindHoldApprove, id)
}

// DenyHold asks the running gateway process to refuse the held call named by
// id, the fail-closed decision.
func (s *Service) DenyHold(ctx context.Context, a Actor, id string) (adminapi.ServeRequest, error) {
	return s.holdDecision(ctx, a, control.KindHoldDeny, id)
}

func (s *Service) holdDecision(ctx context.Context, a Actor, kind, id string) (adminapi.ServeRequest, error) {
	if err := checkActor(a); err != nil {
		return adminapi.ServeRequest{}, err
	}
	if strings.TrimSpace(id) == "" {
		return adminapi.ServeRequest{}, adminapi.NewError(adminapi.CodeInvalidArgument, "a hold decision names its hold").With("field", "id")
	}
	return s.fileRequest(ctx, a, control.Request{Kind: kind, Target: id})
}
