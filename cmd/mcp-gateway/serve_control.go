// serve's side of design/adr/0044: on SIGHUP, take the operator's pending
// requests from the database -- reload the reloadable part of the
// configuration, re-dial one backend -- and answer each on its own row,
// with an operator row on the trail.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/control"
	"github.com/bunnyiesart/Gatte/internal/gateway"
	"github.com/bunnyiesart/Gatte/internal/quota"
	"github.com/bunnyiesart/Gatte/internal/reload"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// maxReloadReason bounds the reason of a (config reload) row; the full
// diff is in the request's answer.
const maxReloadReason = 4000

// signalActor is who a SIGHUP with no pending request is attributed to:
// the gateway itself, because the signal does not say who sent it.
const signalActor = "(gateway)"

// unknownActor is who a request that names nobody is attributed to. The
// management service always names the operator, so a request without one
// was written to the database by something else; it is still applied or
// refused like any other, and it still gets its row -- a change nobody is
// recorded for is the one the trail exists to catch.
const unknownActor = "(unknown)"

// announce is what serve does once it is built and before it serves: every
// request still pending from a previous process is answered as superseded
// by this restart -- which read the whole file and dials every backend --
// and this process records its pid, so the next request rings it.
func (s *serveStack) announce(ctx context.Context, logger *slog.Logger) {
	if s.control == nil {
		return
	}
	if pending, err := s.control.Pending(ctx); err != nil {
		logger.Error("mcp-gateway: the pending operator requests could not be read", slog.String("detail", err.Error()))
	} else {
		for _, r := range pending {
			res := adminapi.ServeRequest{Refusal: adminapi.RefusalSuperseded, Messages: []string{
				"The gateway restarted before answering this request. The restart read the whole configuration file and dials every backend, so there is nothing left to do."}}
			s.finish(ctx, logger, r, control.OutcomeRefused, res, "")
		}
	}
	p := control.Process{PID: os.Getpid(), Boot: s.boot, StartToken: processStartToken(os.Getpid())}
	if err := s.control.RecordProcess(ctx, p); err != nil {
		logger.Error("mcp-gateway: this process could not record its pid; `mcp-gateway reload` and `upstream redial` will not reach it (SIGHUP still reloads)",
			slog.String("detail", err.Error()))
	}
}

// handleControl answers every pending request, or reloads on behalf of
// the signal when there is none. It reports stop when the Gateway closed,
// and, when it ran a round, how long to rest before the next one (zero
// when it ran none).
func (s *serveStack) handleControl(ctx context.Context, logger *slog.Logger) (stop bool, next time.Duration) {
	var pending []control.Request
	if s.control != nil {
		var err error
		if pending, err = s.control.Pending(ctx); err != nil {
			logger.Error("mcp-gateway: SIGHUP: the pending operator requests could not be read; reloading on behalf of the signal",
				slog.String("detail", err.Error()))
		}
	}
	if len(pending) == 0 {
		pending = []control.Request{{Kind: control.KindReload, Actor: signalActor, Tag: "[signal]"}}
	}

	roundNeeded := false
	var redials []control.Request
	redialed := map[int64]bool{}
	// Stops and starts are reported after the round the same way, each with
	// whether it had a live connection when it was taken (design/adr/0074).
	var lifecycles []control.Request
	lifecycleConnected := map[int64]bool{}
	for _, r := range pending {
		switch r.Kind {
		case control.KindReload:
			outcome, res, reason := s.reloadConfig(ctx, logger)
			roundNeeded = roundNeeded || outcome == control.OutcomeApplied
			s.finish(ctx, logger, r, outcome, res, reason)
		case control.KindRedial:
			connected, err := s.gateway.Redial(ctx, r.Target)
			if err != nil {
				refusal := adminapi.RefusalNotServable
				switch {
				case errors.Is(err, gateway.ErrQuotaMisconfigured):
					refusal = adminapi.RefusalHeldBack
				case errors.Is(err, gateway.ErrClosed):
					return true, 0
				}
				res := adminapi.ServeRequest{Refusal: refusal, Messages: []string{"Nothing was dropped: " + err.Error()}}
				s.finish(ctx, logger, r, control.OutcomeRefused, res, fmt.Sprintf("refused (%s): %v", refusal, err))
				continue
			}
			redialed[r.ID] = connected
			redials = append(redials, r)
			roundNeeded = true
		case control.KindStop:
			// The durable hold is already in backend_stop (the management
			// service wrote it before filing). This marks the live connection
			// gone so a call in flight is answered as stopped at once; the round
			// then reads the hold, closes the container and keeps it stopped.
			connected, err := s.gateway.Stop(ctx, r.Target)
			if errors.Is(err, gateway.ErrClosed) {
				return true, 0
			}
			lifecycleConnected[r.ID] = connected
			lifecycles = append(lifecycles, r)
			roundNeeded = true
		case control.KindStart:
			// The hold is already cleared; a round brings the backend up by the
			// ADR-0024 dial rule, now that the stop no longer gates it.
			live, _, _ := s.gateway.BackendState(r.Target)
			lifecycleConnected[r.ID] = live
			lifecycles = append(lifecycles, r)
			roundNeeded = true
		case control.KindHoldApprove, control.KindHoldDeny:
			// A hold decision reaches the live registry, not the file or a
			// backend connection, so it needs no round (design/adr/0066): the
			// registry send is synchronous, and the blocked Dispatch goroutine
			// does the auditing and the mirror update.
			approve := r.Kind == control.KindHoldApprove
			var err error
			if approve {
				err = s.gateway.ApproveHold(r.Target, r.Actor)
			} else {
				err = s.gateway.DenyHold(r.Target, r.Actor)
			}
			if errors.Is(err, gateway.ErrHoldNotFound) {
				res := adminapi.ServeRequest{Refusal: adminapi.RefusalHoldNotPending, Messages: []string{
					"No hold with that id is still pending: it was already decided, expired, or the gateway restarted. Nothing changed."}}
				s.finishHoldDecision(ctx, logger, r, control.OutcomeRefused, res)
				continue
			}
			verb := "Approval"
			if !approve {
				verb = "Denial"
			}
			res := adminapi.ServeRequest{Messages: []string{
				verb + " delivered to the waiting call; the audit trail carries the decision, attributed to " + r.Actor + "."}}
			s.finishHoldDecision(ctx, logger, r, control.OutcomeApplied, res)
		default:
			res := adminapi.ServeRequest{Refusal: "unknown_kind", Messages: []string{fmt.Sprintf("This gateway does not know requests of kind %q.", r.Kind)}}
			s.finish(ctx, logger, r, control.OutcomeRefused, res, "refused: unknown kind")
		}
	}

	if roundNeeded {
		// One round out of turn: it re-dials what was marked, lists it
		// before it takes a call, and withholds what a new quota plan
		// leaves undeclared, as every round does.
		if next, stop = s.round(ctx, logger); stop {
			return true, 0
		}
	}
	for _, r := range redials {
		live, cause, _ := s.gateway.BackendState(r.Target)
		out := &adminapi.RedialOutcome{WasConnected: redialed[r.ID], Live: live, Cause: string(cause)}
		res := adminapi.ServeRequest{Redial: out}
		switch {
		case live:
			res.Messages = append(res.Messages, fmt.Sprintf("%s was dropped and dialled again, with the vault as it is now, and it is live.", r.Target))
		case !out.WasConnected:
			res.Messages = append(res.Messages, fmt.Sprintf("%s had no live connection; it was dialled and is not live yet (%s). The next round tries again.", r.Target, opDash(out.Cause)))
		default:
			res.Messages = append(res.Messages, fmt.Sprintf("%s was dropped; it is not live again yet (%s). The next round tries again, and its calls are answered as reconnecting meanwhile.", r.Target, opDash(out.Cause)))
		}
		reason := fmt.Sprintf("was connected: %t; live after the round: %t", out.WasConnected, live)
		if !live && out.Cause != "" {
			reason += " (" + out.Cause + ")"
		}
		s.finish(ctx, logger, r, control.OutcomeApplied, res, reason)
	}
	for _, r := range lifecycles {
		live, cause, _ := s.gateway.BackendState(r.Target)
		out := &adminapi.RedialOutcome{WasConnected: lifecycleConnected[r.ID], Live: live, Cause: string(cause)}
		res := adminapi.ServeRequest{Redial: out}
		switch {
		case r.Kind == control.KindStop && !live:
			res.Messages = append(res.Messages, fmt.Sprintf("%s is stopped: its container was removed and it stays stopped until it is started.", r.Target))
		case r.Kind == control.KindStop:
			res.Messages = append(res.Messages, fmt.Sprintf("%s was taken out of service but is still live (%s); the next round removes its container.", r.Target, opDash(out.Cause)))
		case live:
			res.Messages = append(res.Messages, fmt.Sprintf("%s was started, with the vault as it is now, and it is live.", r.Target))
		default:
			res.Messages = append(res.Messages, fmt.Sprintf("%s was started; it is not live yet (%s). The next round tries again.", r.Target, opDash(out.Cause)))
		}
		reason := fmt.Sprintf("was connected: %t; live after the round: %t", out.WasConnected, live)
		if !live && out.Cause != "" {
			reason += " (" + out.Cause + ")"
		}
		s.finish(ctx, logger, r, control.OutcomeApplied, res, reason)
	}
	return false, next
}

// quotaGate builds the request path's quota gate for plan: the counters
// it reserves from, joined to the caller's-own-use reader gatte.status
// answers from (design/adr/0042 item 3). Startup and a reload both build
// the gate here, so a reloaded gate cannot lose the reader and report
// every budget's use as unknown.
func (s *serveStack) quotaGate(plan *quota.Plan) (*quota.Gate, error) {
	gate, err := quota.NewGate(plan, s.quotaStore)
	if err != nil {
		return nil, err
	}
	return gate.WithSelf(s.quotaSelf), nil
}

// reloadConfig re-reads the file serve was started with and applies its
// reloadable part: the whole file is loaded and validated first, and
// nothing changes unless all of it is good.
func (s *serveStack) reloadConfig(ctx context.Context, logger *slog.Logger) (outcome string, res adminapi.ServeRequest, reason string) {
	refuse := func(refusal string, changes *adminapi.ReloadChanges, err error) (string, adminapi.ServeRequest, string) {
		// One line: an errors.Join (the quota check's) puts a newline
		// between its parts, and every reader of this text -- the CLI's
		// one-line print, the row's reason -- would run them together.
		detail := strings.ReplaceAll(err.Error(), "\n", "; ")
		logger.Error("mcp-gateway: configuration reload REFUSED; the policy in force is kept",
			slog.String("refusal", refusal), slog.String("detail", detail))
		return control.OutcomeRefused, adminapi.ServeRequest{Refusal: refusal, Reload: changes,
			Messages: []string{"Nothing changed; the roles, groups and quota in force are kept: " + detail}}, fmt.Sprintf("refused (%s): %s", refusal, detail)
	}
	if s.configPath == "" {
		return refuse(adminapi.RefusalInvalidConfig, nil, errors.New("this process has no configuration file path to re-read"))
	}
	next, err := config.Load(s.configPath)
	if err != nil {
		return refuse(adminapi.RefusalInvalidConfig, nil, err)
	}
	policy, err := next.ToAccessPolicy()
	if err != nil {
		return refuse(adminapi.RefusalInvalidConfig, nil, err)
	}
	plan, err := next.ToQuotaPlan()
	if err != nil {
		return refuse(adminapi.RefusalInvalidConfig, nil, err)
	}
	gate, err := s.quotaGate(plan)
	if err != nil {
		return refuse(adminapi.RefusalInvalidConfig, nil, err)
	}
	diff := reload.Diff(s.cfg, next, s.gateway.RoutedTools())
	changes := toAPIChanges(diff)
	if err := s.gateway.ApplyPolicy(ctx, policy, gate); err != nil {
		switch {
		case errors.Is(err, gateway.ErrQuotaMisconfigured):
			return refuse(adminapi.RefusalQuotaMismatch, changes, err)
		case errors.Is(err, gateway.ErrRegistryUnavailable):
			return refuse(adminapi.RefusalRegistryUnavailable, changes, err)
		default:
			return refuse(adminapi.RefusalInvalidConfig, changes, err)
		}
	}
	// Only the reloadable part moves: the rest stays what this process
	// booted with, so the next reload still says what needs a restart.
	applied := *s.cfg
	applied.Roles, applied.GroupToRole, applied.Quota = next.Roles, next.GroupToRole, next.Quota
	// The roles came from the file roles_file names now (design/adr/0050
	// §3), so the path in force is the one just read.
	applied.RolesFile = next.RolesFile
	s.cfg = &applied

	res = adminapi.ServeRequest{Reload: changes}
	if diff.Empty() {
		res.Messages = append(res.Messages, "The file was re-read and validated; nothing in [[role]], [group_to_role] or [quota] changed what anyone reaches.")
	} else {
		res.Messages = append(res.Messages, "Applied from the next call on. Clients that already listed their tools keep that list until they reconnect (Claude Code: /mcp); a call to a tool a role lost is refused at once.")
	}
	if len(diff.NotReloaded) > 0 {
		res.Warnings = append(res.Warnings, adminapi.Warning{Code: "not_reloaded",
			Message: "These keys differ from the file this process started with and are NOT in effect until a restart: " + strings.Join(diff.NotReloaded, ", ")})
		res.Messages = append(res.Messages, "NOT applied until a restart: "+strings.Join(diff.NotReloaded, ", ")+".")
	}
	logger.Info("mcp-gateway: configuration reloaded", slog.String("changes", reload.Summary(diff, maxReloadReason)))
	return control.OutcomeApplied, res, "applied: " + reload.Summary(diff, maxReloadReason)
}

// finish writes the operator row of a reload or a redial, then its answer.
// r.ID zero is the signal's own reload: it has a row and no request to
// answer. Hold decisions do NOT come through here: their trail row is the
// blocked Dispatch goroutine's (finishHoldDecision).
func (s *serveStack) finish(ctx context.Context, logger *slog.Logger, r control.Request, outcome string, res adminapi.ServeRequest, reason string) {
	now := time.Now().UTC()
	tool, target := admin.ConfigReload, admin.OperatorTarget
	switch r.Kind {
	case control.KindRedial:
		tool, target = admin.UpstreamRedial, r.Target
	case control.KindStop:
		tool, target = admin.UpstreamStop, r.Target
	case control.KindStart:
		tool, target = admin.UpstreamStart, r.Target
	}
	if reason == "" {
		reason = outcome
	}
	if r.Tag != "" {
		reason = r.Tag + " " + reason
	}
	if len(reason) > maxReloadReason+100 {
		n := maxReloadReason
		for n > 0 && !utf8.RuneStart(reason[n]) {
			n--
		}
		reason = reason[:n] + " ... (truncated)"
	}
	actor := r.Actor
	if strings.TrimSpace(actor) == "" {
		actor = unknownActor
	}
	rec := audit.Record{AnalystIdentity: actor, Tool: tool, TargetUpstream: target, Timestamp: now, Outcome: audit.OutcomeAllowed, Reason: reason}
	if outcome != control.OutcomeApplied {
		rec.Outcome = audit.OutcomeDenied
	}
	if s.audit != nil {
		if err := retryBusy(ctx, func() error { return s.audit.Record(ctx, rec) }); err != nil {
			res.Warnings = append(res.Warnings, adminapi.Warning{Code: adminapi.WarnAuditWriteFailed,
				Message: "The audit trail has no row for this: " + err.Error()})
			logger.Error("mcp-gateway: the operator row of a request was not recorded", slog.String("tool", tool), slog.String("detail", err.Error()))
		} else {
			res.Recorded = true
			res.Audit = &adminapi.OperatorRow{Identity: rec.AnalystIdentity, Tool: rec.Tool, Reason: rec.Reason, Timestamp: rec.Timestamp}
		}
	}
	s.finishControlResult(ctx, logger, r, outcome, res, now)
}

// finishHoldDecision writes a hold decision's answer and NO audit row.
//
// There is one writer of the trail (design/adr/0066, holds.go: "there is
// one writer of the trail"): the BLOCKED Dispatch goroutine writes the
// operator-attributed hold-decision row (auditHoldDecision) and mirrors the
// state when it wakes on the registry channel. If finish() ran here too,
// every decision would double-log, and the ErrHoldNotFound case -- where
// nothing was delivered and no goroutine woke -- would record a decision
// that never happened. So this path only writes the answer back onto the
// request row.
func (s *serveStack) finishHoldDecision(ctx context.Context, logger *slog.Logger, r control.Request, outcome string, res adminapi.ServeRequest) {
	s.finishControlResult(ctx, logger, r, outcome, res, time.Now().UTC())
}

// finishControlResult writes r's answer onto its request row. r.ID zero has
// no request to answer (the signal's own reload).
func (s *serveStack) finishControlResult(ctx context.Context, logger *slog.Logger, r control.Request, outcome string, res adminapi.ServeRequest, now time.Time) {
	if r.ID == 0 || s.control == nil {
		return
	}
	if res.Messages == nil {
		res.Messages = []string{}
	}
	body, err := json.Marshal(res)
	if err == nil {
		err = retryBusy(ctx, func() error { return s.control.Finish(ctx, r.ID, outcome, body, s.boot, now) })
	}
	if err != nil {
		logger.Error("mcp-gateway: the answer to an operator request could not be written; it stays pending until the next SIGHUP or restart",
			slog.Int64("request", r.ID), slog.String("detail", err.Error()))
	}
}

func toAPIChanges(c reload.Changes) *adminapi.ReloadChanges {
	out := &adminapi.ReloadChanges{Roles: []adminapi.RoleChange{}, Groups: []adminapi.GroupChange{}, Quota: []adminapi.QuotaChange{},
		FreeToolsChanged: c.FreeToolsChanged, NotReloaded: append([]string{}, c.NotReloaded...)}
	for _, r := range c.Roles {
		out.Roles = append(out.Roles, adminapi.RoleChange{Role: r.Role, Added: r.Added, Removed: r.Removed,
			Gained: append([]string{}, r.Gained...), Lost: append([]string{}, r.Lost...),
			GrantsAdded: r.GrantsAdded, GrantsRemoved: r.GrantsRemoved})
	}
	for _, g := range c.Groups {
		out.Groups = append(out.Groups, adminapi.GroupChange{Group: g.Group, From: g.From, To: g.To})
	}
	for _, q := range c.Quota {
		out.Quota = append(out.Quota, adminapi.QuotaChange{Account: q.Account, Change: q.Change, From: q.From, To: q.To})
	}
	return out
}
