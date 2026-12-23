package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bunnyiesart/Gatte/internal/gateway"
	"github.com/bunnyiesart/Gatte/internal/holds"
	"github.com/bunnyiesart/Gatte/internal/peercred"
)

// maxBody bounds a forward or drop request body read off the loopback socket.
// gateway.MaxReplacementBytes caps the replacement itself; this read bound must
// be large enough to READ any body the admin forward route accepts (its limit
// is MaxReplacementBytes + adminhttp.MaxBody = +64 KiB) PLUS this relay's own
// envelope (the operator field), so an oversize replacement reaches the gateway
// and is refused there with a clean ErrHoldBadReplacement (400) instead of
// being cut here into a generic 500. The gateway is the single source of truth
// for the replacement cap; this is only a read bound, kept strictly above the
// admin route's so nothing that passes the admin boundary is unreadable here.
const maxBody = gateway.MaxReplacementBytes + (128 << 10)

// readHeaderTimeout bounds how long a client may take to send headers, the
// one timeout a long-held response must not share.
const readHeaderTimeout = 5 * time.Second

// Holds is what the server needs of the live hold registry. The gateway
// satisfies it; the interface keeps this package testable with a fake and
// states exactly the three operations the channel exposes.
type Holds interface {
	// ActiveIntercepts is every parked call with its plaintext body.
	ActiveIntercepts() []holds.Active
	// ForwardHold clears the parked call to forward, with replacement as its
	// edited arguments when non-empty. It returns gateway.ErrHoldNotFound or
	// gateway.ErrHoldBadReplacement.
	ForwardHold(id, operator string, replacement json.RawMessage) error
	// DropHold refuses the parked call. It returns gateway.ErrHoldNotFound.
	DropHold(id, operator string) error
}

// Server answers the intercept channel over a loopback UNIX socket. Access is
// the operator socket's model: a peer is admitted only if it is root, the
// gateway's own service account, or a member of the operator group.
type Server struct {
	holds       Holds
	log         *slog.Logger
	serviceUID  uint32
	operatorGID *uint32
}

// Options configures a Server.
type Options struct {
	Holds Holds
	// ServiceUID is the gateway's service account, always admitted.
	ServiceUID uint32
	// OperatorGID, when set, is the group a non-root, non-service peer must
	// belong to. Nil admits only root and the service account.
	OperatorGID *uint32
	Log         *slog.Logger
}

// NewServer builds a Server.
func NewServer(o Options) *Server {
	log := o.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{holds: o.Holds, log: log, serviceUID: o.ServiceUID, operatorGID: o.OperatorGID}
}

// Serve answers on ln until ctx ends. Open connections are closed on the way
// out. ln must be a loopback UNIX socket gated to the operator group.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		ConnContext:       s.connContext,
	}
	var once sync.Once
	stop := make(chan struct{})
	shutdown := func() {
		once.Do(func() {
			close(stop)
			sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx)
			_ = srv.Close()
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			shutdown()
		case <-stop:
		}
	}()
	err := srv.Serve(ln)
	shutdown()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type peerKey struct{}

// peerInfo is the admit decision for one connection, taken once at accept so
// the credentials (and the pidfd they may hold) are released immediately.
type peerInfo struct{ admitted bool }

// connContext reads the peer's credentials once, at accept, and keeps only
// whether the peer is an operator: root, the service account, or a member of
// the operator group. A connection whose peer the kernel will not name fails
// closed.
func (s *Server) connContext(ctx context.Context, c net.Conn) context.Context {
	info := peerInfo{}
	if cred, err := peercred.Of(c); err == nil {
		info.admitted = cred.UID == 0 || cred.UID == s.serviceUID ||
			(s.operatorGID != nil && cred.HasGroup(*s.operatorGID))
		cred.Release()
	}
	return context.WithValue(ctx, peerKey{}, info)
}

// admits reports whether the connection's peer may use the channel.
func (s *Server) admits(ctx context.Context) bool {
	info, _ := ctx.Value(peerKey{}).(peerInfo)
	return info.admitted
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /intercepts", s.guard(s.list))
	mux.HandleFunc("POST /intercepts/{id}/forward", s.guard(s.forward))
	mux.HandleFunc("POST /intercepts/{id}/drop", s.guard(s.drop))
	return mux
}

// guard applies the checks every request passes: no browser request reaches
// this socket, and the peer must be an operator.
func (s *Server) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" {
			writeErr(w, http.StatusForbidden, codeForbidden, "a request carrying Origin or Cookie is a browser's and is refused")
			return
		}
		if !s.admits(r.Context()) {
			// A refused peer on this socket is a security signal worth a line:
			// the socket is gated to the operator group, so a refusal means
			// something reached it that the kernel would not vouch for.
			s.log.Warn("intercept: refused a peer that is not an operator", "method", r.Method, "path", r.URL.Path)
			writeErr(w, http.StatusForbidden, codeForbidden, "the connecting peer is not an operator")
			return
		}
		h(w, r)
	}
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request) {
	active := s.holds.ActiveIntercepts()
	out := make([]Intercept, 0, len(active))
	for _, a := range active {
		out = append(out, Intercept{
			ID: a.ID, Subject: a.Subject, Tool: a.Tool, Upstream: a.Upstream,
			Args: a.Args, Created: a.Created, Deadline: a.Deadline,
		})
	}
	writeJSON(w, http.StatusOK, listResponse{Intercepts: out})
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request) {
	var req forwardRequest
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Operator) == "" {
		writeErr(w, http.StatusBadRequest, codeBadRequest, "a forward names its operator")
		return
	}
	err := s.holds.ForwardHold(r.PathValue("id"), req.Operator, req.Replacement)
	s.writeDecision(w, err)
}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) {
	var req dropRequest
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Operator) == "" {
		writeErr(w, http.StatusBadRequest, codeBadRequest, "a drop names its operator")
		return
	}
	err := s.holds.DropHold(r.PathValue("id"), req.Operator)
	s.writeDecision(w, err)
}

// writeDecision maps a hold outcome to a status, so the one decision path has
// one error translation.
func (s *Server) writeDecision(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, struct{}{})
	case errors.Is(err, gateway.ErrHoldNotFound):
		writeErr(w, http.StatusNotFound, codeNotFound, "no active intercept with that id; it was decided, expired, or the gateway restarted")
	case errors.Is(err, gateway.ErrHoldBadReplacement):
		writeErr(w, http.StatusBadRequest, codeBadReplacement, "the edited arguments are not valid JSON")
	default:
		writeErr(w, http.StatusInternalServerError, codeBadRequest, "the decision could not be applied")
	}
}

// decode reads the JSON body into v under maxBody, refusing unknown fields. An
// absent body leaves v at its zero value.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeErr(w, http.StatusBadRequest, codeBadRequest, "the body could not be read or is too large")
		return false
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return true
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, codeBadRequest, "the body is not the expected JSON")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, codeBadRequest, "encoding the answer failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	b, _ := json.Marshal(errorBody{Code: code, Message: msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
