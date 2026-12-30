package adminhttp

import (
	"net/http"
	"strconv"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

// Route is one operation this backend serves, as api/admin.openapi.yaml
// names it. A contract test holds the two to each other.
type Route struct {
	Method      string
	Path        string
	OperationID string
	Sockets     []string
}

type handle func(s *Server, r *request) (int, any, error)

type route struct {
	Route
	h handle
}

// bodyLimit overrides MaxBody, by operation, for the routes whose body
// carries a document (design/adr/0050): an OpenAPI document, a roles file,
// a vault value. Each is the service's own bound times six, for JSON's
// worst-case escaping (\u00XX), plus the envelope; every other route
// keeps the 64 KiB of design/adr/0040 §4.
var bodyLimit = map[string]int64{
	"registerUpstream": 6*adminapi.MaxUpstreamDocumentBytes + MaxBody,
	"setSecret":        6*adminapi.MaxSecretValueBytes + MaxBody,
	"putRoles":         6*adminapi.MaxRolesTextBytes + MaxBody,
	// A forward's replacement is RAW JSON (not a JSON-escaped string), so it
	// does not need the 6x escaping headroom the documents above do: its bound
	// is one replacement plus the 64 KiB envelope. The loopback relay
	// (internal/intercept maxBody) is kept strictly ABOVE this, so any body
	// that passes here is readable there and an oversize replacement is refused
	// by the gateway's MaxReplacementBytes with a clean codeBadReplacement (400)
	// -- never read here and then cut to a 500 at the relay (design/adr/0070).
	"forwardIntercept": adminapi.MaxInterceptReplacementBytes + MaxBody,
}

var (
	opSock   = []string{adminapi.SocketOperator}
	accSock  = []string{adminapi.SocketAccounts}
	bothSock = []string{adminapi.SocketOperator, adminapi.SocketAccounts}
)

// table is every route. Read-only handlers ignore the actor; state changes
// pass it to the service, which records it.
var table = []route{
	{Route{"GET", "/v1/whoami", "whoAmI", bothSock}, whoami},
	{Route{"GET", "/v1/overview", "overview", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Overview(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/tools", "listTools", opSock}, func(s *Server, r *request) (int, any, error) {
		q := r.URL.Query()
		v, err := s.o.Service.ListTools(r.Context(), q.Get("server"), q.Get("show"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/tools/review", "reviewTool", opSock}, func(s *Server, r *request) (int, any, error) {
		q := r.URL.Query()
		v, err := s.o.Service.ReviewTool(r.Context(), q.Get("server"), q.Get("tool"))
		return 200, v, err
	}},
	{Route{"POST", "/v1/tools/approve", "approveTool", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.ApproveRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.ApproveTool(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/tools/review-set", "reviewToolSet", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.ReviewToolSet(r.Context(), r.URL.Query().Get("server"))
		return 200, v, err
	}},
	{Route{"POST", "/v1/tools/approve-set", "approveToolSet", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.ApproveSetRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.ApproveToolSet(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/tools/revoke", "revokeTool", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.ToolRef
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.RevokeTool(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/tools/clear", "clearTool", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.ToolRef
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.ClearTool(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/access/blocks", "listBlocks", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.ListBlocks(r.Context())
		return 200, v, err
	}},
	{Route{"POST", "/v1/access/block", "blockSubject", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.BlockRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Block(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/access/unblock", "unblockSubject", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.BlockRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Unblock(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/audit", "listAudit", opSock}, listAudit},
	{Route{"POST", "/v1/audit/verify", "verifyAudit", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.VerifyRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.VerifyAudit(r.Context(), req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/upstreams", "listUpstreams", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Upstreams(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/maintenance", "listMaintenance", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.ListMaintenance(r.Context())
		return 200, v, err
	}},
	{Route{"POST", "/v1/maintenance/on", "startMaintenance", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.MaintenanceRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.StartMaintenance(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/maintenance/off", "endMaintenance", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.MaintenanceTarget
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.EndMaintenance(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/reload", "reloadConfig", opSock}, func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Reload(r.Context(), r.actor)
		return 200, v, err
	}},
	{Route{"POST", "/v1/upstreams/redial", "redialUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.RedialRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Redial(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/upstreams/stop", "stopUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.RedialRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Stop(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/upstreams/start", "startUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.RedialRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Start(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/serve-requests/{id}", "serveRequest", opSock}, func(s *Server, r *request) (int, any, error) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "id must be a positive integer").With("field", "id")
		}
		v, err := s.o.Service.ServeRequest(r.Context(), id)
		return 200, v, err
	}},
	{Route{"GET", "/v1/holds", "pendingHolds", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.PendingHolds(r.Context())
		return 200, v, err
	}},
	{Route{"POST", "/v1/holds/{id}/approve", "approveHold", opSock}, func(s *Server, r *request) (int, any, error) {
		id := r.PathValue("id")
		if id == "" {
			return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "id must not be empty").With("field", "id")
		}
		v, err := s.o.Service.ApproveHold(r.Context(), r.actor, id)
		return 200, v, err
	}},
	{Route{"POST", "/v1/holds/{id}/deny", "denyHold", opSock}, func(s *Server, r *request) (int, any, error) {
		id := r.PathValue("id")
		if id == "" {
			return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "id must not be empty").With("field", "id")
		}
		v, err := s.o.Service.DenyHold(r.Context(), r.actor, id)
		return 200, v, err
	}},
	{Route{"GET", "/v1/intercepts", "listIntercepts", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Intercepts(r.Context())
		return 200, v, err
	}},
	{Route{"POST", "/v1/intercepts/{id}/forward", "forwardIntercept", opSock}, func(s *Server, r *request) (int, any, error) {
		id := r.PathValue("id")
		if id == "" {
			return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "id must not be empty").With("field", "id")
		}
		var req adminapi.ForwardInterceptRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		if err := s.o.Service.ForwardIntercept(r.Context(), r.actor, id, req.Replacement); err != nil {
			return 0, nil, err
		}
		return 200, struct{}{}, nil
	}},
	{Route{"POST", "/v1/intercepts/{id}/drop", "dropIntercept", opSock}, func(s *Server, r *request) (int, any, error) {
		id := r.PathValue("id")
		if id == "" {
			return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "id must not be empty").With("field", "id")
		}
		if err := s.o.Service.DropIntercept(r.Context(), r.actor, id); err != nil {
			return 0, nil, err
		}
		return 200, struct{}{}, nil
	}},
	{Route{"GET", "/v1/catalog", "catalogServers", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.CatalogServers(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/catalog/{name}", "resolveCatalogEntry", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.ResolveCatalogEntry(r.Context(), r.PathValue("name"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/quota", "quotaUsage", opSock}, func(s *Server, r *request) (int, any, error) {
		q := r.URL.Query()
		qq := adminapi.QuotaQuery{Analyst: q.Get("analyst"), Account: q.Get("account")}
		if v := q.Get("since"); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "since must be an RFC 3339 time").With("field", "since")
			}
			qq.Since = t
		}
		v, err := s.o.Service.Quota(r.Context(), qq)
		return 200, v, err
	}},
	{Route{"GET", "/v1/people", "people", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.People(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/people/roles", "peopleRoles", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.PeopleRoles(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/connect", "connect", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Connect(r.Context(), r.URL.Query().Get("username"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/connect/script", "connectScript", opSock}, func(s *Server, r *request) (int, any, error) {
		q := r.URL.Query()
		sc, err := s.o.Service.ConnectScript(r.Context(), q.Get("os"), q.Get("username"))
		if err != nil {
			return 0, nil, err
		}
		r.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		r.w.Header().Set("Content-Disposition", `attachment; filename="`+sc.Filename+`"`)
		r.w.WriteHeader(200)
		_, _ = r.w.Write([]byte(sc.Content))
		return 0, nil, nil
	}},
	// design/adr/0050: the console manages everything, behind [admin]
	// console_manages. The registry's operations are the operator
	// socket's (the service account owns the database); signing, the
	// vault and the roles file need root and are the accounts socket's.
	{Route{"GET", "/v1/upstreams/{name}", "getUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.GetUpstream(r.Context(), r.PathValue("name"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/upstreams/{name}/resources/history", "upstreamResourceHistory", opSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.UpstreamResourceHistory(r.Context(), r.PathValue("name"), r.URL.Query().Get("window"))
		return 200, v, err
	}},
	{Route{"POST", "/v1/upstreams", "registerUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.RegisterUpstreamRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.RegisterUpstream(r.Context(), r.actor, req)
		return 201, v, err
	}},
	{Route{"DELETE", "/v1/upstreams/{name}", "deregisterUpstream", opSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.DeregisterRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.DeregisterUpstream(r.Context(), r.actor, r.PathValue("name"), req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/upstreams/{name}/sign", "signUpstream", accSock}, func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.SignUpstream(r.Context(), r.actor, r.PathValue("name"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/secrets", "listSecrets", accSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.ListSecrets(r.Context(), r.actor)
		return 200, v, err
	}},
	{Route{"PUT", "/v1/secrets/{name}", "setSecret", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.SecretValue
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.SetSecret(r.Context(), r.actor, r.PathValue("name"), req)
		return 200, v, err
	}},
	{Route{"DELETE", "/v1/secrets/{name}", "deleteSecret", accSock}, func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.DeleteSecret(r.Context(), r.actor, r.PathValue("name"))
		return 200, v, err
	}},
	{Route{"GET", "/v1/roles", "getRoles", accSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.GetRoles(r.Context(), r.actor)
		return 200, v, err
	}},
	{Route{"PUT", "/v1/roles", "putRoles", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.RolesRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.PutRoles(r.Context(), r.actor, req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/groups", "assignableGroups", accSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.AssignableGroups(r.Context())
		return 200, v, err
	}},
	{Route{"GET", "/v1/accounts", "listAccounts", accSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Accounts(r.Context())
		return 200, v, err
	}},
	{Route{"POST", "/v1/accounts", "addAccount", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.NewAccount
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.AddAccount(r.Context(), r.actor, req)
		return 201, v, err
	}},
	{Route{"POST", "/v1/account-check", "checkAccount", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.AccountDraft
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.CheckAccount(r.Context(), req)
		return 200, v, err
	}},
	{Route{"GET", "/v1/accounts/{username}", "getAccount", accSock}, func(s *Server, r *request) (int, any, error) {
		v, err := s.o.Service.Account(r.Context(), r.PathValue("username"))
		return 200, v, err
	}},
	{Route{"POST", "/v1/accounts/{username}/groups", "setAccountGroups", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.GroupsRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.SetAccountGroups(r.Context(), r.actor, r.PathValue("username"), req)
		return 200, v, err
	}},
	{Route{"DELETE", "/v1/accounts/{username}", "deleteAccount", accSock}, func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.DeleteAccount(r.Context(), r.actor, r.PathValue("username"))
		return 200, v, err
	}},
	{Route{"POST", "/v1/accounts/{username}/offboard", "offboardAccount", accSock}, func(s *Server, r *request) (int, any, error) {
		var req adminapi.OffboardRequest
		if err := r.decode(&req); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.Offboard(r.Context(), r.actor, r.PathValue("username"), req)
		return 200, v, err
	}},
	{Route{"POST", "/v1/accounts/{username}/disable", "disableAccount", accSock}, setDisabled(true)},
	{Route{"POST", "/v1/accounts/{username}/enable", "enableAccount", accSock}, setDisabled(false)},
	{Route{"POST", "/v1/accounts/{username}/reset-password", "resetAccountPassword", accSock}, func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.ResetAccountPassword(r.Context(), r.actor, r.PathValue("username"))
		return 200, v, err
	}},
}

func setDisabled(disabled bool) handle {
	return func(s *Server, r *request) (int, any, error) {
		var none struct{}
		if err := r.decode(&none); err != nil {
			return 0, nil, err
		}
		v, err := s.o.Service.SetAccountDisabled(r.Context(), r.actor, r.PathValue("username"), disabled)
		return 200, v, err
	}
}

func whoami(s *Server, r *request) (int, any, error) {
	// A front asks for a feature, not a version.
	features := []string{adminapi.FeatureMaintenance, adminapi.FeatureBackendHealth, adminapi.FeatureToolReviewSet, adminapi.FeatureServeControl,
		adminapi.FeatureAuditFilters, adminapi.FeatureBlockUntil, adminapi.FeatureAccountDelete, adminapi.FeatureOffboard, adminapi.FeatureToolClear,
		adminapi.FeatureHolds}
	// Listed only when the configuration turns the operations on
	// (design/adr/0050 §1): "the console does not show the buttons".
	if s.o.Service.ConsoleManages() {
		features = append(features, adminapi.FeatureConsoleManages)
	}
	// And only where podman is (design/adr/0059 §3): never a broken button.
	if s.o.Service.OCIRegister() {
		features = append(features, adminapi.FeatureOCIRegister)
	}
	// The catalog import is sourced from the oci via and gated the same way:
	// the catalog ports wired AND podman present (design/adr/0067 §5).
	if s.o.Service.CatalogImport() {
		features = append(features, adminapi.FeatureCatalogImport)
	}
	// The interceptor's inspect and modify-before-forward, only when the
	// gateway's loopback channel is configured (design/adr/0070).
	if s.o.Service.InterceptEnabled() {
		features = append(features, adminapi.FeatureIntercept)
	}
	// Per-backend resource accounting, only where serve writes the samples
	// (design/adr/0072): the console draws the panel on this feature alone.
	if s.o.Service.ResourcesEnabled() {
		features = append(features, adminapi.FeatureBackendResources)
	}
	// The oci lifecycle actions, only where serve-control and podman are both
	// present and the configuration opts in (design/adr/0074 §5): the console
	// draws Stop/Start/Restart on this feature alone.
	if s.o.Service.OCILifecycle() {
		features = append(features, adminapi.FeatureOCILifecycle)
	}
	return 200, adminapi.WhoAmI{
		APIVersions:     []string{"v1"},
		ContractVersion: adminapi.ContractVersion,
		Features:        features,
		GatewayVersion:  s.o.GatewayVersion,
		Socket:          s.o.Socket,
		ConfigPath:      s.o.ConfigPath,
		Operator:        adminapi.Operator{UID: r.peer.uid, Name: r.peer.name, Identity: admin.OperatorIdentity(r.peer.name), Via: r.peer.via},
		Front:           r.front,
	}, nil
}

func listAudit(s *Server, r *request) (int, any, error) {
	q := r.URL.Query()
	aq := adminapi.AuditQuery{Subject: q.Get("subject"), Outcome: q.Get("outcome"), Source: q.Get("source"), Tool: q.Get("tool"), Server: q.Get("server")}
	for _, f := range []struct {
		name string
		dst  *int
	}{{"limit", &aq.Limit}, {"before", &aq.Before}} {
		if v := q.Get(f.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "%s must be a positive integer", f.name).With("field", f.name)
			}
			*f.dst = n
		}
	}
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"since", &aq.Since}, {"until", &aq.Until}} {
		if v := q.Get(f.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return 0, nil, adminapi.NewError(adminapi.CodeBadRequest, "%s must be an RFC 3339 time", f.name).With("field", f.name)
			}
			*f.dst = t
		}
	}
	v, err := s.o.Service.Audit(r.Context(), aq)
	return 200, v, err
}

// Routes lists every route served, on either socket.
func Routes() []Route {
	out := make([]Route, 0, len(table))
	for _, r := range table {
		out = append(out, r.Route)
	}
	return out
}

// routes builds this server's mux: every path of the table, dispatched by
// method, answering wrong_socket for the other socket's routes and
// unknown_route for anything else.
func (s *Server) routes() *http.ServeMux {
	byPath := map[string]map[string]route{}
	var order []string
	for _, r := range table {
		if byPath[r.Path] == nil {
			byPath[r.Path] = map[string]route{}
			order = append(order, r.Path)
		}
		byPath[r.Path][r.Method] = r
	}
	mux := http.NewServeMux()
	for _, path := range order {
		methods := byPath[path]
		mux.HandleFunc(path, func(w http.ResponseWriter, hr *http.Request) {
			rt, ok := methods[hr.Method]
			if !ok {
				writeErr(w, adminapi.NewError(adminapi.CodeMethodNotAllowed, "%s is not served on %s", hr.Method, hr.URL.Path))
				return
			}
			if !contains(rt.Sockets, s.o.Socket) {
				writeErr(w, adminapi.NewError(adminapi.CodeWrongSocket, "%s %s is served by the %s socket", hr.Method, path, rt.Sockets[0]).With("socket", rt.Sockets[0]))
				return
			}
			p := hr.Context().Value(peerKey{}).(*peer)
			front := hr.Header.Get(adminapi.FrontHeader)
			req := &request{Request: hr, w: w, peer: p, front: front, maxBody: bodyLimit[rt.OperationID],
				actor: admin.Actor{Name: p.name, Via: p.via, Front: front, Root: p.uid == 0, Operator: p.operator}}
			status, body, err := rt.h(s, req)
			if err != nil {
				writeErr(w, err)
				return
			}
			if status != 0 {
				writeJSON(w, status, body)
			}
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, hr *http.Request) {
		writeErr(w, adminapi.NewError(adminapi.CodeUnknownRoute, "no route %s %s in this backend (older backend, or wrong path)", hr.Method, hr.URL.Path))
	})
	return mux
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
