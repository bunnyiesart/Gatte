// Package httpapi is the client-facing HTTP adapter for the Gateway
// Endpoint: it serves MCP over streamable HTTP and is the only surface an
// analyst's MCP client ever touches.
//
// It is therefore the boundary where an attacker meets this system, and
// everything below is written from that assumption. Three properties carry
// the weight:
//
//  1. **Every request is authenticated on its own.** The SDK handler runs in
//     Stateless mode, which neither reads nor sets Mcp-Session-Id, so there
//     is no session that could be mistaken for authentication. This is
//     required by design/adr/0008 ("ID de sessao nunca vale como
//     autenticacao"), not a preference; see [Config].
//
//  2. **The credential is read from `Authorization: Bearer` and nowhere
//     else.** Not a query parameter, not a custom header, not a cookie. A
//     credential in a URL lands in access logs, proxy logs and browser
//     history, and cannot be recalled from any of them. See [bearerToken].
//
//  3. **Internal errors do not cross the wire.** The errors this gateway
//     raises internally are deliberately informative -- access.Policy's
//     forbidden error names the caller's `sub` claim, the quarantine's
//     names the route -- because the audit trail and the operator's log
//     need that. A caller gets a fixed, constant string per failure class
//     and nothing else. See errors.go.
//
// Per the ports & adapters split this project follows, the domain packages
// (internal/gateway, internal/access) contain no reference to HTTP; this
// package is where HTTP lives and it is deliberately thin -- it
// authenticates, it maps errors, and it delegates every decision that
// matters to the Gateway it was given.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bunnyiesart/Gatte/internal/access"
	"github.com/bunnyiesart/Gatte/internal/gateway"
)

// MetadataPath is the well-known path of the OAuth 2.0 Protected Resource
// Metadata document (RFC 9728 section 3).
//
// When Config.Resource carries a path -- "https://gw.example.internal/mcp" --
// RFC 9728 section 3.1 says the metadata lives at that path *appended* to
// the well-known prefix ("/.well-known/oauth-protected-resource/mcp"). This
// handler serves both that computed location and the bare prefix, because
// clients in the wild reach for either and the document is public discovery
// metadata: serving it twice costs nothing and reveals nothing.
const MetadataPath = "/.well-known/oauth-protected-resource"

// defaultServerName and defaultServerVersion identify this gateway to MCP
// clients in the initialize handshake when Config does not.
const (
	defaultServerName    = "mcp-gateway"
	defaultServerVersion = "0.0.0"
)

// Config carries everything the Handler needs. Gateway, Verifier, Policy,
// Resource and AuthorizationServers are required: like gateway.Config, this
// type holds no infrastructure of its own and cannot invent a safe default
// for a missing one. A missing port is a wiring bug at startup, and the
// alternative is discovering it during an incident.
type Config struct {
	// Gateway is the Gateway Endpoint whose tools are served. Its
	// ListTools/Dispatch pair is the only way this package reaches an
	// upstream, and it re-authorizes every dispatch independently of the
	// per-identity filtering done here (see [Handler.getServer]).
	Gateway *gateway.Gateway

	// Verifier turns a bearer token into an access.Identity. It is the only
	// thing that can authenticate a request. Required.
	Verifier access.TokenVerifier

	// Policy is the same access.Policy the Gateway holds.
	//
	// It is used here for one thing only: naming the caller's roles in the
	// operational log, so an operator reading "this analyst saw 4 tools" can
	// see which role produced that. It is NEVER the authorization decision
	// on this path -- that stays inside the Gateway, where ListTools and
	// Dispatch consult it in the same order. Duplicating the decision here
	// would be a second implementation of it, free to drift.
	Policy *access.Policy
	// CurrentPolicy, when set, is read instead of Policy for that log line:
	// the Gateway's policy is swapped by a reload (design/adr/0044), and a
	// log naming the roles of the file the process booted with would name
	// roles that no longer exist. Optional.
	CurrentPolicy func() *access.Policy

	// Resource is this gateway's resource identifier: the absolute URI that
	// RFC 8707 resource indicators name and that RFC 9728 metadata
	// advertises, e.g. "https://gw.example.internal/mcp".
	//
	// It should be the same value configured as the OIDC verifier's expected
	// audience. This package cannot check that -- Verifier is an opaque
	// interface by design -- so it is stated here as an operator's
	// obligation.
	Resource string

	// AuthorizationServers are the issuer identifiers of the IdP(s) that may
	// mint tokens for this resource, advertised in the metadata document so
	// a compliant client can discover where to get a token. At least one is
	// required: a 401 pointing at a metadata document that names no
	// authorization server sends the client nowhere.
	AuthorizationServers []string

	// ScopesSupported is optional. When non-empty it is advertised as
	// scopes_supported in the RFC 9728 metadata and as the scope parameter
	// of every 401's challenge (RFC 6750 section 3), which is where an MCP
	// client that has no scope configured takes the scope to request
	// (design/adr/0042 item 1). Each entry must be an RFC 6749 scope-token.
	ScopesSupported []string

	// Contact is the operator's one-line "who to ask" for analysts, put in
	// the server instructions and in the body of the 403 a refused account
	// gets (design/adr/0042 item 3). Optional; validated by config.
	Contact string

	// BackendNotes are the operator's one-line descriptions of backends,
	// by registry name, put in the server instructions of a caller who has
	// at least one tool of that backend registered (design/adr/0042 item
	// 3). Optional; validated by config, and New refuses a set whose
	// instructions would not fit under the client's cut.
	BackendNotes map[string]string

	// Now is the clock for the memory of what each subject was listed.
	// Optional; defaults to time.Now.
	Now func() time.Time

	// ServerName and ServerVersion identify this gateway to MCP clients in
	// the initialize handshake. Optional.
	ServerName    string
	ServerVersion string

	// Logger receives the operational detail the client is deliberately not
	// told: which token failed and why, which identity was refused which
	// tool, the Go error behind a 500. Optional; defaults to slog.Default().
	//
	// Nothing written here ever contains a bearer token.
	Logger *slog.Logger

	// AllowInsecureResourceURLs permits http:// (non-loopback) values in
	// Resource and AuthorizationServers.
	//
	// It exists for a deployment that terminates TLS somewhere this process
	// cannot see and still, wrongly, wants to advertise an http:// identity.
	// It is off by default because advertising an http:// resource
	// identifier is an instruction to clients to send bearer tokens in
	// cleartext. Loopback addresses are exempt without this flag, for local
	// development.
	AllowInsecureResourceURLs bool
}

// Handler serves MCP over streamable HTTP for authenticated callers, plus
// the unauthenticated RFC 9728 metadata document.
//
// It is safe for concurrent use and is meant to be long-lived: one per
// process, wrapped in whatever TLS-terminating server the deployment runs.
//
// # Routing
//
// Two GET/HEAD paths (see [MetadataPath]) serve the metadata document
// without authentication. Every other request -- any method, any path --
// goes through authentication and then to the MCP handler. That "everything
// else" default is deliberate: a path this handler does not recognise must
// not become an unauthenticated hole, so the safe answer to an unknown path
// is the authenticated one.
type Handler struct {
	gateway  *gateway.Gateway
	verifier access.TokenVerifier
	policy   *access.Policy
	current  func() *access.Policy
	log      *slog.Logger

	// metadata is the pre-rendered RFC 9728 document. Rendered once at
	// construction: it never varies by caller, and a document built per
	// request is a document that can be made to vary by caller.
	metadata []byte
	// metadataPaths are the paths metadata is served from, computed per RFC
	// 9728 section 3.1.
	metadataPaths []string
	// profilePrefix is the path prefix a profile-scoped connection addresses:
	// the resource's own path plus "/p/", e.g. "/mcp/p/" (design/adr/0069).
	// A request whose path begins with it names a containment profile in the
	// segment that follows; every other path is the unscoped endpoint and
	// serves the caller's full role union, unchanged.
	profilePrefix string
	// metadataProfilePrefix is the well-known prefix of a profile URL's RFC
	// 9728 discovery path: MetadataPath + the resource path + "/p/". A client
	// connecting to ".../mcp/p/triage" fetches
	// ".../.well-known/oauth-protected-resource/mcp/p/triage" and is served the
	// same document, which advertises the single parent resource -- so one
	// token and one audience cover every profile (design/adr/0069). Only one
	// further segment is matched, so a lookalike like ".../mcp/extra" is not a
	// metadata path and still requires authentication.
	metadataProfilePrefix string
	// challenge is the single WWW-Authenticate value every 401 carries. See
	// [Handler.rejectUnauthenticated].
	challenge string

	// contact and notes are the operator's lines for the instructions
	// (design/adr/0042 item 3); contact also closes the refused account's
	// 403.
	contact string
	notes   map[string]string
	// listed is which tools each subject has been listed, so a tool pulled
	// mid-session answers "no longer available to you" (ADR-0042 item 2).
	listed *listedTools
	now    func() time.Time

	// impl identifies this gateway in the MCP initialize handshake.
	impl *mcp.Implementation
	// mcpHandler is the SDK's streamable HTTP handler, in Stateless mode.
	mcpHandler http.Handler
}

var _ http.Handler = (*Handler)(nil)

// New validates cfg and returns a Handler ready to serve.
func New(cfg Config) (*Handler, error) {
	var missing []string
	if cfg.Gateway == nil {
		missing = append(missing, "Gateway")
	}
	if cfg.Verifier == nil {
		missing = append(missing, "Verifier")
	}
	if cfg.Policy == nil {
		missing = append(missing, "Policy")
	}
	if strings.TrimSpace(cfg.Resource) == "" {
		missing = append(missing, "Resource")
	}
	if len(cfg.AuthorizationServers) == 0 {
		missing = append(missing, "AuthorizationServers")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("httpapi: missing required config: %s", strings.Join(missing, ", "))
	}

	resource, err := resourceIdentifier(strings.TrimSpace(cfg.Resource), cfg.AllowInsecureResourceURLs)
	if err != nil {
		return nil, fmt.Errorf("httpapi: Resource: %w", err)
	}
	servers := make([]string, 0, len(cfg.AuthorizationServers))
	for _, raw := range cfg.AuthorizationServers {
		issuer, err := resourceIdentifier(strings.TrimSpace(raw), cfg.AllowInsecureResourceURLs)
		if err != nil {
			return nil, fmt.Errorf("httpapi: AuthorizationServers: %w", err)
		}
		servers = append(servers, issuer.String())
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	name := cfg.ServerName
	if strings.TrimSpace(name) == "" {
		name = defaultServerName
	}
	version := cfg.ServerVersion
	if strings.TrimSpace(version) == "" {
		version = defaultServerVersion
	}

	for _, scope := range cfg.ScopesSupported {
		if !isScopeToken(scope) {
			return nil, fmt.Errorf("httpapi: ScopesSupported: %q is not an RFC 6749 scope-token", scope)
		}
	}
	notes := make(map[string]string, len(cfg.BackendNotes))
	for name, note := range cfg.BackendNotes {
		notes[name] = note
	}
	if n := instructionsLength(instructionsText(cfg.Contact, notes, slices.Sorted(maps.Keys(notes)))); n > MaxInstructionsLength {
		return nil, fmt.Errorf("httpapi: the server instructions with every backend note would be %d characters, over the %d a client keeps: shorten analyst.contact or analyst.backend_notes", n, MaxInstructionsLength)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	doc := protectedResourceMetadata{
		Resource:             resource.String(),
		AuthorizationServers: servers,
		ScopesSupported:      slices.Clone(cfg.ScopesSupported),
		// Declared explicitly, and it is not decoration: it tells a client,
		// in the discovery document itself, that this resource server reads
		// the credential from the header and will not look at a query
		// parameter or a form body (RFC 6750 sections 2.2 and 2.3).
		BearerMethodsSupported: []string{"header"},
	}
	rendered, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("httpapi: rendering protected resource metadata: %w", err)
	}

	h := &Handler{
		gateway:               cfg.Gateway,
		verifier:              cfg.Verifier,
		policy:                cfg.Policy,
		current:               cfg.CurrentPolicy,
		log:                   logger,
		metadata:              rendered,
		metadataPaths:         metadataPathsFor(resource),
		profilePrefix:         strings.TrimSuffix(resource.Path, "/") + "/p/",
		metadataProfilePrefix: MetadataPath + strings.TrimSuffix(resource.Path, "/") + "/p/",
		challenge:             challengeFor(resource, cfg.ScopesSupported),
		contact:               cfg.Contact,
		notes:                 notes,
		listed:                newListedTools(),
		now:                   now,
		impl:                  &mcp.Implementation{Name: name, Version: version},
	}

	// Stateless is required, not a preference.
	//
	// A stateless streamable handler neither reads nor sets Mcp-Session-Id
	// and builds a throwaway session per request. That removes the thing
	// design/adr/0008 forbids outright: a session identifier that, once
	// issued, would let a later request in without a token. Here there is no
	// such identifier -- getServer runs on every POST, off an Identity that
	// this handler verified for that POST, so a caller whose token expires
	// or whose role is revoked is refused by their next request rather than
	// by the end of a session that nobody bounded.
	//
	// The cost is real and accepted: no server->client requests, and GET and
	// DELETE return 405. Neither is needed to serve tools, and neither is
	// worth a credential-free code path.
	h.mcpHandler = mcp.NewStreamableHTTPHandler(h.getServer, &mcp.StreamableHTTPOptions{
		Stateless: true,
		Logger:    logger,
		// Explicit rather than the SDK's default (design/adr/0035): a limit
		// this gateway states is one a reviewer can see, and one an SDK
		// upgrade cannot move. The SDK answers 413 over it.
		MaxRequestBodyBytes: MaxRequestBodyBytes,
	})

	return h, nil
}

// ServeHTTP implements http.Handler.
//
// The order is the security property: metadata (public) is answered before
// anything else, then the request is authenticated, and only then is
// anything delegated to the MCP handler. Nothing below the authentication
// step runs for a caller this handler could not identify.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Contains a panic in this request (design/adr/0035). net/http would
	// recover it too, but by dropping the connection with nothing on the
	// trail; here the caller gets the constant 500 and the trail a row.
	// The tool handler runs in an SDK goroutine this does not cover --
	// Dispatch and dispatchTool contain their own.
	var who *gateway.Caller
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			h.containRequestPanic(w, r, who, v)
		}
	}()

	if h.isMetadataPath(r.URL.Path) {
		h.serveMetadata(w, r)
		return
	}

	// Resolved once, here, and carried from this point on. Deriving it
	// again further in would be a second opinion about which address to
	// believe, and the whole difficulty of sourceAddress is that there is
	// exactly one right answer and several plausible wrong ones.
	source := sourceAddress(r)

	id, admitted, ok := h.authenticate(w, r, source)
	if !ok {
		return
	}
	// From here on the request runs on the context AdmitCaller returned,
	// which carries its blocklist answer: the tool list and the dispatch
	// below reuse it rather than read again (design/adr/0031 §2).
	r = r.WithContext(admitted)

	// The containment profile this connection addresses, from the URL path
	// (design/adr/0069). Resolved after authentication so an unknown profile
	// name is never an unauthenticated oracle for which profiles exist. An
	// addressed-but-undefined profile is refused here -- never allowed to fall
	// back to the caller's full role union, which is the leak profiles close.
	profile, malformed := h.profileFromPath(r.URL.Path)
	if malformed || (profile != "" && !h.rolePolicy().HasProfile(profile)) {
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "httpapi: request named an unknown profile",
			slog.String("subject", id.Subject),
			slog.String("source", source),
		)
		writeGeneric(w, classNotFound)
		return
	}

	c := gateway.Caller{Identity: id, SourceAddress: source, Profile: profile}
	who = &c

	// The caller's tool list is resolved here, before delegating, for two
	// reasons. It makes getServer total -- it cannot fail, so it never has
	// to decide what a failure should be served as. And it gives a broken
	// Tool Quarantine an honest HTTP status: gateway.ListTools fails the
	// whole call rather than returning a short list precisely so that "no
	// tools" and "the approval store is down" do not look the same to an
	// operator, and answering 200 with an empty list here would throw that
	// distinction away at the last hop.
	tools, err := h.gateway.ListToolsInProfile(r.Context(), id, profile)
	if errors.Is(err, gateway.ErrUnknownProfile) {
		// A reload dropped the profile between the HasProfile check above and
		// this list (design/adr/0044). The same 404 an addressed-but-undefined
		// profile gets, not a 503: the endpoint the client named no longer
		// exists, and it is not a transient backend fault.
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "httpapi: selected profile is no longer defined",
			slog.String("subject", id.Subject),
			slog.String("source", source),
		)
		writeGeneric(w, classNotFound)
		return
	}
	if err != nil {
		// Every failure here, after admission, is one 503 with one body
		// (design/adr/0041 item 8): the suspension and an unreadable
		// approval store must not be told apart by a caller who may hold no
		// grant at all, and the client shows the body to the model and the
		// user, whose first sentence says it is temporary.
		h.log.LogAttrs(r.Context(), slog.LevelError, "httpapi: request failed",
			slog.String("subject", id.Subject),
			slog.String("doing", "listing tools for caller"),
			slog.String("class", "service-unavailable"),
			slog.String("detail", err.Error()),
		)
		writeServiceUnavailable(w)
		return
	}

	h.log.DebugContext(r.Context(), "httpapi: authenticated request",
		slog.String("subject", id.Subject),
		slog.String("source", source),
		slog.Any("roles", roleNames(h.rolePolicy(), id)),
		slog.Int("tools", len(tools)),
	)

	ctx := context.WithValue(r.Context(), callerContextKey{}, &caller{gwCaller: c, tools: tools})
	h.mcpHandler.ServeHTTP(w, r.WithContext(ctx))
}

// MaxRequestBodyBytes is the largest request body the MCP endpoint reads
// (design/adr/0035). One MiB: a tools/call is a name and a few query
// arguments, so this is orders of magnitude above real traffic, and a
// quarter of the SDK's own default.
const MaxRequestBodyBytes int64 = 1 << 20

// containRequestPanic answers and records a panic recovered in ServeHTTP.
//
// Only an authenticated request gets a trail row. Before authentication
// there is no subject to attribute it to, and a panic an anonymous caller
// can trigger at will would make an unbounded trail writer out of the
// ceiling ADR-0027 put on that path; the log line is the record there.
func (h *Handler) containRequestPanic(w http.ResponseWriter, r *http.Request, who *gateway.Caller, v any) {
	if who == nil {
		h.log.ErrorContext(r.Context(), "httpapi: recovered a panic before authentication; answered with the generic 500",
			slog.String("source", sourceAddress(r)),
			slog.String("panic_type", fmt.Sprintf("%T", v)),
			slog.String("stack", string(debug.Stack())),
		)
	} else {
		h.gateway.RecordPanic(r.Context(), *who, "", false, v)
	}
	// If the response had already started this cannot change it; net/http
	// says so in its own log, and the trail row above still stands.
	writeGeneric(w, classInternal)
}

// ---------------------------------------------------------- authentication

// authenticate reads and verifies the request's bearer credential. On
// failure it has already written the 401 response and reports false.
//
// source is passed in rather than derived here so that the address on the
// 401's audit record is the same string the request would have carried
// had it succeeded. The context returned is the request's, carrying the
// Gateway's admission of this subject.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, source string) (access.Identity, context.Context, bool) {
	// Warn -- loudly, and without ever touching the value -- when a client
	// puts a credential in the URL. It is ignored either way (nothing below
	// reads the query string), but a SOC wants to know that a token has
	// probably just been written to every access log between here and the
	// analyst's browser, so it can be revoked.
	if credentialInQuery(r.URL) {
		h.log.WarnContext(r.Context(), "httpapi: credential offered in query string; ignored, and it should be treated as compromised",
			slog.String("path", r.URL.Path),
		)
	}

	token, ok := bearerToken(r.Header)
	if !ok {
		h.rejectUnauthenticated(w, r, source, "no usable Authorization: Bearer credential", nil)
		return access.Identity{}, nil, false
	}

	id, err := h.verifier.Verify(r.Context(), token)
	if err != nil {
		h.rejectUnauthenticated(w, r, source, "token verification failed", err)
		return access.Identity{}, nil, false
	}
	if strings.TrimSpace(id.Subject) == "" {
		// access.TokenVerifier's contract already requires a subject, and
		// the oidc adapter enforces it. This is the belt to those braces: an
		// Identity with no Subject would produce audit records attributed to
		// nobody, which is the one thing this gateway exists to prevent.
		h.rejectUnauthenticated(w, r, source, "verifier returned an identity with no subject", nil)
		return access.Identity{}, nil, false
	}

	// The operator's kill switch (design/adr/0031), right after the token
	// verified and before anything is done for the request. A valid token
	// lives until its `exp`, which the IdP decides; this is what makes a
	// block reach it on the next request instead. The Gateway audits the
	// refusal; the caller gets the constant 403 of any forbidden answer --
	// or the generic 500 when the blocklist cannot be read -- and never the
	// word "blocked".
	admitted, err := h.gateway.AdmitCaller(r.Context(), gateway.Caller{Identity: id, SourceAddress: source})
	if err != nil {
		class := classify(err)
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "httpapi: caller refused after authentication",
			slog.String("subject", id.Subject),
			slog.String("source", source),
			slog.String("class", class.String()),
			slog.String("detail", err.Error()),
		)
		if class == classForbidden {
			// Admission's only forbidden cause is the block, so the 403
			// already said it; the body adds that signing in again will
			// not help (design/adr/0042 item 2).
			writeAccountRefused(w, h.contact)
		} else {
			writeGeneric(w, class)
		}
		return access.Identity{}, nil, false
	}

	return id, admitted, true
}

// bearerToken extracts the credential from `Authorization: Bearer <token>`.
//
// # What is accepted
//
// Exactly one Authorization header, whose scheme is "Bearer" compared
// case-insensitively (RFC 7235 section 2.1 makes the auth-scheme
// case-insensitive, and this project follows the RFC: rejecting `bearer`
// buys no security, since the token still has to verify, and costs
// interoperability with clients that lowercase it). Between the scheme and
// the token, one or more spaces or tabs, per RFC 7235's BWS. The token
// itself is an RFC 6750 b64token and so contains no whitespace.
//
// # What is not
//
//   - More than one Authorization header. Two credentials in one request is
//     ambiguous, and "pick one" is how a request smuggled past a proxy that
//     inspected the *other* one gets authenticated.
//   - Any other scheme -- Basic, Negotiate, a bare token with no scheme.
//   - A token containing whitespace, which is not a b64token and would mean
//     this function had to guess where the credential ended -- nor, more
//     generally, anything outside the b64token grammar (isB64token).
//   - A query parameter, a cookie, a custom header, or a request body. This
//     function is given only the header set and reads only that one field;
//     there is no fallback here because a fallback is precisely how a
//     credential ends up in a URL.
func bearerToken(header http.Header) (string, bool) {
	values := header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}

	scheme, rest, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token := strings.TrimLeft(rest, " \t")
	if !isB64token(token) {
		return "", false
	}
	return token, true
}

// isB64token reports whether token matches RFC 6750 section 2.1:
//
//	b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
//
// The doc above always said the token was one; until 24 set 2026 the code
// only refused whitespace, so `{"payload":...}` -- a JWS in JSON
// serialisation that go-oidc then verified -- and bytes such as `"`, `;`,
// `,`, NUL and `\` reached the verifier. Holding the grammar here keeps
// every credential that gets past this line in the one shape proxies, DLP
// rules and the verifier's scrub all expect.
func isB64token(token string) bool {
	i := 0
	for ; i < len(token); i++ {
		c := token[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/') {
			break
		}
	}
	if i == 0 {
		return false
	}
	for ; i < len(token); i++ {
		if token[i] != '=' {
			return false
		}
	}
	return true
}

// credentialInQuery reports whether the URL carries something that looks
// like a credential, so it can be logged as an incident. The names are the
// ones OAuth 2.0 deployments have historically (and wrongly) used.
//
// The *value* is never read, never logged and never used.
func credentialInQuery(u *url.URL) bool {
	q := u.Query()
	for _, name := range []string{"access_token", "token", "bearer_token", "api_key", "apikey"} {
		if q.Has(name) {
			return true
		}
	}
	return false
}

// rejectUnauthenticated writes the one 401 this handler ever writes.
//
// Body and headers are byte-identical for every cause -- no header at all,
// the wrong scheme, a garbage token, an expired token, an unreachable IdP.
// That is the same discipline internal/access/oidc applies to its own error
// text, and for the same reason: a caller who can tell "no credential" from
// "expired" from "wrong audience" has an oracle, and the answer it gives is
// worth more to an attacker than to any legitimate client.
//
// In particular the WWW-Authenticate value carries no `error` parameter.
// RFC 6750 section 3.1 makes it optional and says it SHOULD be omitted when
// the request carried no credential; omitting it always is the only choice
// under which the challenge cannot be used to classify the failure. What it
// does carry is `resource_metadata` (RFC 9728 section 5.1), which is what a
// compliant client actually needs: where to go to get a token.
//
// # It is also audited
//
// The slog line below is for whoever is watching the process; it is not
// evidence, and until design/adr/0012 it was the only trace a rejected
// request left. gateway.RecordAuthFailure now puts the attempt on the
// audit trail too, so that token grinding and wrong-audience probing show
// up in the artifact a SOC actually reads after an incident.
//
// Note what is passed to it and what is not: the source address, and
// nothing else. Not `reason` -- the *operator-facing* classification here
// is finer-grained than the record's, and deliberately so, because the
// record is written by one component for every surface while this log
// line belongs to this one. Certainly not the token, which this function
// is never given.
func (h *Handler) rejectUnauthenticated(w http.ResponseWriter, r *http.Request, source, reason string, cause error) {
	attrs := []slog.Attr{
		slog.String("reason", reason),
		slog.String("source", source),
		slog.String("path", r.URL.Path),
	}
	if cause != nil {
		// The verifier's own error is already uniform and token-free (see
		// oidc.Verifier); logging it adds the operator-facing detail without
		// putting a credential anywhere.
		attrs = append(attrs, slog.String("detail", cause.Error()))
	}
	h.log.LogAttrs(r.Context(), slog.LevelWarn, "httpapi: rejected request", attrs...)
	h.gateway.RecordAuthFailure(r.Context(), source)

	w.Header().Set("WWW-Authenticate", h.challenge)
	writeGeneric(w, classUnauthenticated)
}

// ---------------------------------------------------------- source address

// forwardedForHeader is the de-facto header the co-located reverse proxy
// records the client's address in.
const forwardedForHeader = "X-Forwarded-For"

// sourceAddress returns the address this request came from, for
// audit.Record.SourceAddress: the RIGHTMOST X-Forwarded-For entry, or
// RemoteAddr's host when the header is absent.
//
// # Why the rightmost entry, and why that is not the obvious choice
//
// This is the one place in this package where the obvious implementation
// is the vulnerability. Almost every "get the client IP" snippet reads
// the FIRST X-Forwarded-For entry, on the reasoning that the header reads
// client-first through the chain of proxies. That reasoning is sound and
// the conclusion is wrong here, because of how the header is produced.
//
// The gateway is reachable only through the co-located nginx
// (design/adr/0011-network-exposure-and-tls-termination.md), which forwards with
// `$proxy_add_x_forwarded_for`. That variable expands to
// `"$http_x_forwarded_for, $remote_addr"` -- it APPENDS to whatever the
// client sent and preserves it. So a client that sends
//
//	X-Forwarded-For: 10.0.0.1
//
// causes the header to arrive here as `10.0.0.1, <the real peer>`. The
// leftmost entry is a string the attacker typed. Reading it would write
// an attacker-chosen value into the field an investigation trusts, which
// is worse than having no field: an absent address is a known gap, a
// forged one is a wrong answer nobody has reason to question.
//
// The rightmost entry is the one nginx wrote, from the TCP peer it
// actually saw. It is the only entry in the header that was not supplied
// by somebody upstream of our own trust boundary.
//
// # The assumption this rests on, stated out loud
//
// This is correct exactly while nginx is the *only* path to this port --
// the property ADR-0011 establishes and the VNET jail makes measurable.
// If the gateway ever becomes directly reachable, a client can send its
// own complete X-Forwarded-For with no proxy appending anything, the
// rightmost entry becomes attacker-chosen too, and this field is
// forgeable again. The fix then is to restore ADR-0011's guarantee. It is
// NOT to start trusting some other header: there is no header a directly
// reachable server can believe, because the client writes all of them.
//
// # Two smaller decisions
//
// The port is dropped from RemoteAddr. X-Forwarded-For entries are bare
// addresses, and a column that is sometimes `ip` and sometimes `ip:port`
// cannot be filtered or grouped on. The cost is real -- the source port
// distinguishes two NATed sessions -- and it is paid knowingly: the
// proxy's own log keeps ports, and consistency in the trail is worth more
// than a detail the header could never carry anyway.
//
// Multiple X-Forwarded-For headers are joined before the split, because
// RFC 9110 section 5.3 makes repeated field lines equivalent to one
// comma-joined line, and an attacker who can pick between the two
// spellings should not be able to pick a different answer.
func sourceAddress(r *http.Request) string {
	if forwarded := r.Header.Values(forwardedForHeader); len(forwarded) > 0 {
		entries := strings.Split(strings.Join(forwarded, ","), ",")
		for i := len(entries) - 1; i >= 0; i-- {
			if entry := strings.TrimSpace(entries[i]); entry != "" {
				return entry
			}
		}
	}

	// No header: this request did not come through the proxy, which in a
	// correct deployment means it came from the loopback the proxy shares
	// with us. RemoteAddr is then the peer itself and there is nothing
	// better to want.
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	// Not host:port -- a Unix socket, or a server that set RemoteAddr to
	// something else. Recorded verbatim rather than dropped: an odd string
	// an operator has to interpret still beats an empty column.
	return r.RemoteAddr
}

// ------------------------------------------------------------- MCP surface

// callerContextKey is the (unexported, and therefore unforgeable from
// outside this package) key under which ServeHTTP stashes what it resolved
// about the request.
type callerContextKey struct{}

// caller is everything ServeHTTP established about one authenticated
// request: who is asking, from where, and exactly which tools they may
// see.
type caller struct {
	// gwCaller is what the Gateway is handed for every record it writes
	// about this request. Resolved once in ServeHTTP and carried, never
	// re-derived: the identity so a handler cannot be induced to dispatch
	// as somebody else, and the source address for the same reason.
	gwCaller gateway.Caller
	tools    []gateway.ToolDef
}

// getServer builds the *mcp.Server for one already-authenticated request.
//
// # Per-identity exposure
//
// Only the tools gateway.ListTools returned for this identity are
// registered. A tool the caller may not use is not on their server at all,
// so it can be neither listed nor called: the filtering is a property of
// the object they are talking to, not a check somebody has to remember to
// write. Each registered handler still calls gateway.Dispatch, which
// re-authorizes and re-checks Tool Quarantine. That redundancy is deliberate
// defence in depth and must not be optimized away -- the list was true when
// it was built, and a call arrives later.
//
// # Auditing the calls that never reach a handler
//
// Because an unserved name is refused by the SDK's own tools/call
// implementation, it never reaches gateway.Dispatch -- and Dispatch is what
// writes denials to the trail. The server therefore also carries the
// receiving middleware from [Handler.recordUnservedToolCalls], which
// records such a call and then hands the request on untouched. See that
// method for why the interception is there and not somewhere else.
//
// # The unreachable path
//
// ServeHTTP installs the caller in the context before it delegates, and it
// is the only thing that calls this. If the value is somehow absent -- a
// future refactor that delegates from somewhere else, an SDK change -- the
// answer is an empty server, never a permissive one. A caller we cannot
// identify gets a working MCP session with nothing in it.
func (h *Handler) getServer(r *http.Request) *mcp.Server {
	c, ok := r.Context().Value(callerContextKey{}).(*caller)
	if !ok || c == nil {
		h.log.ErrorContext(r.Context(), "httpapi: no verified identity on an authenticated path; serving an empty server",
			slog.String("path", r.URL.Path),
		)
		return mcp.NewServer(h.impl, &mcp.ServerOptions{Logger: h.log, Instructions: instructionsText(h.contact, nil, nil)})
	}

	// The instructions carry nothing of the state (design/adr/0041 item 5).
	// With backend notes configured they name the backends this caller has
	// a tool of (design/adr/0042 item 3) -- the served set, known only after
	// registering, since the SDK can refuse a definition. The SDK copies
	// ServerOptions at construction, so a scratch server learns that set
	// first; the notes then never name a backend the caller's own
	// tools/list does not show, exactly the rule gatte.status keeps.
	instructions := instructionsText(h.contact, nil, nil)
	if len(h.notes) > 0 {
		scratch := mcp.NewServer(h.impl, &mcp.ServerOptions{Logger: h.log})
		instructions = instructionsText(h.contact, h.notes, backendsOf(h.registerTools(r, scratch, c, false)))
	}
	srv := mcp.NewServer(h.impl, &mcp.ServerOptions{Logger: h.log, Instructions: instructions})
	served := h.registerTools(r, srv, c, true)

	// After the caller's tools and from the names actually registered, so
	// gatte.status names no backend this caller's tools/list does not
	// already show -- not even one whose only tool the SDK refused above.
	h.registerGatteStatus(r.Context(), srv, c.gwCaller, served)

	// Installed after the registrations so served is complete, and last so
	// it is the outermost middleware -- it must observe every tools/call,
	// including any the SDK's own middleware might later short-circuit.
	srv.AddReceivingMiddleware(h.recordUnservedToolCalls(c.gwCaller, served))
	return srv
}

// registerTools registers c's tools on srv and returns the set of names it
// will actually answer a tools/call for. It is built from the
// registrations rather than from c.tools because the two can differ: a
// tool with an unusable schema is skipped below, and a caller who names it
// is refused by the SDK just like a caller who names somebody else's tool.
// The middleware has to see it the way the SDK does or it would miss that
// refusal. logSkips is false for the scratch pass, so a skipped tool is
// logged once per request.
func (h *Handler) registerTools(r *http.Request, srv *mcp.Server, c *caller, logSkips bool) map[string]struct{} {
	served := make(map[string]struct{}, len(c.tools))
	for _, def := range c.tools {
		schema, ok := objectSchema(def.InputSchema)
		if !ok {
			// mcp.Server.AddTool panics on a nil or non-object input schema,
			// and the schema is upstream-controlled data that reached us
			// through gateway.ToolDef. Skipping the tool -- rather than
			// substituting a permissive schema, which would advertise
			// something other than what Tool Quarantine approved -- is the
			// fail-closed reading, and it keeps a malformed backend from
			// taking the process down.
			if logSkips {
				h.log.ErrorContext(r.Context(), "httpapi: tool not served: input schema is not a JSON object",
					slog.String("tool", def.Name),
				)
			}
			continue
		}
		if err := addTool(srv, &mcp.Tool{
			Name: def.Name,
			// Description and schema are re-advertised exactly as the
			// upstream wrote them and Tool Quarantine fingerprinted them
			// (design/adr/0007): no rewriting, no sanitizing. A description
			// this gateway silently edited would be a description no human
			// reviewing the quarantine ever saw.
			Description: def.Description,
			InputSchema: schema,
		}, h.dispatchTool(c.gwCaller, def.Name)); err != nil {
			if logSkips {
				h.log.ErrorContext(r.Context(), "httpapi: tool not served: the MCP SDK refused its definition",
					slog.String("tool", def.Name),
					slog.String("detail", err.Error()),
				)
			}
			continue
		}
		served[def.Name] = struct{}{}
	}
	return served
}

// addTool is srv.AddTool with its panic turned into an error.
//
// AddTool panics on any definition it considers invalid, and the
// definition is upstream-controlled. gateway.validateSchema refuses at
// discovery everything known to trigger that (shape, x-mcp-header rules),
// so this is the second guard, for a rule the SDK grows after that list
// was written: without it one such tool panicked the whole request, and
// every caller whose role included it lost tools/list and every other tool
// with it. Skipping just that tool is the fail-closed reading. The panic
// value is the SDK's own message about the schema; it carries no request
// data.
func addTool(srv *mcp.Server, t *mcp.Tool, h mcp.ToolHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	srv.AddTool(t, h)
	return nil
}

// methodToolsCall is the JSON-RPC method name for a tool invocation. The
// SDK's own constant is unexported, and the string is fixed by the MCP
// specification, so it is restated here rather than inferred.
const methodToolsCall = "tools/call"

// methodToolsList is the JSON-RPC method name for listing tools, fixed by
// the MCP specification like methodToolsCall.
const methodToolsList = "tools/list"

// listedNames is served without the built-in gatte.status, which is never
// pulled.
func listedNames(served map[string]struct{}) []string {
	out := make([]string, 0, len(served))
	for name := range served {
		if name != gateway.GatteStatusTool {
			out = append(out, name)
		}
	}
	return out
}

// recordUnservedToolCalls returns the receiving middleware that puts a
// tools/call for a name this caller was never served onto the audit trail.
//
// # Why here
//
// The gap it closes (GAB-16) is that per-identity registration and denial
// auditing, each correct alone, cancel each other out: an unserved name is
// answered by the SDK's own tools/call implementation, which never calls
// gateway.Dispatch, which is the only writer of denials. Three places
// could have caught it, and the other two were rejected:
//
//   - A catch-all tool. There is none to register: mcp.Server dispatches on
//     an exact name, so "catching everything" would mean registering the
//     names, and a registered tool is a listed tool. Answering the gap by
//     advertising the fleet's names to everyone would trade an audit hole
//     for an enumeration oracle -- a strictly worse bargain.
//
//   - Sniffing the body in ServeHTTP, before delegating. That means a
//     second JSON-RPC parser -- framing, batches, notifications, the
//     streamable transport's rules -- over attacker-controlled bytes, kept
//     in agreement with the SDK's by hand, plus buffering and replacing
//     every request body. A divergent decoder at the boundary is the same
//     defect class this package already refuses in toCallToolResult.
//
// Receiving middleware sits exactly between the two: the SDK has already
// decoded the request, so the name read here is the same string its
// dispatcher will look up, and the request has not been dispatched yet.
//
// # Why the caller cannot tell
//
// The middleware records and then returns next(...) verbatim. It writes no
// response, maps no error and changes no timing decision, so the answer a
// caller gets is produced by the same SDK code as before this existed: a
// tool outside the caller's role and a tool that exists nowhere at all
// remain byte-for-byte identical, which is the property
// TestToolOutsideRoleIsAbsentAndUncallable pins. The record is added for
// the operator; nothing is added for the caller.
//
// # What counts as unserved
//
// Any name not in served: another role's tool, a tool in this caller's
// role that Tool Quarantine has not approved, a tool skipped for an
// unusable schema, or a name that matches nothing in the fleet. The
// fabricated name is recorded on purpose and not as an accident of the
// check -- somebody guessing at tool names is the same signal as somebody
// naming a real tool they were not given, and it is the one an operator is
// most likely to want. Classifying which case it was is left to the
// gateway (see gateway.Gateway.RecordRefusedProbe): doing it here would
// mean this layer consulting the routing table on behalf of a caller who
// was refused before any lookup, and that lookup is the oracle the opaque
// error exists to deny.
//
// A tool that *is* served is left alone: its handler calls
// gateway.Dispatch, which records the attempt itself. So every tools/call
// produces exactly one record, from exactly one of the two paths.
func (h *Handler) recordUnservedToolCalls(c gateway.Caller, served map[string]struct{}) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
			// This runs in the SDK's handler goroutine, which has no recover,
			// and it is outermost, so it covers the rest of the method
			// handler too -- the unserved tools/call path above all, whose
			// record write never reaches Dispatch's containment
			// (design/adr/0035).
			var name string
			defer func() {
				if v := recover(); v != nil {
					h.gateway.RecordPanic(ctx, c, name, false, v)
					res, err = nil, jsonRPCError(classInternal, name)
				}
			}()
			if method == methodToolsCall {
				// A tools/call whose params did not decode into the shape the
				// SDK dispatches on is left to the SDK to reject; there is no
				// name to attribute a record to.
				if params, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && params != nil {
					name = params.Name
					if _, offered := served[params.Name]; !offered {
						h.gateway.RecordRefusedProbe(ctx, c, params.Name)
						// The one exception to "the SDK answers": a name
						// THIS subject was listed and is no longer served
						// (design/adr/0042 item 2). Everything else --
						// another role's tool, a quarantined one they were
						// never shown, a guess -- still gets the SDK's bytes.
						if h.listed.wasListed(c.Identity.Subject, params.Name, h.now()) {
							return nil, pulledError(params.Name)
						}
					}
				}
			}
			res, err = next(ctx, method, req)
			if method == methodToolsList && err == nil {
				// What this subject was just shown, and nothing else, is
				// what the memory above may later recognise.
				h.listed.remember(c.Identity.Subject, listedNames(served), h.now())
			}
			return res, err
		}
	}
}

// dispatchTool returns the handler registered for one namespaced tool: it
// forwards to gateway.Dispatch and translates the outcome.
//
// The identity is captured from the request that built this server, not
// read from anywhere at call time, so a handler cannot be induced to
// dispatch as somebody else.
func (h *Handler) dispatchTool(c gateway.Caller, namespaced string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (out *mcp.CallToolResult, err error) {
		// The SDK runs this in its own goroutine, with no recover (go-sdk
		// internal/jsonrpc2), so a panic here would end the process for
		// every analyst. Dispatch contains its own; this covers what runs
		// after it returned, so the row annotates its allowed one
		// (design/adr/0035).
		dispatched := false
		defer func() {
			if v := recover(); v != nil {
				h.gateway.RecordPanic(ctx, c, namespaced, dispatched, v)
				out, err = nil, jsonRPCError(classInternal, namespaced)
			}
		}()

		var args json.RawMessage
		if req != nil && req.Params != nil {
			// Forwarded as raw JSON, unexamined: json.RawMessage marshals to
			// itself, so the bytes the client sent are the bytes the upstream
			// sees. Validating them here would mean a second, divergent
			// opinion about the schema the upstream already publishes.
			args = req.Params.Arguments
		}

		res, err := h.gateway.Dispatch(ctx, c, namespaced, args)
		if err != nil {
			// A backend that cannot take the call, or failed it, is told to
			// the caller as a tool result with isError -- the one channel a
			// client hands the model whole -- built from the gateway's state
			// alone (design/adr/0041 item 2). Everything else stays the
			// constant JSON-RPC error of its class.
			if honest := honestResult(err); honest != nil {
				h.log.LogAttrs(ctx, slog.LevelWarn, "httpapi: tool call answered with the backend's state",
					slog.String("subject", c.Identity.Subject),
					slog.String("tool", namespaced),
					slog.String("error_class", fmt.Sprintf("%T", err)),
				)
				return honest, nil
			}
			return nil, h.rejectCall(ctx, c.Identity, namespaced, err)
		}
		dispatched = true

		out, err = convertResult(res)
		if err != nil {
			return nil, h.rejectCall(ctx, c.Identity, namespaced,
				fmt.Errorf("upstream result is not representable: %w", err))
		}
		return out, nil
	}
}

// rejectCall logs the real reason a dispatch failed and returns the
// sanitized JSON-RPC error the client receives.
func (h *Handler) rejectCall(ctx context.Context, id access.Identity, tool string, err error) error {
	class := classify(err)
	// The error's TEXT is deliberately not logged, and this line carried it
	// until 16 Sep 2026.
	//
	// gateway.auditFailure refuses to log an upstream's own words, with a
	// paragraph explaining why and a test pinning it: a backend that echoes
	// the credential it was handed ("401: token=... rejected" is an
	// ordinary thing for an API client to say) puts that value into a log
	// that is shipped off the box. That error travels here wrapped by
	// Dispatch, so logging err.Error() here undid the control one layer up
	// -- in the process that holds every backend credential, into a line
	// nobody had reviewed for it.
	//
	// Nothing is lost that an operator had: every refusal that reaches this
	// function was already logged by the Gateway with a classified reason,
	// the subject, the source address and the error's type. This line says
	// the same thing at the HTTP boundary.
	h.log.LogAttrs(ctx, slog.LevelWarn, "httpapi: tool call refused",
		slog.String("subject", id.Subject),
		slog.String("tool", tool),
		slog.String("class", class.String()),
		slog.String("error_class", fmt.Sprintf("%T", err)),
	)
	// A registered tool the gateway now calls unknown (it went into review,
	// or its route went, between this request's listing and its call) is
	// answered as the middleware answers a pulled one, by the same rule:
	// only for a name this subject was listed (design/adr/0042 item 2).
	if class == classUnknownTool && h.listed.wasListed(id.Subject, tool, h.now()) {
		return pulledError(tool)
	}
	return jsonRPCError(class, tool)
}

// convertResult is the conversion dispatchTool applies; a variable only so
// a test can make it panic after Dispatch returned (design/adr/0035).
var convertResult = toCallToolResult

// toCallToolResult converts an upstream result into the SDK's shape.
//
// It goes through the SDK's own CallToolResult.UnmarshalJSON rather than
// reconstructing content blocks by hand: gateway.Result.Content is the raw
// content array the upstream produced, and re-deriving typed blocks here
// would be a second, divergent decoder for attacker-adjacent data.
//
// Known and accepted limitation: a content block of a type this SDK does
// not know fails to decode, and the call is refused with the generic
// internal error rather than forwarded. That is fail-closed and visible in
// the log; forwarding an opaque blob would mean this gateway passing
// through content it could not name.
func toCallToolResult(res gateway.Result) (*mcp.CallToolResult, error) {
	content := res.Content
	if len(content) == 0 {
		// Never a literal null: clients treat content as an array.
		content = json.RawMessage("[]")
	}

	// Marshal first so invalid JSON from an upstream is caught here, with
	// the error naming nothing but "not representable".
	//
	// structuredContent carries `omitempty` so that an upstream that sent
	// none produces a result with the field absent, rather than one whose
	// structuredContent is a literal null -- the same distinction the stdio
	// adapter preserves on the way in. By this point the gateway has
	// already measured it and, where the tool declared an output schema,
	// validated it (design/adr/0014); what reaches here is either allowed
	// through whole or never reaches here at all.
	payload, err := json.Marshal(struct {
		Content           json.RawMessage `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
		IsError           bool            `json:"isError"`
	}{Content: content, StructuredContent: res.StructuredContent, IsError: res.IsError})
	if err != nil {
		return nil, err
	}

	var out mcp.CallToolResult
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// objectSchema returns raw as an input schema the SDK will accept, and
// reports whether it is one.
//
// The check mirrors mcp.Server.AddTool's own precondition (a JSON object
// whose "type" is "object"), performed here so a violation is a skipped
// tool and a log line rather than a panic in the request path. The bytes
// returned are the caller's own, unaltered -- json.RawMessage marshals to
// itself, so what the client is shown is what the quarantine hashed.
func objectSchema(raw json.RawMessage) (json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false
	}
	if typ, _ := probe["type"].(string); typ != "object" {
		return nil, false
	}
	return raw, true
}

// roleNames resolves the caller's role names for the log line. It is
// diagnostic only; see Config.Policy.
func roleNames(p *access.Policy, id access.Identity) []string {
	roles := p.RolesFor(id)
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, r.Name)
	}
	return names
}

// ------------------------------------------------------------- RFC 9728

// protectedResourceMetadata is the OAuth 2.0 Protected Resource Metadata
// document of RFC 9728 section 2, limited to the fields this gateway can
// state truthfully.
type protectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
}

// serveMetadata answers the RFC 9728 discovery document.
//
// It is unauthenticated by design, and that is not an omission: the whole
// point of the document is to tell a client that has *no* token where to
// get one, so requiring a token to read it would be circular. It contains
// no secret -- an issuer URL and this gateway's own identifier, both of
// which any client that can reach this port already knows or is about to be
// told by the 401 it would otherwise get.
func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// RFC 9110 section 15.5.6: a 405 MUST carry Allow.
		w.Header().Set("Allow", "GET, HEAD")
		writeGeneric(w, classMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The document is static for the life of the process; letting clients
	// cache it keeps discovery from becoming per-request traffic.
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	// net/http discards the body for HEAD, so this one path serves both.
	_, _ = w.Write(h.metadata)
}

// resourceIdentifier parses and validates a resource or issuer identifier.
//
// The rule itself is [access.ResourceIdentifier], and this is a two-line
// wrapper on purpose: config.Validate has to apply exactly the same rule,
// in front of the operator editing the file, and the version of this that
// lived here alone is why `audience = "mcp-gateway"` used to validate and
// then kill serve (GAB-30 item 1). The only thing added here is the name of
// the knob a caller of this package would reach for.
func resourceIdentifier(raw string, allowInsecure bool) (*url.URL, error) {
	u, err := access.ResourceIdentifier(raw, allowInsecure)
	if errors.Is(err, access.ErrInsecureResourceIdentifier) {
		return nil, fmt.Errorf("%w (set AllowInsecureResourceURLs to override)", err)
	}
	return u, err
}

// metadataPathsFor returns the paths the metadata document is served from:
// the RFC 9728 section 3.1 location for a resource with a path, and the
// bare well-known path.
func metadataPathsFor(resource *url.URL) []string {
	paths := []string{MetadataPath}
	if p := strings.TrimSuffix(resource.Path, "/"); p != "" && p != "/" {
		paths = append(paths, MetadataPath+p)
	}
	return paths
}

// challengeFor builds the constant WWW-Authenticate value, whose
// resource_metadata parameter points a compliant client at the document
// above (RFC 9728 section 5.1), and whose scope parameter, when the
// operator configured scopes, is the space-delimited list a client should
// request (RFC 6750 section 3; design/adr/0042 item 1). Still no `error`:
// the challenge stays one constant for every cause.
func challengeFor(resource *url.URL, scopes []string) string {
	metadataURL := *resource
	metadataURL.Path = MetadataPath + strings.TrimSuffix(resource.Path, "/")
	metadataURL.RawQuery = ""
	metadataURL.Fragment = ""
	challenge := fmt.Sprintf("Bearer resource_metadata=%q", metadataURL.String())
	if len(scopes) > 0 {
		challenge += fmt.Sprintf(", scope=%q", strings.Join(scopes, " "))
	}
	return challenge
}

// isScopeToken reports whether s is an RFC 6749 section 3.3 scope-token:
// one or more of %x21 / %x23-5B / %x5D-7E -- printable ASCII without
// space, `"` or `\`, so it can sit inside the challenge's quoted string.
func isScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// isMetadataPath reports whether path serves the RFC 9728 document: the
// resource's own well-known path(s), plus a profile URL's discovery path --
// exactly one segment under the resource's "/p/" (design/adr/0069). The same
// document is served for any profile segment, including an undefined one, so
// discovery is not an oracle for which profiles exist; and only one further
// segment is matched, so a lookalike like ".../mcp/extra" is NOT metadata and
// still falls through to authentication.
func (h *Handler) isMetadataPath(path string) bool {
	if slices.Contains(h.metadataPaths, path) {
		return true
	}
	rest, ok := strings.CutPrefix(path, h.metadataProfilePrefix)
	return ok && rest != "" && !strings.Contains(rest, "/")
}

// profileFromPath resolves the containment profile a request addresses
// (design/adr/0069). It returns the profile name, or "" for the unscoped
// endpoint, and malformed=true for a path that names a profile but not a
// usable one -- so the caller refuses it rather than falling back to the
// unscoped union.
//
// A profile lives at the resource path plus "/p/<name>": one path segment, no
// deeper. Anything not under that prefix is the unscoped endpoint, which keeps
// every existing client and the bare resource working unchanged. A trailing
// empty segment (".../p/") is treated as unscoped; a name with a further slash
// (".../p/a/b") is malformed, never silently the union.
func (h *Handler) profileFromPath(path string) (profile string, malformed bool) {
	rest, ok := strings.CutPrefix(path, h.profilePrefix)
	if !ok {
		return "", false
	}
	if rest == "" {
		return "", false
	}
	if strings.Contains(rest, "/") {
		return "", true
	}
	return rest, false
}

// rolePolicy is the policy the role names in the log come from: the one in
// force, when the Gateway's is swappable (design/adr/0044).
func (h *Handler) rolePolicy() *access.Policy {
	if h.current != nil {
		if p := h.current(); p != nil {
			return p
		}
	}
	return h.policy
}
