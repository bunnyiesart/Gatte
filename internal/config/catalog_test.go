package config

import "testing"

// [catalog] -- the opt-in, empty-by-default origin-anchor block
// (design/adr/0067 §3). It is NOT a gate: empty means origin verification is a
// best-effort no-op, and import proceeds recording "no origin signature".

// TestCatalogSectionIsOptionalAndNoOp: an absent [catalog] decodes empty and
// anchors nothing, so origin verification is off by default.
func TestCatalogSectionIsOptionalAndNoOp(t *testing.T) {
	c := mustLoad(t, minimalConfig)
	if len(c.Catalog.DockerMCPCosignKeys) != 0 || len(c.Catalog.DockerMCPCertIdentities) != 0 ||
		c.Catalog.DockerMCPCertOIDCIssuer != "" || c.Catalog.DockerMCPRequireRekor != nil {
		t.Errorf("an absent [catalog] decoded as %+v, want every field unset", c.Catalog)
	}
	if c.Catalog.OriginAnchored() {
		t.Error("an empty [catalog] must not anchor origin verification")
	}
}

// TestCatalogSectionIsRead: the keyful and keyless forms both parse.
func TestCatalogSectionIsRead(t *testing.T) {
	c := mustLoad(t, minimalConfig+`
[catalog]
docker_mcp_cosign_keys     = ["key-a", "key-b"]
docker_mcp_cert_identities  = ["^https://github.com/docker/.*$"]
docker_mcp_cert_oidc_issuer = "https://token.actions.githubusercontent.com"
docker_mcp_require_rekor    = true
`)
	if len(c.Catalog.DockerMCPCosignKeys) != 2 {
		t.Errorf("cosign keys = %v", c.Catalog.DockerMCPCosignKeys)
	}
	if len(c.Catalog.DockerMCPCertIdentities) != 1 {
		t.Errorf("cert identities = %v", c.Catalog.DockerMCPCertIdentities)
	}
	if c.Catalog.DockerMCPCertOIDCIssuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("oidc issuer = %q", c.Catalog.DockerMCPCertOIDCIssuer)
	}
	if c.Catalog.DockerMCPRequireRekor == nil || !*c.Catalog.DockerMCPRequireRekor {
		t.Error("require_rekor = true was not read")
	}
	if !c.Catalog.OriginAnchored() {
		t.Error("a configured [catalog] should report an anchor")
	}
}

// TestCatalogSectionIsNotAGate: a [catalog] with only the issuer/rekor set but
// no actual anchor keys/identities still anchors nothing -- there is no
// require_signed_mcp, so import is never gated on origin (ADR-0067 §3).
func TestCatalogSectionIsNotAGate(t *testing.T) {
	c := mustLoad(t, minimalConfig+`
[catalog]
docker_mcp_cert_oidc_issuer = "https://token.actions.githubusercontent.com"
`)
	if c.Catalog.OriginAnchored() {
		t.Error("an issuer with no identities must not count as an anchor")
	}
}
