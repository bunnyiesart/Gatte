package gateway

import (
	"testing"

	"github.com/bunnyiesart/Gatte/internal/resource"
)

// ociLikeUpstream is a connection that runs as a managed container, like the
// oci adapter's upstream: it implements resourceTargeter. The plain
// fakeUpstream does not, standing for stdio/http/remote.
type ociLikeUpstream struct {
	*fakeUpstream
	target resource.Target
}

func (u ociLikeUpstream) ResourceTarget() (resource.Target, bool) { return u.target, true }

func TestResourceTargets_OnlyContainerBackends(t *testing.T) {
	g := &Gateway{conns: map[string]Upstream{
		"casemgmt": ociLikeUpstream{fakeUpstream: &fakeUpstream{},
			target: resource.Target{Backend: "casemgmt", ContainerName: "mcp-gw-casemgmt-ab", Image: "img@sha256:aa"}},
		"swiss": ociLikeUpstream{fakeUpstream: &fakeUpstream{},
			target: resource.Target{Backend: "swiss", ContainerName: "mcp-gw-swiss-cd", Image: "img@sha256:bb"}},
		// A stdio/remote-style connection: no ResourceTarget, so left out.
		"logsearch": &fakeUpstream{},
	}}

	got := g.ResourceTargets()
	if len(got) != 2 {
		t.Fatalf("ResourceTargets = %+v, want the two container backends only", got)
	}
	// Sorted by backend name, so the order is stable.
	if got[0].Backend != "casemgmt" || got[1].Backend != "swiss" {
		t.Errorf("order/contents = %+v, want casemgmt then swiss", got)
	}
	if got[0].ContainerName != "mcp-gw-casemgmt-ab" || got[0].Image != "img@sha256:aa" {
		t.Errorf("target not carried through: %+v", got[0])
	}
	for _, tg := range got {
		if tg.Backend == "logsearch" {
			t.Errorf("a non-container backend was included: %+v", got)
		}
	}
}

func TestResourceTargets_NoneWhenEmpty(t *testing.T) {
	g := &Gateway{conns: map[string]Upstream{}}
	if got := g.ResourceTargets(); len(got) != 0 {
		t.Errorf("ResourceTargets on an empty fleet = %+v, want none", got)
	}
}
