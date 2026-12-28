package resource

import "context"

// FakeReader is a Reader for the tree that has no container runtime: the
// preview binary and the unit tests (design/adr/0072). It invents nothing it
// would learn from podman -- it returns the samples it was handed, in the
// order the targets ask for them -- so a test can assert exactly what the
// console draws, and the preview can show a believable managed backend on a
// Mac with no podman.
//
// By is keyed by backend name. A target with no entry comes back Measured
// false with NotRunningNote, the "managed but not up" row the real reader
// also produces for a stopped container. Err, when set, is returned as the
// whole-call failure (the "podman absent / timed out" path).
type FakeReader struct {
	By  map[string]Usage
	Err error
}

// NotRunningNote is the Note a managed-but-not-up backend carries, from the
// fake and from the real reader alike.
const NotRunningNote = "backend is not up, so its container is not running"

var _ Reader = (*FakeReader)(nil)

// Measure implements Reader.
func (f *FakeReader) Measure(_ context.Context, targets []Target) ([]Usage, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	out := make([]Usage, 0, len(targets))
	for _, t := range targets {
		if u, ok := f.By[t.Backend]; ok {
			u.Backend = t.Backend
			out = append(out, u)
			continue
		}
		out = append(out, Usage{Backend: t.Backend, Measured: false, Note: NotRunningNote})
	}
	return out, nil
}
