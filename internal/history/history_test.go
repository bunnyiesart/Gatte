package history

import (
	"errors"
	"testing"
	"time"
)

func TestRecord_Validate(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	ok := Record{Tool: "edr.isolate_host", Upstream: "edr", Subject: "sub-ana", Requested: now}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a complete record did not validate: %v", err)
	}
	// Empty bodies are allowed (a call with no arguments, or no result).
	if err := (Record{Tool: "t", Upstream: "u", Subject: "s", Requested: now}).Validate(); err != nil {
		t.Errorf("empty bodies must be allowed: %v", err)
	}

	for _, c := range []struct {
		name string
		r    Record
	}{
		{"no tool", Record{Upstream: "u", Subject: "s", Requested: now}},
		{"blank tool", Record{Tool: "  ", Upstream: "u", Subject: "s", Requested: now}},
		{"no upstream", Record{Tool: "t", Subject: "s", Requested: now}},
		{"no subject", Record{Tool: "t", Upstream: "u", Requested: now}},
		{"no requested time", Record{Tool: "t", Upstream: "u", Subject: "s"}},
	} {
		if err := c.r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v, want ErrInvalid", c.name, err)
		}
	}
}
