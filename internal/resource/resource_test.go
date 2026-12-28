package resource

import (
	"context"
	"errors"
	"testing"
)

func TestFakeReaderReturnsSeededAndPlaceholderRows(t *testing.T) {
	r := &FakeReader{By: map[string]Usage{
		"casemgmt": {Measured: true, CPUPercent: 12.5, MemUsedBytes: 100 << 20, MemLimitBytes: 512 << 20,
			ImageBytes: 80 << 20, RWBytes: 4 << 20},
	}}
	got, err := r.Measure(context.Background(), []Target{
		{Backend: "casemgmt", ContainerName: "mcp-gw-casemgmt-ab"},
		{Backend: "logsearch", ContainerName: "mcp-gw-logsearch-cd"},
	})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 rows, got %d", len(got))
	}
	if !got[0].Measured || got[0].Backend != "casemgmt" {
		t.Errorf("row 0: want measured casemgmt, got %+v", got[0])
	}
	if want := uint64(84 << 20); got[0].DiskTotalBytes() != want {
		t.Errorf("disk total = %d, want %d", got[0].DiskTotalBytes(), want)
	}
	if got[1].Measured || got[1].Note != NotRunningNote {
		t.Errorf("row 1: want placeholder with NotRunningNote, got %+v", got[1])
	}
}

func TestFakeReaderPropagatesWholeCallError(t *testing.T) {
	sentinel := errors.New("podman not on PATH")
	r := &FakeReader{Err: sentinel}
	if _, err := r.Measure(context.Background(), []Target{{Backend: "x"}}); !errors.Is(err, sentinel) {
		t.Fatalf("want sentinel error, got %v", err)
	}
}
