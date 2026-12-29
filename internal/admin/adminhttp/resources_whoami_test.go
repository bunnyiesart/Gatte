package adminhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/admin"
	"github.com/bunnyiesart/Gatte/internal/admin/adminhttp"
	"github.com/bunnyiesart/Gatte/internal/audit"
	"github.com/bunnyiesart/Gatte/internal/config"
	"github.com/bunnyiesart/Gatte/internal/resource"
	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

type emptyResourceReader struct{}

func (emptyResourceReader) Usage(context.Context) (map[string]resource.Usage, error) {
	return map[string]resource.Usage{}, nil
}

func (emptyResourceReader) History(context.Context, string, time.Time) ([]resource.Sample, error) {
	return nil, nil
}

func whoamiFeatures(t *testing.T, res resource.StateReader) []string {
	t.Helper()
	cfg := &config.Config{Database: ":memory:"}
	svc, err := admin.New(admin.Deps{
		Config:    func() (*config.Config, error) { return cfg, nil },
		Resources: res,
		Record:    func(context.Context, *config.Config, audit.Record) error { return nil },
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	sock, _ := serve(t, adminhttp.Options{Socket: adminapi.SocketOperator, Service: svc})
	_, _, body := call(t, sock, "GET", "/v1/whoami", "", nil)
	var me adminapi.WhoAmI
	if err := json.Unmarshal(body, &me); err != nil {
		t.Fatal(err)
	}
	return me.Features
}

func TestWhoami_ListsBackendResourcesOnlyWhenWired(t *testing.T) {
	if f := whoamiFeatures(t, emptyResourceReader{}); !slices.Contains(f, adminapi.FeatureBackendResources) {
		t.Errorf("whoami did not list %s with Resources wired: %v", adminapi.FeatureBackendResources, f)
	}
	if f := whoamiFeatures(t, nil); slices.Contains(f, adminapi.FeatureBackendResources) {
		t.Errorf("whoami listed %s with no Resources wired: %v", adminapi.FeatureBackendResources, f)
	}
}
