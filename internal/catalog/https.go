package catalog

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
)

// DefaultCatalogURL is the public Docker MCP catalog, versioned v3. It is
// fetched once, now, by the operator at import time (ADR-0067 §5): a fetch is
// always operator-initiated, never triggered by web content or tool output.
const DefaultCatalogURL = "https://desktop.docker.com/mcp/catalog/v3/catalog.yaml"

// httpsCatalog is the real CatalogSource: it GETs catalog.yaml over the
// operator host's egress. It is an adapter, kept out of the pure logic so
// tests fetch from a fixture and never touch the network.
type httpsCatalog struct {
	url    string
	client *http.Client
}

// NewHTTPSCatalog returns the real catalog source for url (DefaultCatalogURL
// when empty).
func NewHTTPSCatalog(url string) CatalogSource {
	if url == "" {
		url = DefaultCatalogURL
	}
	return &httpsCatalog{url: url, client: http.DefaultClient}
}

// Fetch GETs the catalog, reading at most maxCatalogBytes+1 so an
// over-ceiling document is reported rather than streamed without bound. Parse
// enforces the same ceiling, so the two agree.
func (c *httpsCatalog) Fetch(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, fmt.Errorf("catalog: build request: %w", err)
	}
	// A generic client name: the catalog is a public static file, and this
	// request carries nothing about the operator or their deployment.
	req.Header.Set("User-Agent", "gatte-catalog-importer")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("catalog: GET %s: %w", c.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("catalog: GET %s: %s", c.url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("catalog: read body: %w", err)
	}
	if int64(len(data)) > maxCatalogBytes {
		return nil, fmt.Errorf("catalog: document over the %d-byte ceiling", maxCatalogBytes)
	}
	return data, nil
}

// fileCatalog is a CatalogSource backed by a local file, for an operator who
// has already downloaded catalog.yaml (and so needs no egress at import
// time). It is the adapter `catalog ... -catalog-file PATH` selects.
type fileCatalog struct {
	path string
}

// NewFileCatalog returns a catalog source that reads path.
func NewFileCatalog(path string) CatalogSource {
	return &fileCatalog{path: path}
}

// Fetch reads the file, enforcing the same ceiling as the HTTPS adapter.
func (c *fileCatalog) Fetch(ctx context.Context) ([]byte, error) {
	data, err := os.ReadFile(c.path)
	if err != nil {
		return nil, fmt.Errorf("catalog: read %s: %w", c.path, err)
	}
	if int64(len(data)) > maxCatalogBytes {
		return nil, fmt.Errorf("catalog: %s is over the %d-byte ceiling", c.path, maxCatalogBytes)
	}
	return data, nil
}
