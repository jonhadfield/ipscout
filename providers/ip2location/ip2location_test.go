package ip2location

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/jonhadfield/ipscout/cache"
	"github.com/jonhadfield/ipscout/providers"
	"github.com/jonhadfield/ipscout/session"
	"github.com/stretchr/testify/require"
)

const (
	testHost    = "8.8.8.8"
	fixturePath = "testdata/ip2location_8_8_8_8_report.json"
)

type mockTransport struct {
	status  int
	body    []byte
	lastURL string
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	m.lastURL = req.URL.String()
	return &http.Response{
		StatusCode: m.status,
		Body:       io.NopCloser(bytes.NewReader(m.body)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func newClient(t *testing.T, useTestData bool, apiKey string, mt *mockTransport) *Client {
	t.Helper()

	lg := slog.New(slog.NewTextHandler(io.Discard, nil))

	db, err := cache.Create(lg, filepath.Join(t.TempDir(), ".config", "ipscout"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	hc := retryablehttp.NewClient()
	hc.Logger = nil
	hc.RetryMax = 0
	if mt != nil {
		hc.HTTPClient.Transport = mt
	}

	sess := session.Session{
		Logger:     lg,
		Stats:      session.CreateStats(),
		Cache:      db,
		HTTPClient: hc,
	}
	sess.UseTestData = useTestData
	sess.Host = netip.MustParseAddr(testHost)

	enabled := true
	sess.Providers.IP2Location.Enabled = &enabled
	sess.Providers.IP2Location.APIKey = apiKey

	pc, err := NewProviderClient(sess)
	require.NoError(t, err)

	return pc.(*Client)
}

func TestEnabled(t *testing.T) {
	t.Parallel()

	pc := &Client{}
	require.False(t, pc.Enabled())

	enabled := true
	pc.Providers.IP2Location.Enabled = &enabled
	require.True(t, pc.Enabled())
}

func TestFindHostKeylessAndTable(t *testing.T) {
	t.Parallel()

	body, err := os.ReadFile(fixturePath)
	require.NoError(t, err)

	mt := &mockTransport{status: http.StatusOK, body: body}
	pc := newClient(t, false, "", mt)
	require.NoError(t, pc.Initialise())

	raw, err := pc.FindHost()
	require.NoError(t, err)
	require.Equal(t, "https://api.ip2location.io/?ip=8.8.8.8", mt.lastURL)

	indicators, err := pc.ExtractThreatIndicators(raw)
	require.NoError(t, err)
	require.Equal(t, "US", indicators.Indicators["CountryCode"])
	require.Equal(t, "false", indicators.Indicators["Proxy"])

	tw, err := pc.CreateTable(raw)
	require.NoError(t, err)
	require.NotNil(t, tw)
	rendered := (*tw).Render()
	require.Contains(t, rendered, "Mountain View")
	require.Contains(t, rendered, "Google LLC")
	require.Contains(t, rendered, "-08:00")
}

func TestFindHostWithOptionalAPIKey(t *testing.T) {
	t.Parallel()

	body, err := os.ReadFile(fixturePath)
	require.NoError(t, err)

	mt := &mockTransport{status: http.StatusOK, body: body}
	pc := newClient(t, false, "my-test-key", mt)
	require.NoError(t, pc.Initialise())

	_, err = pc.FindHost()
	require.NoError(t, err)
	require.Contains(t, mt.lastURL, "ip=8.8.8.8")
	require.Contains(t, mt.lastURL, "key=my-test-key")
}

func TestFindHostErrorAndNoMatch(t *testing.T) {
	t.Parallel()

	mtErr := &mockTransport{
		status: http.StatusOK,
		body:   []byte(`{"error":{"error_code":10001,"error_message":"Invalid API key."}}`),
	}
	pcErr := newClient(t, false, "bad", mtErr)
	_, err := pcErr.FindHost()
	require.Error(t, err)
	require.Contains(t, err.Error(), "Invalid API key")

	mtEmpty := &mockTransport{
		status: http.StatusOK,
		body:   []byte(`{"ip":"10.0.0.1","country_code":"-"}`),
	}
	pcEmpty := newClient(t, false, "", mtEmpty)
	_, err = pcEmpty.FindHost()
	require.ErrorIs(t, err, providers.ErrNoMatchFound)
}

func TestUseTestData(t *testing.T) {
	t.Parallel()

	pc := newClient(t, true, "", nil)
	raw, err := pc.FindHost()
	require.NoError(t, err)
	require.Contains(t, string(raw), "Mountain View")
}
