package amp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

func newTestKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return priv, &priv.PublicKey
}

// fakeNet stands in for DNS and the network: names resolve to the addresses
// in hosts, and a connection to an address in routes lands on the matching
// local test server. Every name the broker looks up and every address it
// dials is recorded.
type fakeNet struct {
	hosts  map[string][]netip.Addr
	routes map[netip.Addr]string

	mu      sync.Mutex
	lookups []string
	dialed  []string
}

func (n *fakeNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	n.lookups = append(n.lookups, host)
	n.mu.Unlock()
	ips, ok := n.hosts[strings.TrimSuffix(host, ".")]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return ips, nil
}

func (n *fakeNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, address)
	n.mu.Unlock()
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	target, ok := n.routes[ap.Addr()]
	if !ok {
		return nil, fmt.Errorf("no route to %s", address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (n *fakeNet) dialedAddrs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

func (n *fakeNet) lookedUp() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.lookups...)
}

// upstream is a test server that counts the requests it receives.
type upstream struct {
	*httptest.Server
	hits atomic.Int32
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

// brokerHarness runs a broker behind a local server and sends requests to it
// through the real AMP client, encrypted to clientKey.
type brokerHarness struct {
	t         *testing.T
	client    Client
	statusMu  sync.Mutex
	statuses  []int
	brokerURL *url.URL
}

func newBrokerHarness(t *testing.T, cfg BrokerConfig, fn *fakeNet, clientKey *rsa.PublicKey) *brokerHarness {
	t.Helper()
	b, err := newBroker(cfg, fn, fn.dial)
	require.NoError(t, err)
	return newHarness(t, b, clientKey)
}

func newHarness(t *testing.T, b Broker, clientKey *rsa.PublicKey) *brokerHarness {
	t.Helper()
	h := &brokerHarness{t: t}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		b.Handle(rec, r)
		h.statusMu.Lock()
		h.statuses = append(h.statuses, rec.Code)
		h.statusMu.Unlock()
		for k, vs := range rec.Header() {
			w.Header()[k] = vs
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(srv.Close)

	var err error
	h.brokerURL, err = url.Parse(srv.URL)
	require.NoError(t, err)
	h.client, err = NewClient(h.brokerURL, nil, []string{""}, http.DefaultTransport, clientKey, func(network, _ string) (net.Conn, error) {
		return net.Dial(network, h.brokerURL.Host)
	})
	require.NoError(t, err)
	return h
}

func (h *brokerHarness) do(req *http.Request) (*http.Response, error) {
	h.t.Helper()
	rt, err := h.client.RoundTripper()
	require.NoError(h.t, err)
	return rt.RoundTrip(req)
}

func (h *brokerHarness) lastStatus() int {
	h.statusMu.Lock()
	defer h.statusMu.Unlock()
	require.NotEmpty(h.t, h.statuses)
	return h.statuses[len(h.statuses)-1]
}

// publicIP and otherPublicIP stand in for upstreams' public addresses. The
// fake network routes them to local test servers.
var (
	publicIP      = netip.MustParseAddr("93.184.215.14")
	otherPublicIP = netip.MustParseAddr("93.184.215.20")
)

// countingTransport counts the requests that go through it.
type countingTransport struct {
	next http.RoundTripper
	n    atomic.Int32
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.next.RoundTrip(req)
}

func TestBroker_ForwardsToAllowlistedOrigin(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	var gotMetadataFlavor, gotListed, gotKept string
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		gotMetadataFlavor = r.Header.Get("Metadata-Flavor")
		gotListed = r.Header.Get("X-Hop")
		gotKept = r.Header.Get("X-Device-Id")
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append([]byte("echo:"), body...))
	})
	fn := &fakeNet{
		hosts:  map[string][]netip.Addr{"api.example": {publicIP}},
		routes: map[netip.Addr]string{publicIP: up.Listener.Addr().String()},
	}
	var wrapper *countingTransport
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example"},
		WrapTransport: func(rt http.RoundTripper) http.RoundTripper {
			wrapper = &countingTransport{next: rt}
			return wrapper
		},
	}, fn, pub)

	// The allowlist entry has no port, so it means port 80; the fake network
	// routes the vetted address to the test server whatever the port.
	req, err := http.NewRequest(http.MethodPost, "http://api.example/api/v1/config-new", bytes.NewReader([]byte("hello")))
	require.NoError(t, err)
	req.Header = http.Header{
		"metadata-flavor": {"Google"}, // non-canonical key must still be dropped
		"Connection":      {"X-Hop"},
		"X-Hop":           {"1"},
		"X-Device-Id":     {"device"},
	}

	resp, err := h.do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "echo:hello", string(body))
	assert.Equal(t, "yes", resp.Header.Get("X-Backend"))
	assert.Empty(t, gotMetadataFlavor, "Metadata-Flavor must not reach the upstream")
	assert.Empty(t, gotListed, "headers named in Connection must not reach the upstream")
	assert.Equal(t, "device", gotKept)
	assert.Equal(t, []string{"93.184.215.14:80"}, fn.dialedAddrs())
	require.NotNil(t, wrapper)
	assert.Equal(t, int32(1), wrapper.n.Load(), "requests go through WrapTransport's wrapper")
}

func TestBroker_RefusesForbiddenTargets(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret")
	})
	upAddr := up.Listener.Addr().String()
	metadataIP := netip.MustParseAddr("169.254.169.254")
	privateIP := netip.MustParseAddr("10.0.0.5")
	fn := &fakeNet{
		hosts: map[string][]netip.Addr{
			"api.example":   {publicIP},
			"other.example": {otherPublicIP},
			// Allowlisted names whose DNS answer points into the private
			// network, alone or mixed with a public address.
			"rebind.example": {privateIP},
			"mixed.example":  {publicIP, metadataIP},
		},
		routes: map[netip.Addr]string{publicIP: upAddr, otherPublicIP: upAddr, metadataIP: upAddr, privateIP: upAddr},
	}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example", "http://rebind.example", "http://mixed.example"},
	}, fn, pub)

	// Refused by the allowlist, before any lookup or dial.
	offList := []struct {
		name string
		url  string
	}{
		{"public host off the allowlist", "http://other.example/"},
		{"allowlisted host on another port", "http://api.example:8200/"},
		{"allowlisted host over another scheme", "https://api.example/"},
		{"allowlisted host with userinfo", "http://user:pw@api.example/"},
		{"non-ASCII host that lower-cases to an allowlisted one", "http://ap\u0130.example/"},
		{"metadata IP", "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"},
		{"metadata name", "http://metadata.google.internal/computeMetadata/v1/project/project-id"},
		{"loopback", "http://127.0.0.1:" + fmt.Sprint(up.Listener.Addr().(*net.TCPAddr).Port) + "/"},
		{"IPv6 loopback", "http://[::1]/"},
	}
	// On the allowlist, refused by the dial-time address check.
	blockedAtDial := []struct {
		name string
		url  string
	}{
		{"private IP behind allowlisted name", "http://rebind.example/v1/sys/health"},
		{"metadata IP among allowlisted name's addresses", "http://mixed.example/"},
	}
	run := func(name, target string) {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, target, http.NoBody)
			require.NoError(t, err)
			req.Header.Set("Metadata-Flavor", "Google")

			_, err = h.do(req)
			assert.ErrorIs(t, err, errUnexpectedBrokerError)
			assert.Equal(t, http.StatusForbidden, h.lastStatus())
		})
	}
	for _, tc := range offList {
		run(tc.name, tc.url)
	}
	assert.Empty(t, fn.lookedUp(), "off-list targets must be refused before any lookup")
	for _, tc := range blockedAtDial {
		run(tc.name, tc.url)
	}
	assert.ElementsMatch(t, []string{"rebind.example.", "mixed.example."}, fn.lookedUp())
	assert.Empty(t, fn.dialedAddrs(), "the broker must not open a connection to a forbidden address")
	assert.Zero(t, up.hits.Load())
}

func TestBroker_Redirects(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	blocked := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret")
	})
	allowed := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "landed")
	})
	privateIP := netip.MustParseAddr("10.0.0.5")
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-blocked-host":
			http.Redirect(w, r, "http://blocked.example/secret", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/computeMetadata/v1/", http.StatusFound)
		case "/to-allowed":
			http.Redirect(w, r, "http://second.example/landing", http.StatusFound)
		case "/to-private":
			http.Redirect(w, r, "http://rebind.example/", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			// /chain/0 to /chain/8 redirect to the next hop; /chain/9, the
			// tenth request, redirects off the allowlist.
			var n int
			if _, err := fmt.Sscanf(r.URL.Path, "/chain/%d", &n); err == nil {
				if n < 9 {
					http.Redirect(w, r, fmt.Sprintf("/chain/%d", n+1), http.StatusFound)
				} else {
					http.Redirect(w, r, "http://blocked.example/secret", http.StatusFound)
				}
			}
		}
	})
	secondIP := netip.MustParseAddr("93.184.215.30")
	fn := &fakeNet{
		hosts: map[string][]netip.Addr{
			"api.example":     {publicIP},
			"blocked.example": {otherPublicIP},
			"second.example":  {secondIP},
			"rebind.example":  {privateIP},
		},
		routes: map[netip.Addr]string{
			publicIP:      up.Listener.Addr().String(),
			otherPublicIP: blocked.Listener.Addr().String(),
			secondIP:      allowed.Listener.Addr().String(),
			privateIP:     blocked.Listener.Addr().String(),
		},
	}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example", "http://second.example", "http://rebind.example"},
	}, fn, pub)
	get := func(t *testing.T, path string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "http://api.example"+path, http.NoBody)
		require.NoError(t, err)
		return h.do(req)
	}

	for _, path := range []string{"/to-blocked-host", "/to-metadata"} {
		t.Run("not followed off the allowlist "+path, func(t *testing.T) {
			resp, err := get(t, path)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusFound, resp.StatusCode, "the redirect goes back to the client")
			assert.NotEmpty(t, resp.Header.Get("Location"))
		})
	}
	t.Run("followed between allowlisted origins", func(t *testing.T) {
		resp, err := get(t, "/to-allowed")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "landed", string(body))
	})
	t.Run("allowlisted target resolving privately", func(t *testing.T) {
		_, err := get(t, "/to-private")
		assert.ErrorIs(t, err, errUnexpectedBrokerError)
		assert.Equal(t, http.StatusForbidden, h.lastStatus())
	})
	t.Run("redirect loop", func(t *testing.T) {
		_, err := get(t, "/loop")
		assert.ErrorIs(t, err, errUnexpectedBrokerError)
		assert.Equal(t, http.StatusBadGateway, h.lastStatus())
	})
	t.Run("off-list redirect at the hop limit", func(t *testing.T) {
		resp, err := get(t, "/chain/0")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusFound, resp.StatusCode, "the redirect goes back to the client")
		assert.Equal(t, "http://blocked.example/secret", resp.Header.Get("Location"))
	})

	assert.Zero(t, blocked.hits.Load())
	assert.Equal(t, int32(1), allowed.hits.Load())
	for _, addr := range fn.dialedAddrs() {
		assert.Contains(t, []string{"93.184.215.14:80", "93.184.215.30:80"}, addr)
	}
}

func TestBroker_StatusMapping(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fail":
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, "teapot")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	unroutedIP := netip.MustParseAddr("93.184.215.40")
	fn := &fakeNet{
		hosts: map[string][]netip.Addr{
			"api.example":  {publicIP},
			"down.example": {unroutedIP},
		},
		routes: map[netip.Addr]string{publicIP: up.Listener.Addr().String()},
	}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example", "http://down.example"},
	}, fn, pub)

	for _, tc := range []struct {
		path, wantBody string
		wantStatus     int
	}{
		{"/fail", "teapot", http.StatusTeapot},
		{"/missing", "", http.StatusNotFound},
	} {
		t.Run("upstream status passes through "+tc.path, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "http://api.example"+tc.path, http.NoBody)
			require.NoError(t, err)
			resp, err := h.do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, tc.wantStatus, resp.StatusCode)
			assert.Equal(t, tc.wantBody, string(body))
		})
	}
	t.Run("malformed client request", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://api.example/", http.NoBody)
		require.NoError(t, err)
		req.Method = "BAD METHOD"
		_, err = h.do(req)
		assert.ErrorIs(t, err, errUnexpectedBrokerError)
		assert.Equal(t, http.StatusBadRequest, h.lastStatus())
	})
	t.Run("upstream unreachable", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://down.example/", http.NoBody)
		require.NoError(t, err)
		_, err = h.do(req)
		assert.ErrorIs(t, err, errUnexpectedBrokerError)
		assert.Equal(t, http.StatusBadGateway, h.lastStatus())
	})
}

func TestBroker_Timeout(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	})
	fn := &fakeNet{
		hosts:  map[string][]netip.Addr{"api.example": {publicIP}},
		routes: map[netip.Addr]string{publicIP: up.Listener.Addr().String()},
	}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example"},
		Timeout:     200 * time.Millisecond,
	}, fn, pub)

	req, err := http.NewRequest(http.MethodGet, "http://api.example/slow", http.NoBody)
	require.NoError(t, err)
	start := time.Now()
	_, err = h.do(req)
	assert.ErrorIs(t, err, errUnexpectedBrokerError)
	assert.Equal(t, http.StatusBadGateway, h.lastStatus())
	assert.Less(t, time.Since(start), 5*time.Second)
}

// lockedBuffer is a bytes.Buffer safe for concurrent writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// since returns what was written after the first n bytes, and the length so far.
func (b *lockedBuffer) since(n int) (string, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()[n:], b.buf.Len()
}

// spanBroker hands every request to the broker with span in its context.
type spanBroker struct {
	Broker
	span trace.Span
}

func (s spanBroker) Handle(w http.ResponseWriter, r *http.Request) {
	s.Broker.Handle(w, r.WithContext(trace.ContextWithSpan(r.Context(), s.span)))
}

func TestBroker_RedactsURLsInDiagnostics(t *testing.T) {
	var logs lockedBuffer
	prev, prevWriter, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() {
		// slog.SetDefault also redirects the log package; put both back.
		slog.SetDefault(prev)
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
	})

	priv, pub := newTestKeyPair(t)
	fn := &fakeNet{
		hosts: map[string][]netip.Addr{
			"api.example":    {publicIP},
			"down.example":   {otherPublicIP},
			"rebind.example": {netip.MustParseAddr("10.0.0.5")},
		},
	}
	b, err := newBroker(BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{"http://api.example", "http://down.example", "http://rebind.example"},
	}, fn, fn.dial)
	require.NoError(t, err)
	span := &recordingSpan{Span: trace.SpanFromContext(context.Background())}
	h := newHarness(t, spanBroker{Broker: b, span: span}, pub)

	// Every URL carries secrets in its userinfo, query or fragment.
	for _, tc := range []struct {
		name       string
		url        *url.URL
		wantStatus int
		wantLog    string
	}{
		{"off the allowlist", &url.URL{Scheme: "http", User: url.UserPassword("user", "pw-SECRET"), Host: "api.example", Path: "/x", RawQuery: "token=SECRET", Fragment: "frag-SECRET"}, http.StatusForbidden, "http://api.example/x"},
		{"malformed", &url.URL{Scheme: "http", Host: "api.example:port", Path: "/x", RawQuery: "token=SECRET", Fragment: "frag-SECRET"}, http.StatusBadRequest, "invalid port"},
		{"upstream unreachable", &url.URL{Scheme: "http", Host: "down.example", Path: "/x", RawQuery: "token=SECRET", Fragment: "frag-SECRET"}, http.StatusBadGateway, "http://down.example/x"},
		{"blocked at dial", &url.URL{Scheme: "http", Host: "rebind.example", Path: "/x", RawQuery: "token=SECRET", Fragment: "frag-SECRET"}, http.StatusForbidden, "http://rebind.example/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, logsFrom := logs.since(0)
			errsFrom := len(span.recordedErrors())

			req, err := http.NewRequest(http.MethodGet, "http://api.example/", http.NoBody)
			require.NoError(t, err)
			req.URL = tc.url
			_, err = h.do(req)
			assert.ErrorIs(t, err, errUnexpectedBrokerError)
			assert.Equal(t, tc.wantStatus, h.lastStatus())

			out, _ := logs.since(logsFrom)
			assert.NotContains(t, out, "SECRET")
			assert.Contains(t, out, tc.wantLog)
			errs := span.recordedErrors()[errsFrom:]
			require.Len(t, errs, 1)
			assert.NotContains(t, errs[0], "SECRET")
		})
	}
}

// TestNewBroker_RefusesLoopbackName drives the production constructor, with
// the system resolver and dialer, at an allowlisted name that resolves to
// loopback.
func TestNewBroker_RefusesLoopbackName(t *testing.T) {
	// The broker looks names up fully qualified; without an answer for
	// localhost. it fails with 502 and checks nothing.
	if ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", "localhost."); err != nil || len(ips) == 0 {
		t.Skipf("the system resolver has no address for localhost.: %v", err)
	}
	priv, pub := newTestKeyPair(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret")
	})
	port := up.Listener.Addr().(*net.TCPAddr).Port
	b, err := NewBroker(BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{priv},
		Allowlist:   []string{fmt.Sprintf("http://localhost:%d", port)},
	})
	require.NoError(t, err)
	h := newHarness(t, b, pub)

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost:%d/", port), http.NoBody)
	require.NoError(t, err)
	_, err = h.do(req)
	assert.ErrorIs(t, err, errUnexpectedBrokerError)
	assert.Equal(t, http.StatusForbidden, h.lastStatus())
	assert.Zero(t, up.hits.Load())
}

func TestNewBroker_RejectsInvalidConfig(t *testing.T) {
	priv, _ := newTestKeyPair(t)
	keys := []*rsa.PrivateKey{priv}
	allow := []string{"https://api.example"}
	for name, cfg := range map[string]BrokerConfig{
		"no keys":          {Allowlist: allow},
		"nil key":          {PrivateKeys: []*rsa.PrivateKey{priv, nil}, Allowlist: allow},
		"no allowlist":     {PrivateKeys: keys},
		"nil wrapper":      {PrivateKeys: keys, Allowlist: allow, WrapTransport: func(http.RoundTripper) http.RoundTripper { return nil }},
		"negative timeout": {PrivateKeys: keys, Allowlist: allow, Timeout: -time.Second},
		"bad allowlist":    {PrivateKeys: keys, Allowlist: []string{"https://api.example/path"}},
		"blocked origin":   {PrivateKeys: keys, Allowlist: []string{"http://127.0.0.1"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewBroker(cfg)
			assert.Error(t, err)
		})
	}
}

func TestBroker_AcceptsRetiredKey(t *testing.T) {
	current, _ := newTestKeyPair(t)
	retired, retiredPub := newTestKeyPair(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	fn := &fakeNet{
		hosts:  map[string][]netip.Addr{"api.example": {publicIP}},
		routes: map[netip.Addr]string{publicIP: up.Listener.Addr().String()},
	}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{current, retired},
		Allowlist:   []string{"http://api.example"},
	}, fn, retiredPub)

	req, err := http.NewRequest(http.MethodGet, "http://api.example/user-data", http.NoBody)
	require.NoError(t, err)
	resp, err := h.do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "ok", string(body))
}

func TestBroker_RejectsUnknownKey(t *testing.T) {
	current, _ := newTestKeyPair(t)
	_, otherPub := newTestKeyPair(t)
	fn := &fakeNet{}
	h := newBrokerHarness(t, BrokerConfig{
		PrivateKeys: []*rsa.PrivateKey{current},
		Allowlist:   []string{"http://api.example"},
	}, fn, otherPub)

	req, err := http.NewRequest(http.MethodGet, "http://api.example/user-data", http.NoBody)
	require.NoError(t, err)
	_, err = h.do(req)
	assert.ErrorIs(t, err, errUnexpectedBrokerError)
	assert.Equal(t, http.StatusBadRequest, h.lastStatus())
	assert.Empty(t, fn.dialedAddrs())
}

// recordingSpan keeps the attributes set on it.
type recordingSpan struct {
	trace.Span
	mu    sync.Mutex
	attrs []attribute.KeyValue
	errs  []string
}

func (s *recordingSpan) SetAttributes(kv ...attribute.KeyValue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attrs = append(s.attrs, kv...)
}

func (s *recordingSpan) RecordError(err error, _ ...trace.EventOption) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, err.Error())
}

func (s *recordingSpan) recordedErrors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.errs...)
}

// TestGetPayload_TriesKeysInOrder checks which key decrypts a request and
// that the amp.key_index span attribute reports it.
func TestGetPayload_TriesKeysInOrder(t *testing.T) {
	current, currentPub := newTestKeyPair(t)
	retired, retiredPub := newTestKeyPair(t)
	_, otherPub := newTestKeyPair(t)
	// current appears twice: the first matching key must win.
	keys := []*rsa.PrivateKey{current, retired, current}

	tests := []struct {
		name      string
		clientKey *rsa.PublicKey
		wantIndex int64
		wantErr   bool
	}{
		{name: "current key", clientKey: currentPub, wantIndex: 0},
		{name: "retired key", clientKey: retiredPub, wantIndex: 1},
		{name: "unknown key", clientKey: otherPub, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Capture the encoded request the client sends, then decode it.
			paths := make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths <- strings.TrimPrefix(r.URL.Path, "/amp/client/")
				w.WriteHeader(http.StatusTeapot)
			}))
			defer srv.Close()
			srvURL, err := url.Parse(srv.URL)
			require.NoError(t, err)
			client, err := NewClient(srvURL, nil, []string{""}, http.DefaultTransport, tc.clientKey, func(network string, _ string) (net.Conn, error) {
				return net.Dial(network, srvURL.Host)
			})
			require.NoError(t, err)
			rt, err := client.RoundTripper()
			require.NoError(t, err)
			req, err := http.NewRequest(http.MethodGet, "https://api.example/user-data", http.NoBody)
			require.NoError(t, err)
			_, err = rt.RoundTrip(req)
			require.ErrorIs(t, err, errUnexpectedBrokerError, "the capturing server answers 418")

			var path string
			select {
			case path = <-paths:
			case <-time.After(5 * time.Second):
				t.Fatal("the client sent no request")
			}
			ampRequest, err := getPayload(path, keys)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "https://api.example/user-data", ampRequest.ClientRequest.URL)

			span := &recordingSpan{Span: trace.SpanFromContext(context.Background())}
			handleTrace(trace.ContextWithSpan(context.Background(), span), ampRequest, 0)
			var gotIndex *int64
			for _, kv := range span.attrs {
				if kv.Key == "amp.key_index" {
					v := kv.Value.AsInt64()
					gotIndex = &v
				}
			}
			require.NotNil(t, gotIndex, "amp.key_index not set")
			assert.Equal(t, tc.wantIndex, *gotIndex)
		})
	}
}

// trackedConn records whether it was closed.
type trackedConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// scriptedDialer connects instantly by default. An address in stall never
// connects: the attempt waits for its context to end, and how long it waited
// is recorded. An address in delay connects after that delay, whatever its
// context says. Every connection made is kept by address.
type scriptedDialer struct {
	stall map[string]bool
	delay map[string]time.Duration

	mu     sync.Mutex
	waited map[string]time.Duration
	conns  map[string]*trackedConn
}

func (s *scriptedDialer) dial(ctx context.Context, _, address string) (net.Conn, error) {
	if s.stall[address] {
		start := time.Now()
		<-ctx.Done()
		s.mu.Lock()
		s.waited[address] = time.Since(start)
		s.mu.Unlock()
		return nil, ctx.Err()
	}
	time.Sleep(s.delay[address])
	c, peer := net.Pipe()
	_ = peer.Close()
	tc := &trackedConn{Conn: c}
	s.mu.Lock()
	s.conns[address] = tc
	s.mu.Unlock()
	return tc, nil
}

func (s *scriptedDialer) waitedFor(address string) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.waited[address]
	return d, ok
}

func (s *scriptedDialer) conn(address string) *trackedConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[address]
}

func newScriptedDialer(stall []string, delay map[string]time.Duration) *scriptedDialer {
	s := &scriptedDialer{stall: map[string]bool{}, delay: delay, waited: map[string]time.Duration{}, conns: map[string]*trackedConn{}}
	for _, a := range stall {
		s.stall[a] = true
	}
	return s
}

func TestGuardedDialer_SplitsTimeoutAcrossAddresses(t *testing.T) {
	stalled := netip.MustParseAddr("93.184.215.50")
	res := &fakeNet{hosts: map[string][]netip.Addr{"api.example": {stalled, publicIP}}}
	sd := newScriptedDialer([]string{"93.184.215.50:80"}, nil)
	d := &guardedDialer{resolver: res, dial: sd.dial, timeout: 2 * time.Second}

	conn, err := d.DialContext(context.Background(), "tcp", "api.example:80")
	require.NoError(t, err)
	assert.Same(t, sd.conn("93.184.215.14:80"), conn)
	_ = conn.Close()
	waited, ok := sd.waitedFor("93.184.215.50:80")
	require.True(t, ok)
	assert.Less(t, waited, 1500*time.Millisecond, "the stalled address must leave time for the next one")
	assert.Equal(t, []string{"api.example."}, res.lookedUp(), "names are resolved fully qualified")
}

func TestGuardedDialer_FallsBackToOtherFamily(t *testing.T) {
	stalled := netip.MustParseAddr("2606:2800:220:1::1")
	res := &fakeNet{hosts: map[string][]netip.Addr{"api.example": {stalled, publicIP}}}
	sd := newScriptedDialer([]string{"[2606:2800:220:1::1]:443"}, nil)
	d := &guardedDialer{resolver: res, dial: sd.dial, timeout: 30 * time.Second}

	start := time.Now()
	conn, err := d.DialContext(context.Background(), "tcp", "api.example:443")
	require.NoError(t, err)
	assert.Less(t, time.Since(start), 5*time.Second, "IPv4 must be tried while IPv6 stalls")
	assert.Same(t, sd.conn("93.184.215.14:443"), conn)
	_ = conn.Close()
	// The stalled IPv6 attempt was started first and is canceled once IPv4
	// wins.
	require.Eventually(t, func() bool {
		_, ok := sd.waitedFor("[2606:2800:220:1::1]:443")
		return ok
	}, 5*time.Second, 10*time.Millisecond)
}

func TestGuardedDialer_ClosesLosingConnection(t *testing.T) {
	slow := netip.MustParseAddr("2606:2800:220:1::1")
	res := &fakeNet{hosts: map[string][]netip.Addr{"api.example": {slow, publicIP}}}
	// IPv6 goes first but connects only after IPv4, which starts 300ms
	// later, has won.
	sd := newScriptedDialer(nil, map[string]time.Duration{"[2606:2800:220:1::1]:443": time.Second})
	d := &guardedDialer{resolver: res, dial: sd.dial, timeout: 30 * time.Second}

	conn, err := d.DialContext(context.Background(), "tcp", "api.example:443")
	require.NoError(t, err)
	assert.Same(t, sd.conn("93.184.215.14:443"), conn)
	_ = conn.Close()
	require.Eventually(t, func() bool {
		c := sd.conn("[2606:2800:220:1::1]:443")
		return c != nil && c.closed.Load()
	}, 5*time.Second, 10*time.Millisecond, "the losing connection must be closed")
}

func TestGuardedDialer_TrailingDotIPLiteral(t *testing.T) {
	res := &fakeNet{}
	sd := newScriptedDialer(nil, nil)
	d := &guardedDialer{resolver: res, dial: sd.dial, timeout: 2 * time.Second}

	conn, err := d.DialContext(context.Background(), "tcp", "93.184.215.14.:80")
	require.NoError(t, err)
	_ = conn.Close()
	assert.NotNil(t, sd.conn("93.184.215.14:80"))
	assert.Empty(t, res.lookedUp(), "an IP literal is never looked up")

	_, err = d.DialContext(context.Background(), "tcp", "169.254.169.254.:80")
	assert.ErrorIs(t, err, errForbiddenTarget)
}

func TestRefuseBlockedSocket(t *testing.T) {
	for _, addr := range []string{"169.254.169.254:80", "127.0.0.1:443", "[::1]:80", "[fd20:ce::254]:80", "10.0.0.5:8200"} {
		assert.ErrorIs(t, refuseBlockedSocket("tcp", addr, nil), errForbiddenTarget, addr)
	}
	assert.ErrorIs(t, refuseBlockedSocket("tcp", "not-an-address", nil), errForbiddenTarget)
	assert.NoError(t, refuseBlockedSocket("tcp4", "93.184.215.14:443", nil))
}

func TestSanitizeHeaders(t *testing.T) {
	in := http.Header{
		"metadata-flavor":           {"Google"},
		"x-google-metadata-request": {"True"},
		"connection":                {"keep-alive, X-Listed-A", "Proxy-Connection"},
		"Proxy-Connection":          {"X-Listed-B"},
		"Keep-Alive":                {"timeout=5"},
		"Proxy-Authenticate":        {"Basic"},
		"Proxy-Authorization":       {"Basic Zm9vOmJhcg=="},
		"Te":                        {"trailers"},
		"Trailer":                   {"X-Checksum"},
		"Transfer-Encoding":         {"chunked"},
		"Upgrade":                   {"h2c"},
		"Host":                      {"internal.example"},
		"x-listed-a":                {"1"},
		"X-Listed-B":                {"1"},
		"Accept":                    {"application/json", "text/plain"},
		"x-device-id":               {"device"},
		"user-agent":                nil,
	}
	got := sanitizeHeaders(in)
	assert.Equal(t, http.Header{
		"Accept":      {"application/json", "text/plain"},
		"X-Device-Id": {"device"},
		"User-Agent":  nil, // present without values: suppresses Go's default
	}, got)
}

func TestBlockedAddr(t *testing.T) {
	blocked := []string{
		"169.254.169.254", "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1",
		"0.1.2.3", "192.0.0.8",
		"100.64.0.1", "100.100.100.200", "0.0.0.0", "255.255.255.255", "224.0.0.1",
		"168.63.129.16", "192.0.2.1", "198.51.100.1", "203.0.113.10", "198.18.0.1", "240.0.0.1",
		"::", "::1", "fe80::1", "fd20:ce::254", "fd00:ec2::254", "ff02::1", "fec0::1",
		"2001:db8::1", "2001::a9fe:a9fe", "2001:2::1", "2002:a9fe:a9fe::", "100::1", "100:0:0:1::1", "3fff::1",
		"5f00::1", "64:ff9b:1::1", "192.88.99.1",
		"::ffff:169.254.169.254", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "::a9fe:a9fe",
	}
	for _, s := range blocked {
		assert.True(t, blockedAddr(netip.MustParseAddr(s)), s)
	}
	public := []string{"34.160.28.49", "188.114.97.0", "185.199.110.133", "93.184.215.14", "2600:1901:0:6d85::"}
	for _, s := range public {
		assert.False(t, blockedAddr(netip.MustParseAddr(s)), s)
	}
}

func TestParseAllowlist(t *testing.T) {
	a, err := parseAllowlist([]string{"https://API.example.com", " https://pro.example.com:443 ", "http://alt.example.com:0080", ""})
	require.NoError(t, err)
	for _, ok := range []string{
		"https://api.example.com/api/v1/config-new",
		"https://api.example.com.:443/x",
		"https://api.example.com:0443/x",
		"https://pro.example.com/user-data",
		"http://alt.example.com/",
	} {
		u, err := url.Parse(ok)
		require.NoError(t, err)
		assert.True(t, a.allows(u), ok)
	}
	for _, no := range []string{
		"http://api.example.com/",
		"https://api.example.com:8443/",
		"https://user:pw@api.example.com/",
		"https://evil.api.example.com/",
		"https://internal.example/",
		"https://ap\u0130.example.com/",
	} {
		u, err := url.Parse(no)
		require.NoError(t, err)
		assert.False(t, a.allows(u), no)
	}

	for _, bad := range [][]string{
		nil,
		{"api.example.com"},
		{"ftp://api.example.com"},
		{"https://api.example.com/api"},
		{"https://api.example.com:70000"},
		{"https://api.example.com:0"},
		{"https://b\u00fccher.example"},
		{"http://169.254.169.254"},
		{"http://metadata.google.internal"},
		{"http://10.0.0.5"},
	} {
		_, err := parseAllowlist(bad)
		assert.Error(t, err, "%q", bad)
	}
}

func TestBroker_Handle_InvalidPath(t *testing.T) {
	priv, _ := newTestKeyPair(t)
	broker, err := NewBroker(BrokerConfig{PrivateKeys: []*rsa.PrivateKey{priv}, Allowlist: []string{"https://api.example"}})
	require.NoError(t, err)
	req := httptest.NewRequest("GET", "/amp/invalidprefix/foobar", nil)
	w := httptest.NewRecorder()
	broker.Handle(w, req)
	resp := w.Result()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}
