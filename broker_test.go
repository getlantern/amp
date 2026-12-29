package amp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func TestBroker_Handle_Integration(t *testing.T) {
	priv, pub := newTestKeyPair(t)
	broker := NewBroker([]*rsa.PrivateKey{priv}, nil)

	// Start test HTTP server for the broker to forward requests to
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("X-Backend", "yes")
			w.WriteHeader(200)
			w.Write([]byte("backend response"))
		case "/fail":
			w.WriteHeader(418)
			w.Write([]byte("teapot"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer backend.Close()

	// Broker HTTP server
	brokerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		broker.Handle(w, r)
	}))
	defer brokerSrv.Close()

	brokerURL, err := url.Parse(brokerSrv.URL)
	require.NoError(t, err)

	client, err := NewClient(brokerURL, nil, []string{""}, http.DefaultTransport, pub, func(network string, address string) (net.Conn, error) {
		return net.Dial(network, brokerURL.Host)
	})
	require.NoError(t, err)

	type testCase struct {
		name            string
		method          string
		path            string
		headers         http.Header
		body            []byte
		expectStatus    int
		expectBody      string
		expectHeader    string
		expectHeaderVal string
	}

	tests := []testCase{
		{
			name:            "success",
			method:          "GET",
			path:            backend.URL + "/ok",
			expectStatus:    200,
			expectBody:      "backend response",
			expectHeader:    "X-Backend",
			expectHeaderVal: "yes",
		},
		{
			name:         "backend error",
			method:       "GET",
			path:         backend.URL + "/fail",
			expectStatus: 418,
			expectBody:   "teapot",
		},
		{
			name:         "not found",
			method:       "GET",
			path:         backend.URL + "/notfound",
			expectStatus: 404,
		},
		{
			name:         "post with body",
			method:       "POST",
			path:         backend.URL + "/ok",
			body:         []byte("hello"),
			expectStatus: 200,
			expectBody:   "backend response",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
			require.NoError(t, err)
			req.Header = tc.headers

			rt, err := client.RoundTripper()
			require.NoError(t, err)
			resp, err := rt.RoundTrip(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, tc.expectStatus, resp.StatusCode)
			if tc.expectBody != "" {
				body, _ := io.ReadAll(resp.Body)
				assert.Equal(t, tc.expectBody, string(body))
			}
			if tc.expectHeader != "" {
				assert.Equal(t, tc.expectHeaderVal, resp.Header.Get(tc.expectHeader))
			}
		})
	}
}

func TestBroker_Handle_AcceptsRetiredKey(t *testing.T) {
	current, _ := newTestKeyPair(t)
	retired, retiredPub := newTestKeyPair(t)
	broker := NewBroker([]*rsa.PrivateKey{current, retired}, nil)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	brokerSrv := httptest.NewServer(http.HandlerFunc(broker.Handle))
	defer brokerSrv.Close()
	brokerURL, err := url.Parse(brokerSrv.URL)
	require.NoError(t, err)

	client, err := NewClient(brokerURL, nil, []string{""}, http.DefaultTransport, retiredPub, func(network string, _ string) (net.Conn, error) {
		return net.Dial(network, brokerURL.Host)
	})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, backend.URL+"/user-data", http.NoBody)
	require.NoError(t, err)
	rt, err := client.RoundTripper()
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "ok", string(body))
}

// recordingSpan keeps the attributes set on it.
type recordingSpan struct {
	trace.Span
	attrs []attribute.KeyValue
}

func (s *recordingSpan) SetAttributes(kv ...attribute.KeyValue) { s.attrs = append(s.attrs, kv...) }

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

func TestBroker_Handle_InvalidPath(t *testing.T) {
	priv, _ := newTestKeyPair(t)
	broker := NewBroker([]*rsa.PrivateKey{priv}, nil)
	req := httptest.NewRequest("GET", "/amp/invalidprefix/foobar", nil)
	w := httptest.NewRecorder()
	broker.Handle(w, req)
	resp := w.Result()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}
