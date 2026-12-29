package amp

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/common/amp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/crypto/chacha20poly1305"
)

type broker struct {
	privateKeys []*rsa.PrivateKey
	allowed     allowlist
	client      *http.Client
}

type Broker interface {
	Handle(http.ResponseWriter, *http.Request)
}

// BrokerConfig configures a Broker.
type BrokerConfig struct {
	// PrivateKeys decrypt client requests and are tried in order, so put the
	// current key first. A retired key kept at the end keeps clients that
	// still encrypt to its public key working until they pick up the new one.
	PrivateKeys []*rsa.PrivateKey
	// Allowlist lists the upstream origins the broker forwards to, each as
	// scheme://host or scheme://host:port with scheme http or https. Requests
	// and redirects to anything else are refused. Whatever the allowlist says,
	// the broker never connects to loopback, link-local, private, CGNAT,
	// multicast or other non-public addresses, checked on the resolved IP.
	Allowlist []string
	// Timeout bounds each forwarded request, redirects included. Zero means 60s.
	Timeout time.Duration
	// WrapTransport, if set, wraps the broker's transport, for example to add
	// tracing. The wrapper must send requests through the transport it is given.
	WrapTransport func(http.RoundTripper) http.RoundTripper
}

// NewBroker creates a Broker that decrypts client requests with
// cfg.PrivateKeys and forwards them only to the origins in cfg.Allowlist.
func NewBroker(cfg BrokerConfig) (Broker, error) {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   refuseBlockedSocket,
	}
	return newBroker(cfg, net.DefaultResolver, dialer.DialContext)
}

// dialTimeout bounds resolving an upstream and connecting to it.
const dialTimeout = 30 * time.Second

func newBroker(cfg BrokerConfig, res resolver, dial contextDialer) (*broker, error) {
	if len(cfg.PrivateKeys) == 0 {
		return nil, errors.New("no private keys")
	}
	for i, key := range cfg.PrivateKeys {
		if key == nil {
			return nil, fmt.Errorf("private key %d is nil", i)
		}
	}
	allowed, err := parseAllowlist(cfg.Allowlist)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	switch {
	case timeout < 0:
		return nil, fmt.Errorf("negative timeout %v", timeout)
	case timeout == 0:
		timeout = 60 * time.Second
	}

	// Proxy stays nil: an HTTPS_PROXY in the environment would move the
	// connection to the proxy and out of reach of the dial-time checks.
	var transport http.RoundTripper = &http.Transport{
		DialContext:           (&guardedDialer{resolver: res, dial: dial, timeout: dialTimeout}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	if cfg.WrapTransport != nil {
		// A nil result would make http.Client fall back to
		// http.DefaultTransport, which has none of the checks above.
		if transport = cfg.WrapTransport(transport); transport == nil {
			return nil, errors.New("WrapTransport returned nil")
		}
	}
	return &broker{
		// Copy the keys so that a caller reusing its slice can't change
		// them under in-flight requests.
		privateKeys: slices.Clone(cfg.PrivateKeys),
		allowed:     allowed,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// Follow redirects only between allowlisted origins. A redirect
			// anywhere else goes back to the client as is.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if !allowed.allows(req.URL) {
					return http.ErrUseLastResponse
				}
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				return nil
			},
		},
	}, nil
}

// Handle processes incoming HTTP requests for the AMP client offers.
func (b broker) Handle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// The encoded client poll message immediately follows the /amp/client/
	// path prefix, so this function unfortunately needs to be aware of and
	// remove its own routing prefix.
	path := strings.TrimPrefix(r.URL.Path, "/amp/client/")
	if path == r.URL.Path {
		// The path didn't start with the expected prefix. This probably
		// indicates an internal bug.
		slog.ErrorContext(ctx, "unexpected prefix in request path", slog.String("path", r.URL.Path))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	ampRequest, err := getPayload(path, b.privateKeys)
	if err != nil {
		slog.WarnContext(ctx, "failed to read payload", slog.Any("error", err), slog.String("path", path))
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	clientPayloadReader := bytes.NewReader(ampRequest.ClientRequest.Body)
	span := handleTrace(ctx, ampRequest, clientPayloadReader.Len())

	req, err := http.NewRequestWithContext(ctx, ampRequest.ClientRequest.Method, ampRequest.ClientRequest.URL, clientPayloadReader)
	if err != nil {
		err = withoutURL(err)
		slog.WarnContext(ctx, "error creating request", slog.Any("error", err))
		span.RecordError(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !b.allowed.allows(req.URL) {
		slog.WarnContext(ctx, "refusing request to upstream outside the allowlist", slog.String("url", logURL(req.URL)))
		span.RecordError(errForbiddenTarget)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	req.Header = sanitizeHeaders(ampRequest.ClientRequest.Headers)
	serverResponse, err := b.client.Do(req)
	if err != nil {
		err = withoutURL(err)
		span.RecordError(err)
		if errors.Is(err, errForbiddenTarget) {
			slog.WarnContext(ctx, "refusing request to forbidden upstream address", slog.Any("error", err), slog.String("url", logURL(req.URL)))
			w.WriteHeader(http.StatusForbidden)
			return
		}
		slog.ErrorContext(ctx, "error making request to server", slog.Any("error", err), slog.String("url", logURL(req.URL)))
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	encodedResponse, err := encodeResponse(ampRequest, serverResponse)
	if err != nil {
		slog.ErrorContext(ctx, "error encoding response", slog.Any("error", err))
		span.RecordError(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	enc, err := amp.NewArmorEncoder(w)
	if err != nil {
		slog.ErrorContext(ctx, "failed to create armor encoder", slog.Any("error", err))
		span.RecordError(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer enc.Close()

	if _, err := enc.Write(encodedResponse); err != nil {
		slog.ErrorContext(ctx, "failed to write encoded response", slog.Any("error", err))
		span.RecordError(err)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	// Attempt to hint to an AMP cache not to waste resources caching this
	// document. "The Google AMP Cache considers any document fresh for at
	// least 15 seconds."
	// https://developers.google.com/amp/cache/overview#google-amp-cache-updates
	w.Header().Set("Cache-Control", "max-age=15")
	w.WriteHeader(http.StatusOK)
}

// logURL returns u without userinfo, query or fragment, which can carry
// credentials and tokens that don't belong in logs.
func logURL(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// withoutURL strips the *url.Error wrapper, whose message repeats the whole
// request URL, query included.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func handleTrace(ctx context.Context, ampRequest *AMPRequest, clientPayloadReaderLen int) trace.Span {
	span := trace.SpanFromContext(ctx)

	// adding link to external trace since it's only available after decoding the amp request
	extractedParentCtx := otel.GetTextMapPropagator().Extract(context.Background(), propagation.HeaderCarrier(ampRequest.ClientRequest.Headers))
	if parentSpanCtx := trace.SpanContextFromContext(extractedParentCtx); parentSpanCtx.IsValid() && parentSpanCtx.IsRemote() && !parentSpanCtx.Equal(span.SpanContext()) {
		span.AddLink(trace.LinkFromContext(extractedParentCtx))
	}

	span.SetAttributes(
		semconv.HTTPRequestMethodOriginal(ampRequest.ClientRequest.Method),
		semconv.HTTPRequestBodySize(clientPayloadReaderLen),
		// Which of the broker's keys decrypted the request; during a key
		// rotation, requests with a non-zero index come from clients still on
		// a retired key.
		attribute.Int("amp.key_index", ampRequest.keyIndex),
	)
	parsedURL, err := url.Parse(ampRequest.ClientRequest.URL)
	if err != nil {
		slog.WarnContext(ctx, "failed to parse client URL", slog.Any("error", withoutURL(err)))
	} else {
		span.SetAttributes(
			semconv.ServerAddress(parsedURL.Hostname()),
			semconv.URLScheme(parsedURL.Scheme),
			semconv.URLPath(parsedURL.Path),
		)
	}
	return span
}

func getPayload(path string, privateKeys []*rsa.PrivateKey) (*AMPRequest, error) {
	ampRequestPayload, err := amp.DecodePath(path)
	if err != nil {
		return nil, fmt.Errorf("failed to decode amp path: %w", err)
	}

	var ampRequest AMPRequest
	if err := json.Unmarshal(ampRequestPayload, &ampRequest); err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}
	encryptedKey, err := base64.StdEncoding.DecodeString(ampRequest.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse client key: %w", err)
	}

	ampRequest.nonce, err = base64.StdEncoding.DecodeString(ampRequest.Nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to parse nonce: %w", err)
	}

	encryptedClientRequest, err := base64.StdEncoding.DecodeString(ampRequest.ClientRequestEncoded)
	if err != nil {
		return nil, err
	}

	err = errors.New("no private keys")
	for i, privateKey := range privateKeys {
		ampRequest.key, err = rsa.DecryptOAEP(sha256.New(), nil, privateKey, encryptedKey, nil)
		if err == nil {
			ampRequest.keyIndex = i
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt payload: %w", err)
	}

	ampRequest.aead, err = chacha20poly1305.New(ampRequest.key)
	if err != nil {
		return nil, fmt.Errorf("could not create AEAD: %w", err)
	}

	jsonClientRequest, err := ampRequest.aead.Open(nil, ampRequest.nonce, encryptedClientRequest, nil)
	if err != nil {
		return nil, fmt.Errorf("could not decrypt client request: %w", err)
	}
	incrementNonce(ampRequest.nonce)

	if err := json.Unmarshal(jsonClientRequest, &ampRequest.ClientRequest); err != nil {
		return nil, err
	}

	return &ampRequest, nil
}

func encodeResponse(request *AMPRequest, serverResponse *http.Response) ([]byte, error) {
	var response HTTPResponse
	response.StatusCode = serverResponse.StatusCode
	response.StatusText = serverResponse.Status
	response.Headers = serverResponse.Header
	response.ContentLength = serverResponse.ContentLength
	if serverResponse.Body != nil {
		defer serverResponse.Body.Close()

		var err error
		response.Body, err = io.ReadAll(serverResponse.Body)
		if err != nil {
			return nil, fmt.Errorf("could not read response body: %w", err)
		}
	}

	jsonResponse, err := json.Marshal(&response)
	if err != nil {
		return nil, fmt.Errorf("could not marshal response: %w", err)
	}

	incrementNonce(request.nonce)
	encryptedResponse := request.aead.Seal(nil, request.nonce, jsonResponse, nil)
	brokerResponse := BrokerResponse{
		Response: base64.StdEncoding.EncodeToString(encryptedResponse),
		Nonce:    base64.StdEncoding.EncodeToString(request.nonce),
	}

	encodedBrokerResponse, err := json.Marshal(brokerResponse)
	if err != nil {
		return nil, fmt.Errorf("could not marshal broker response: %w", err)
	}

	return encodedBrokerResponse, nil
}
