// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package entra

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"github.com/oakwood-commons/httpc"
	"github.com/oakwood-commons/scafctl-plugin-sdk/auth"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestServerModeHTTPClient creates a server-mode client with private IPs
// permitted so httptest servers on localhost are reachable.
func newTestServerModeHTTPClient() *serverModeHTTPClient {
	return &serverModeHTTPClient{
		client: httpc.NewClient(&httpc.ClientConfig{
			Timeout:           serverHTTPTimeout,
			RetryMax:          serverHTTPRetryMax,
			RetryWaitMin:      serverHTTPRetryWaitMin,
			RetryWaitMax:      serverHTTPRetryWaitMax,
			EnableCache:       false,
			EnableCompression: false,
			Logger:            logr.Discard(),
			IPPolicy:          httpc.AllowAllPrivateIPs(),
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   serverHTTPDialTimeout,
					KeepAlive: serverHTTPKeepAlive,
				}).DialContext,
				MaxIdleConns:        serverHTTPMaxIdleConns,
				MaxIdleConnsPerHost: serverHTTPMaxIdleConnsPerHost,
				IdleConnTimeout:     serverHTTPIdleConnTimeout,
				TLSHandshakeTimeout: serverHTTPTLSHandshakeTimeout,
				ForceAttemptHTTP2:   true,
			},
		}),
	}
}

func TestNewServerModeHTTPClient(t *testing.T) {
	client := newServerModeHTTPClient(logr.Discard(), nil, nil)
	assert.NotNil(t, client)
	assert.NotNil(t, client.client)

	client = newServerModeHTTPClient(logr.Discard(), &ServerHTTPClientConfig{TrustProxyResolution: true}, nil)
	assert.NotNil(t, client)
	assert.NotNil(t, client.client)
}

func TestServerModeIPPolicy(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *ServerHTTPClientConfig
		wantTrust bool
	}{
		{name: "nil config", cfg: nil, wantTrust: false},
		{name: "empty config", cfg: &ServerHTTPClientConfig{}, wantTrust: false},
		{name: "trustProxyResolution enabled", cfg: &ServerHTTPClientConfig{TrustProxyResolution: true}, wantTrust: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := serverModeIPPolicy(tt.cfg)
			require.NotNil(t, p)
			assert.Equal(t, tt.wantTrust, p.TrustProxyResolution)
			assert.False(t, p.AllowPrivate, "private IPs must stay blocked")
			assert.Empty(t, p.AllowedCIDRs)
			assert.Nil(t, p.Resolver)
		})
	}
}

func TestServerModeHTTPClient_PostForm_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "client_credentials", r.PostForm.Get("grant_type"))
		assert.Equal(t, "my-client", r.PostForm.Get("client_id"))
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer srv.Close()

	client := newTestServerModeHTTPClient()
	resp, err := client.PostForm(context.Background(), srv.URL, url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {"my-client"},
	})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestServerModeHTTPClient_ConnectionReuse(t *testing.T) {
	var connections atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	client := newTestServerModeHTTPClient()
	for i := 0; i < 10; i++ {
		resp, err := client.PostForm(context.Background(), srv.URL, url.Values{"grant_type": {"client_credentials"}})
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	// All sequential requests should reuse a single connection
	assert.Equal(t, int32(1), connections.Load())
}

// stubResolver returns a fixed DNS answer for every lookup.
type stubResolver struct {
	addrs []net.IPAddr
	err   error
}

func (r *stubResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.addrs, r.err
}

// newRecordingProxy starts a forward proxy that records every request it
// receives and refuses it, so a test can tell whether the client handed a
// request to the proxy.
func newRecordingProxy(t *testing.T) (*url.URL, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return u, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// TestServerMode_TrustProxyResolution_RequestPath drives a real token request
// through ActivateServerMode and the production client constructor, with only
// the resolver and proxy replaced, to prove the setting reaches the IP policy.
func TestServerMode_TrustProxyResolution_RequestPath(t *testing.T) {
	const targetHost = "login.entra.test"
	notFound := &net.DNSError{Err: "no such host", Name: targetHost, IsNotFound: true}
	timeout := &net.DNSError{Err: "i/o timeout", Name: targetHost, IsTimeout: true}
	private := []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}

	tests := []struct {
		name        string
		httpClient  map[string]any
		resolver    *stubResolver
		wantProxied bool
		wantErr     string
		wantErrIs   error
	}{
		{
			name:        "enabled forwards no such host to proxy",
			httpClient:  map[string]any{"trustProxyResolution": true},
			resolver:    &stubResolver{err: notFound},
			wantProxied: true,
		},
		{
			name:     "omitted rejects no such host",
			resolver: &stubResolver{err: notFound},
			wantErr:  "cannot resolve host",
		},
		{
			name:       "disabled rejects no such host",
			httpClient: map[string]any{"trustProxyResolution": false},
			resolver:   &stubResolver{err: notFound},
			wantErr:    "cannot resolve host",
		},
		{
			name:       "enabled rejects other DNS failures",
			httpClient: map[string]any{"trustProxyResolution": true},
			resolver:   &stubResolver{err: timeout},
			wantErr:    "cannot resolve host",
		},
		{
			name:       "enabled rejects locally resolved private target",
			httpClient: map[string]any{"trustProxyResolution": true},
			resolver:   &stubResolver{addrs: private},
			wantErr:    "blocked address",
			wantErrIs:  httpc.ErrBlockedByPolicy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TEST_TPR_CS", "secret")
			proxyURL, proxied := newRecordingProxy(t)

			settings := map[string]any{
				"clientId":   "cid",
				"tenantId":   "tid",
				"authority":  "https://" + targetHost,
				"serverFlow": "client_credentials",
				"credential": map[string]any{"clientSecret": "env://TEST_TPR_CS"},
			}
			if tt.httpClient != nil {
				settings["httpClient"] = tt.httpClient
			}
			raw, err := json.Marshal(settings)
			require.NoError(t, err)

			p := &Plugin{
				config:         DefaultConfig(),
				serverHTTPDeps: &serverHTTPDeps{resolver: tt.resolver, proxy: http.ProxyURL(proxyURL)},
			}
			require.NoError(t, p.ActivateServerMode(context.Background(), raw))
			sm, ok := p.mode.(*entraServerMode)
			require.True(t, ok)
			t.Cleanup(sm.Stop)

			_, err = sm.GetToken(context.Background(), sdkplugin.TokenRequest{
				ServerContext: auth.ServerContextServer,
				Scope:         "https://graph.microsoft.com/.default",
			})
			require.Error(t, err, "the recording proxy refuses every request")

			seen := proxied()
			if tt.wantProxied {
				require.NotEmpty(t, seen, "request should be handed to the proxy")
				for _, s := range seen {
					assert.Equal(t, http.MethodConnect+" "+targetHost+":443", s)
				}
				assert.NotContains(t, err.Error(), "cannot resolve host")
				return
			}
			assert.Empty(t, seen, "request must not reach the proxy")
			assert.Contains(t, err.Error(), tt.wantErr)
			if tt.wantErrIs != nil {
				assert.ErrorIs(t, err, tt.wantErrIs)
			}
		})
	}
}
