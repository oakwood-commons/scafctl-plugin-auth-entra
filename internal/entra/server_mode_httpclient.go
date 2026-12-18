// Copyright 2025-2026 Oakwood Commons
// SPDX-License-Identifier: Apache-2.0

package entra

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/oakwood-commons/httpc"
)

// Server-mode HTTP client defaults.
const (
	serverHTTPTimeout             = 5 * time.Second
	serverHTTPRetryMax            = 2
	serverHTTPRetryWaitMin        = 200 * time.Millisecond //nolint:revive // "Min" mirrors retryablehttp's RetryWaitMin field, not a unit-of-minutes suffix
	serverHTTPRetryWaitMax        = 1 * time.Second
	serverHTTPDialTimeout         = 5 * time.Second
	serverHTTPKeepAlive           = 30 * time.Second
	serverHTTPMaxIdleConns        = 128
	serverHTTPMaxIdleConnsPerHost = 64
	serverHTTPIdleConnTimeout     = 60 * time.Second
	serverHTTPTLSHandshakeTimeout = 5 * time.Second
)

type serverModeHTTPClient struct {
	client *httpc.Client
}

func (c *serverModeHTTPClient) PostForm(ctx context.Context, endpoint string, data url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("creating POST request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.client.Do(req)
}

// serverModeIPPolicy returns the SSRF IP policy for the server-mode client.
// Private IPs stay blocked for every locally resolved or dialed address; only
// proxy DNS trust is configurable. When TrustProxyResolution is enabled, a
// proxied target that does not resolve locally is not address-checked here,
// so the proxy must enforce egress policy for it.
func serverModeIPPolicy(cfg *ServerHTTPClientConfig) *httpc.IPPolicy {
	return &httpc.IPPolicy{
		TrustProxyResolution: cfg != nil && cfg.TrustProxyResolution,
	}
}

// serverHTTPDeps overrides the resolver and proxy selection of the production
// server-mode client. Tests use it to drive real requests through a
// controlled resolver and proxy; production leaves it nil.
type serverHTTPDeps struct {
	resolver httpc.Resolver
	proxy    func(*http.Request) (*url.URL, error)
}

func newServerModeHTTPClient(logger logr.Logger, cfg *ServerHTTPClientConfig, deps *serverHTTPDeps) *serverModeHTTPClient {
	policy := serverModeIPPolicy(cfg)
	proxy := http.ProxyFromEnvironment
	if deps != nil {
		if deps.resolver != nil {
			policy.Resolver = deps.resolver
		}
		if deps.proxy != nil {
			proxy = deps.proxy
		}
	}
	return &serverModeHTTPClient{
		client: httpc.NewClient(&httpc.ClientConfig{
			Timeout:           serverHTTPTimeout,
			RetryMax:          serverHTTPRetryMax,
			RetryWaitMin:      serverHTTPRetryWaitMin,
			RetryWaitMax:      serverHTTPRetryWaitMax,
			EnableCache:       false,
			EnableCompression: false,
			Logger:            logger,
			IPPolicy:          policy,
			Transport: &http.Transport{
				Proxy: proxy,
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
