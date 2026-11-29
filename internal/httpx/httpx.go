// Package httpx is ARAH's scope-locked, rate-limited HTTP engine.
package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Options configures the client (proxy, UA, throttling, retries…).
type Options struct {
	PerSec    int
	UA        string
	ScopeHost string
	Timeout   time.Duration
	Retries   int
	Proxy     string // http://, https://, socks5:// (user:pass@ supported)
	Insecure  bool   // skip TLS verification
	Cookie    string
	Headers   map[string]string
}

// Client only talks to the single in-scope host and enforces a global rate limit.
type Client struct {
	hc        *http.Client
	ua        string
	minGap    time.Duration
	mu        sync.Mutex
	next      time.Time
	scopeHost string
	retries   int
	cookie    string
	headers   map[string]string
	Proxy     string
}

// New builds a Client from Options.
func New(o Options) (*Client, error) {
	if o.PerSec <= 0 {
		o.PerSec = 3
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.Timeout <= 0 {
		o.Timeout = 25 * time.Second
	}

	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: o.Insecure},
		MaxIdleConns:      10,
		MaxConnsPerHost:   4,
		ForceAttemptHTTP2: true,
	}

	if o.Proxy != "" {
		pu, err := url.Parse(o.Proxy)
		if err != nil || pu.Host == "" {
			return nil, fmt.Errorf("bad -proxy %q: %v", o.Proxy, err)
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https":
			tr.Proxy = http.ProxyURL(pu)
		case "socks5", "socks5h":
			user, pass := "", ""
			if pu.User != nil {
				user = pu.User.Username()
				if p, ok := pu.User.Password(); ok {
					pass = p
				}
			}
			d := &socks5Dialer{addr: pu.Host, user: user, pass: pass}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			}
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", pu.Scheme)
		}
	}

	c := &Client{
		hc:        &http.Client{Transport: tr, Timeout: o.Timeout},
		ua:        o.UA,
		minGap:    time.Second / time.Duration(o.PerSec),
		scopeHost: strings.ToLower(o.ScopeHost),
		retries:   o.Retries,
		cookie:    o.Cookie,
		headers:   o.Headers,
		Proxy:     o.Proxy,
	}
	c.hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.ToLower(req.URL.Hostname()) != c.scopeHost {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return c, nil
}

// Response is a captured HTTP response.
type Response struct {
	Status   int
	Header   http.Header
	Body     []byte
	URL      string
	Duration time.Duration
}

// InScope reports whether rawurl's host equals the pinned scope host.
func (c *Client) InScope(rawurl string) bool {
	u, err := url.Parse(rawurl)
	if err != nil {
		return false
	}
	return strings.ToLower(u.Hostname()) == c.scopeHost
}

func (c *Client) wait() {
	c.mu.Lock()
	now := time.Now()
	if now.Before(c.next) {
		d := c.next.Sub(now)
		c.mu.Unlock()
		time.Sleep(d)
		c.mu.Lock()
	}
	c.next = time.Now().Add(c.minGap)
	c.mu.Unlock()
}

// Get is Do("GET", ...).
func (c *Client) Get(rawurl string) (*Response, error) {
	return c.Do("GET", rawurl, nil)
}

// Do performs a request with retries. All requests must stay in scope.
func (c *Client) Do(method, rawurl string, headers map[string]string) (*Response, error) {
	if !c.InScope(rawurl) {
		return nil, errors.New("out of scope: " + rawurl)
	}

	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 300 * time.Millisecond
			time.Sleep(backoff)
		}
		c.wait()
		req, err := http.NewRequest(method, rawurl, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.ua)
		req.Header.Set("Accept", "*/*")
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
		if c.cookie != "" {
			req.Header.Set("Cookie", c.cookie)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		start := time.Now()
		resp, err := c.hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
		resp.Body.Close()
		return &Response{
			Status:   resp.StatusCode,
			Header:   resp.Header,
			Body:     b,
			URL:      resp.Request.URL.String(),
			Duration: time.Since(start),
		}, nil
	}
	return nil, lastErr
}
