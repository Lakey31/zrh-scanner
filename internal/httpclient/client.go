package httpclient

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
)

// Client wraps fasthttp for scanning
type Client struct {
	client          *fasthttp.Client
	timeout         time.Duration
	followRedirect  bool
	userAgent       string
	customHeaders   map[string]string
	proxyDialer     func(network, addr string) (net.Conn, error)
}

// NewClient creates a new HTTP client
func NewClient(timeout time.Duration, followRedirect bool, userAgent string) *Client {
	c := &Client{
		client: &fasthttp.Client{
			MaxConnsPerHost:               100,
			ReadTimeout:                   timeout,
			WriteTimeout:                  timeout,
			MaxIdleConnDuration:           60 * time.Second,
			DisableHeaderNamesNormalizing: true,
			DisablePathNormalizing:        true,
		},
		timeout:        timeout,
		followRedirect: followRedirect,
		userAgent:      userAgent,
		customHeaders:  make(map[string]string),
	}

	return c
}

// SetProxyDialer sets a custom dialer for proxy support
func (c *Client) SetProxyDialer(dialer func(network, addr string) (net.Conn, error)) {
	c.proxyDialer = dialer
	if dialer != nil {
		c.client.Dial = func(addr string) (net.Conn, error) {
			return dialer("tcp", addr)
		}
	}
}

// SetCustomHeaders sets additional headers
func (c *Client) SetCustomHeaders(headers map[string]string) {
	c.customHeaders = headers
}

// Request performs an HTTP request and returns result
func (c *Client) Request(target models.Target, method string) (*models.ScanResult, error) {
	result := &models.ScanResult{
		Target:    target,
		ScannedAt: time.Now(),
		Headers:   make(map[string]string),
	}

	scheme := "http"
	if target.Port == 443 || target.Port == 8443 {
		scheme = "https"
	}

	var uri string
	if target.Domain != "" {
		uri = fmt.Sprintf("%s://%s:%d", scheme, target.Domain, target.Port)
	} else {
		uri = fmt.Sprintf("%s://%s:%d", scheme, target.IP.String(), target.Port)
	}

	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(uri)
	req.Header.SetMethod(method)
	req.Header.SetUserAgent(c.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Connection", "close")

	// Custom headers
	for k, v := range c.customHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	err := c.client.DoTimeout(req, resp, c.timeout)
	result.ResponseTime = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		result.Reachable = false
		logger.Get().Debug("Request failed",
			zap.String("target", uri),
			zap.Error(err))
		return result, nil // Return result with error, don't fail
	}

	result.Reachable = true
	result.StatusCode = resp.StatusCode()
	result.StatusText = string(resp.Header.StatusMessage())

	// Extract headers
	resp.Header.VisitAll(func(key, value []byte) {
		result.Headers[string(key)] = string(value)
	})

	// Extract server
	if server := resp.Header.Peek("Server"); len(server) > 0 {
		result.Server = string(server)
	}

	// Body preview (first 2KB)
	body := resp.Body()
	if len(body) > 2048 {
		body = body[:2048]
	}
	result.BodyPreview = string(body)

	// Extract title
	result.Title = extractTitle(result.BodyPreview)

	// SSL info for HTTPS
	if scheme == "https" {
		result.SSLInfo = c.extractSSLInfo(uri)
	}

	logger.Get().Debug("Request success",
		zap.String("target", uri),
		zap.Int("status", result.StatusCode),
		zap.Duration("rt", result.ResponseTime))

	return result, nil
}

func extractTitle(html string) string {
	start := strings.Index(strings.ToLower(html), "<title>")
	if start == -1 {
		return ""
	}
	start += 7
	end := strings.Index(strings.ToLower(html)[start:], "</title>")
	if end == -1 {
		return ""
	}
	return strings.TrimSpace(html[start : start+end])
}

func (c *Client) extractSSLInfo(uri string) *models.SSLInfo {
	// Simplified SSL info extraction
	// In production, use tls.Dial to get real cert info
	return &models.SSLInfo{
		Version: "TLS 1.2+",
	}
}

// GetBody fetches full body content
func (c *Client) GetBody(target string) ([]byte, error) {
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(target)
	req.Header.SetMethod("GET")
	req.Header.SetUserAgent(c.userAgent)

	if err := c.client.DoTimeout(req, resp, c.timeout); err != nil {
		return nil, err
	}

	body := make([]byte, len(resp.Body()))
	copy(body, resp.Body())
	return body, nil
}

// Close releases resources
func (c *Client) Close() {
	// fasthttp client doesn't need explicit close
}
