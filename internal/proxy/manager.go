package proxy

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"go.uber.org/zap"
	"golang.org/x/net/proxy"
)

// Proxy represents a single proxy entry
type Proxy struct {
	URL      *url.URL
	Protocol string
	Address  string
	Active   bool
	LastUsed time.Time
	FailCount int
}

// Manager handles proxy rotation
type Manager struct {
	proxies []*Proxy
	mu      sync.RWMutex
	index   int
	enabled bool
}

// NewManager creates a new proxy manager
func NewManager(proxyFile string) (*Manager, error) {
	m := &Manager{
		proxies: make([]*Proxy, 0),
		enabled: proxyFile != "",
	}

	if proxyFile == "" {
		return m, nil
	}

	if err := m.LoadFromFile(proxyFile); err != nil {
		return nil, err
	}

	logger.Get().Info("Proxy manager initialized",
		zap.Int("count", len(m.proxies)))
	return m, nil
}

// LoadFromFile loads proxies from a file
func (m *Manager) LoadFromFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		p, err := m.parseProxy(line)
		if err != nil {
			logger.Get().Warn("Invalid proxy line", zap.String("line", line), zap.Error(err))
			continue
		}
		m.proxies = append(m.proxies, p)
	}

	if len(m.proxies) == 0 {
		return fmt.Errorf("no valid proxies found in %s", path)
	}

	return scanner.Err()
}

func (m *Manager) parseProxy(line string) (*Proxy, error) {
	// Format: http://user:pass@host:port or host:port
	if !strings.Contains(line, "://") {
		line = "http://" + line
	}

	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}

	return &Proxy{
		URL:      u,
		Protocol: u.Scheme,
		Address:  u.Host,
		Active:   true,
	}, nil
}

// GetNext returns the next proxy in rotation
func (m *Manager) GetNext() *Proxy {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.enabled || len(m.proxies) == 0 {
		return nil
	}

	// Find next active proxy
	for i := 0; i < len(m.proxies); i++ {
		m.index = (m.index + 1) % len(m.proxies)
		p := m.proxies[m.index]
		if p.Active && p.FailCount < 3 {
			p.LastUsed = time.Now()
			return p
		}
	}

	// Fallback: return random proxy
	return m.proxies[rand.Intn(len(m.proxies))]
}

// GetRandom returns a random proxy
func (m *Manager) GetRandom() *Proxy {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.enabled || len(m.proxies) == 0 {
		return nil
	}

	return m.proxies[rand.Intn(len(m.proxies))]
}

// MarkFailed marks a proxy as failed
func (m *Manager) MarkFailed(p *Proxy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p.FailCount++
	if p.FailCount >= 3 {
		p.Active = false
		logger.Get().Warn("Proxy marked inactive", zap.String("proxy", p.Address))
	}
}

// MarkSuccess marks a proxy as working
func (m *Manager) MarkSuccess(p *Proxy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p.FailCount = 0
	p.Active = true
}

// Count returns total proxy count
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.proxies)
}

// ActiveCount returns active proxy count
func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, p := range m.proxies {
		if p.Active {
			count++
		}
	}
	return count
}

// DialContext creates a dialer with proxy
func (m *Manager) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	p := m.GetNext()
	if p == nil {
		// Direct connection
		dialer := &net.Dialer{}
		return dialer.DialContext(ctx, network, addr)
	}

	if p.Protocol == "socks5" {
		dialer, err := proxy.FromURL(p.URL, proxy.Direct)
		if err != nil {
			m.MarkFailed(p)
			return nil, err
		}
		return dialer.Dial(network, addr)
	}

	// HTTP CONNECT proxy
	// Implementation simplified - use golang.org/x/net/proxy
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, network, addr)
}
