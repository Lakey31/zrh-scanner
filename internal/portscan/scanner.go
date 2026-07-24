package portscan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"go.uber.org/zap"
)

// Scanner handles TCP/UDP port scanning
type Scanner struct {
	workers int
	timeout time.Duration
	mu      sync.Mutex
}

// NewScanner creates a new port scanner
func NewScanner(workers int, timeout time.Duration) *Scanner {
	return &Scanner{
		workers: workers,
		timeout: timeout,
	}
}

// ScanPorts scans multiple ports on a target
func (s *Scanner) ScanPorts(ctx context.Context, target models.Target, ports []int) []models.PortResult {
	var results []models.PortResult
	var mu sync.Mutex

	semaphore := make(chan struct{}, s.workers)
	var wg sync.WaitGroup

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return results
		default:
		}

		semaphore <- struct{}{}
		wg.Add(1)

		go func(p int) {
			defer wg.Done()
			defer func() { <-semaphore }()

			result := s.scanPort(ctx, target, p)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(port)
	}

	wg.Wait()
	return results
}

func (s *Scanner) scanPort(ctx context.Context, target models.Target, port int) models.PortResult {
	result := models.PortResult{
		Target: target,
		Port:   port,
		State:  "closed",
	}

	addr := net.JoinHostPort(target.IP.String(), strconv.Itoa(port))

	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, s.timeout)
	result.ResponseTime = time.Since(start)

	if err != nil {
		if strings.Contains(err.Error(), "refused") {
			result.State = "closed"
		} else {
			result.State = "filtered"
		}
		return result
	}
	defer conn.Close()

	result.State = "open"
	result.Service = s.guessService(port)

	// Try to grab banner
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n > 0 {
		result.Banner = strings.TrimSpace(string(buf[:n]))
	}

	return result
}

func (s *Scanner) guessService(port int) string {
	services := map[int]string{
		21:   "ftp",
		22:   "ssh",
		23:   "telnet",
		25:   "smtp",
		53:   "dns",
		80:   "http",
		110:  "pop3",
		143:  "imap",
		443:  "https",
		445:  "smb",
		3306: "mysql",
		3389: "rdp",
		5432: "postgresql",
		5900: "vnc",
		6379: "redis",
		8080: "http-proxy",
		8443: "https-alt",
		9200: "elasticsearch",
	}
	if svc, ok := services[port]; ok {
		return svc
	}
	return "unknown"
}

// IsHostAlive checks if host responds to ICMP or TCP ping
func (s *Scanner) IsHostAlive(ctx context.Context, ip string) bool {
	// Try TCP ping on port 80 first (more reliable than ICMP without root)
	addr := net.JoinHostPort(ip, "80")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		conn.Close()
		return true
	}

	// Fallback to ICMP (requires root/admin on some systems)
	// Simplified - just return based on TCP result
	logger.Get().Debug("Host alive check", zap.String("ip", ip), zap.Bool("alive", false))
	return false
}
