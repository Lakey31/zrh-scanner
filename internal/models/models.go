package models

import (
	"fmt"
	"net"
	"time"
)

// Target represents a scan target
type Target struct {
	Raw       string    `json:"raw"`
	IP        net.IP    `json:"ip"`
	Domain    string    `json:"domain,omitempty"`
	Port      int       `json:"port"`
	Protocol  string    `json:"protocol"`
	Source    string    `json:"source"` // file, cli, range
	Timestamp time.Time `json:"timestamp"`
}

// ScanResult holds the result of a single target scan
type ScanResult struct {
	Target           Target            `json:"target"`
	Reachable        bool              `json:"reachable"`
	ResponseTime     time.Duration     `json:"response_time"`
	StatusCode       int               `json:"status_code"`
	StatusText       string            `json:"status_text"`
	Headers          map[string]string `json:"headers"`
	BodyPreview      string            `json:"body_preview,omitempty"`
	Title            string            `json:"title,omitempty"`
	Technologies     []string          `json:"technologies,omitempty"`
	Server           string            `json:"server,omitempty"`
	SSLInfo          *SSLInfo          `json:"ssl_info,omitempty"`
	ZeroRated        bool              `json:"zero_rated"`
	ZeroRatedReason  string            `json:"zero_rated_reason,omitempty"`
	Error            string            `json:"error,omitempty"`
	ScannedAt        time.Time         `json:"scanned_at"`
}

// SSLInfo contains TLS/SSL details
type SSLInfo struct {
	Version     string    `json:"version"`
	CipherSuite string    `json:"cipher_suite"`
	Issuer      string    `json:"issuer"`
	Subject     string    `json:"subject"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DNSNames    []string  `json:"dns_names,omitempty"`
}

// PortResult represents a single port scan result
type PortResult struct {
	Target       Target        `json:"target"`
	Port         int           `json:"port"`
	State        string        `json:"state"` // open, closed, filtered
	Service      string        `json:"service,omitempty"`
	Banner       string        `json:"banner,omitempty"`
	ResponseTime time.Duration `json:"response_time"`
}

// ScanConfig holds runtime scan configuration
type ScanConfig struct {
	Targets        []string
	Ports          []int
	Workers        int
	Timeout        time.Duration
	FollowRedirect bool
	UserAgent      string
	ProxyFile      string
	Headers        map[string]string
	OutputFormat   string
	OutputFile     string
	Threads        int
	Delay          time.Duration
	EnableSSLCheck bool
	EnableZRH      bool
	ISPProfile     string // Dialog, Mobitel, Hutch, etc.
}

// ZRHSignature defines a zero-rated host pattern
type ZRHSignature struct {
	ISP             string   `json:"isp"`
	Name            string   `json:"name"`
	StatusCodes     []int    `json:"status_codes"`
	Headers         []string `json:"headers"`
	BodyPatterns    []string `json:"body_patterns"`
	ResponseTimeMax int      `json:"response_time_max_ms"`
	Confidence      float64  `json:"confidence"`
}

// ExportFormat defines output formats
type ExportFormat string

const (
	FormatJSON ExportFormat = "json"
	FormatCSV  ExportFormat = "csv"
	FormatTXT  ExportFormat = "txt"
	FormatHTML ExportFormat = "html"
)

// ScanState represents the saved state of a scan for resume capability
type ScanState struct {
	ScanID        string        `json:"scan_id"`
	StartedAt     time.Time     `json:"started_at"`
	LastUpdated   time.Time     `json:"last_updated"`
	Status        string        `json:"status"` // running, paused, completed
	TotalTargets  int           `json:"total_targets"`
	Completed     int           `json:"completed"`
	Pending       []Target      `json:"pending"`
	Results       []ScanResult  `json:"results"`
	Config        ScanConfig    `json:"config"`
	SourceFile    string        `json:"source_file,omitempty"`
	OutputFile    string        `json:"output_file,omitempty"`
}

// TargetKey returns a unique key for a target (for deduplication)
func (t Target) TargetKey() string {
	if t.Domain != "" {
		return fmt.Sprintf("%s:%d", t.Domain, t.Port)
	}
	return fmt.Sprintf("%s:%d", t.IP.String(), t.Port)
}
