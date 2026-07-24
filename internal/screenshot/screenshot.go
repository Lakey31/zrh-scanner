package screenshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config holds screenshot configuration
type Config struct {
	OutputDir   string
	Width       int
	Height      int
	FullPage    bool
	Timeout     time.Duration
	Workers     int
	Delay       time.Duration
}

// DefaultConfig returns default screenshot config
func DefaultConfig() Config {
	return Config{
		OutputDir: "./screenshots",
		Width:     1920,
		Height:    1080,
		FullPage:  true,
		Timeout:   30 * time.Second,
		Workers:   5,
		Delay:     2 * time.Second,
	}
}

// Result represents a screenshot capture result
type Result struct {
	URL         string        `json:"url"`
	FilePath    string        `json:"file_path"`
	Success     bool          `json:"success"`
	Error       string        `json:"error,omitempty"`
	FileSize    int64         `json:"file_size"`
	CaptureTime time.Duration `json:"capture_time"`
}

// Capturer handles website screenshots
type Capturer struct {
	config Config
}

// NewCapturer creates a new screenshot capturer
func NewCapturer(cfg Config) *Capturer {
	os.MkdirAll(cfg.OutputDir, 0755)
	return &Capturer{config: cfg}
}

// Capture takes a screenshot of a single URL
func (c *Capturer) Capture(ctx context.Context, url string) Result {
	return Result{
		URL:   url,
		Error: "Screenshot not supported on this platform (Chrome unavailable)",
	}
}

// CaptureMultiple takes screenshots of multiple URLs concurrently
func (c *Capturer) CaptureMultiple(ctx context.Context, urls []string) []Result {
	var results []Result
	var mu sync.Mutex
	semaphore := make(chan struct{}, c.config.Workers)
	var wg sync.WaitGroup

	for _, url := range urls {
		select {
		case <-ctx.Done():
			return results
		default:
		}
		semaphore <- struct{}{}
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			defer func() { <-semaphore }()
			result := c.Capture(ctx, u)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(url)
	}
	wg.Wait()
	return results
}

// sanitizeFilename creates a safe filename from URL
func (c *Capturer) sanitizeFilename(url string) string {
	url = strings.ReplaceAll(url, "https://", "")
	url = strings.ReplaceAll(url, "http://", "")
	url = strings.ReplaceAll(url, ":", "_")
	url = strings.ReplaceAll(url, "/", "_")
	url = strings.ReplaceAll(url, "?", "_")
	url = strings.ReplaceAll(url, "&", "_")
	url = strings.ReplaceAll(url, "=", "_")
	if len(url) > 100 {
		url = url[:100]
	}
	url = url + "_" + time.Now().Format("20060102_150405")
	return url
}

// GetScreenshotPath returns the expected screenshot path for a URL
func (c *Capturer) GetScreenshotPath(url string) string {
	filename := c.sanitizeFilename(url) + ".png"
	return filepath.Join(c.config.OutputDir, filename)
}

// isChromeAvailable always returns false on this platform
func (c *Capturer) isChromeAvailable() bool {
	return false
}

var _ = fmt.Sprintf // avoid unused import
