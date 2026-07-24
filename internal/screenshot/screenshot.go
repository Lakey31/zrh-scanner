package screenshot

import (
	"context"
	"sync"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"go.uber.org/zap"
)

// Config holds screenshot configuration
type Config struct {
	OutputDir    string
	Width        int
	Height       int
	FullPage     bool
	Timeout      time.Duration
	Workers      int
	Delay        time.Duration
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
	URL        string        `json:"url"`
	FilePath   string        `json:"file_path"`
	Success    bool          `json:"success"`
	Error      string        `json:"error,omitempty"`
	FileSize   int64         `json:"file_size"`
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
	result := Result{
		URL: url,
	}

	start := time.Now()

	// Create safe filename from URL
	filename := c.sanitizeFilename(url) + ".png"
	outputPath := filepath.Join(c.config.OutputDir, filename)

	// Check if Chrome is available
	if !c.isChromeAvailable() {
		result.Error = "Chrome/Chromium not found. Install Chrome for screenshot capture."
		return result
	}

	// Create Chrome context
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.WindowSize(c.config.Width, c.config.Height),
	)

	allocCtx, cancel := chromedp.NewExecAllocator(ctx, opts...)
	defer cancel()

	taskCtx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()

	// Set timeout
	taskCtx, cancel = context.WithTimeout(taskCtx, c.config.Timeout)
	defer cancel()

	var buf []byte
	var err error

	if c.config.FullPage {
		err = chromedp.Run(taskCtx,
			chromedp.Navigate(url),
			chromedp.Sleep(c.config.Delay),
			chromedp.FullScreenshot(&buf, 90),
		)
	} else {
		err = chromedp.Run(taskCtx,
			chromedp.Navigate(url),
			chromedp.Sleep(c.config.Delay),
			chromedp.CaptureScreenshot(&buf),
		)
	}

	if err != nil {
		result.Error = fmt.Sprintf("screenshot failed: %v", err)
		logger.Get().Warn("Screenshot failed",
			zap.String("url", url),
			zap.Error(err))
		return result
	}

	// Save file
	if err := os.WriteFile(outputPath, buf, 0644); err != nil {
		result.Error = fmt.Sprintf("failed to save screenshot: %v", err)
		return result
	}

	fileInfo, _ := os.Stat(outputPath)
	if fileInfo != nil {
		result.FileSize = fileInfo.Size()
	}

	result.Success = true
	result.FilePath = outputPath
	result.CaptureTime = time.Since(start)

	logger.Get().Info("Screenshot captured",
		zap.String("url", url),
		zap.String("path", outputPath),
		zap.Int64("size", result.FileSize))

	return result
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
	// Remove protocol
	url = strings.ReplaceAll(url, "https://", "")
	url = strings.ReplaceAll(url, "http://", "")
	url = strings.ReplaceAll(url, ":", "_")
	url = strings.ReplaceAll(url, "/", "_")
	url = strings.ReplaceAll(url, "?", "_")
	url = strings.ReplaceAll(url, "&", "_")
	url = strings.ReplaceAll(url, "=", "_")

	// Limit length
	if len(url) > 100 {
		url = url[:100]
	}

	// Add timestamp to avoid overwriting
	url = url + "_" + time.Now().Format("20060102_150405")

	return url
}

// isChromeAvailable checks if Chrome/Chromium is installed
func (c *Capturer) isChromeAvailable() bool {
	// Check common Chrome paths
	paths := []string{
		"/usr/bin/google-chrome",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/chrome",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"C:\Program Files\Google\Chrome\Application\chrome.exe",
		"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}

	// Also check in PATH
	if _, err := os.Stat("google-chrome"); err == nil {
		return true
	}
	if _, err := os.Stat("chromium"); err == nil {
		return true
	}
	if _, err := os.Stat("chromium-browser"); err == nil {
		return true
	}

	return false
}

// GetScreenshotPath returns the expected screenshot path for a URL
func (c *Capturer) GetScreenshotPath(url string) string {
	filename := c.sanitizeFilename(url) + ".png"
	return filepath.Join(c.config.OutputDir, filename)
}
