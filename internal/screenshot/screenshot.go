package screenshot

import (
	"context"
	"time"
)

type Config struct {
	OutputDir string
	Width     int
	Height    int
	FullPage  bool
	Timeout   time.Duration
	Workers   int
	Delay     time.Duration
}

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

type Result struct {
	URL         string        `json:"url"`
	FilePath    string        `json:"file_path"`
	Success     bool          `json:"success"`
	Error       string        `json:"error,omitempty"`
	FileSize    int64         `json:"file_size"`
	CaptureTime time.Duration `json:"capture_time"`
}

type Capturer struct{ config Config }

func NewCapturer(cfg Config) *Capturer { return &Capturer{config: cfg} }

func (c *Capturer) Capture(ctx context.Context, url string) Result {
	return Result{URL: url, Error: "screenshot not supported on Termux"}
}

func (c *Capturer) CaptureMultiple(ctx context.Context, urls []string) []Result {
	var results []Result
	for _, u := range urls {
		results = append(results, c.Capture(ctx, u))
	}
	return results
}

func (c *Capturer) GetScreenshotPath(url string) string { return "" }
