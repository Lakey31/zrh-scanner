package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/models"
	"github.com/spf13/viper"
)

// AppConfig holds all application configuration
type AppConfig struct {
	App struct {
		Name        string `mapstructure:"name"`
		Version     string `mapstructure:"version"`
		Debug       bool   `mapstructure:"debug"`
		LogLevel    string `mapstructure:"log_level"`
		LogFile     string `mapstructure:"log_file"`
		MaxMemoryMB int    `mapstructure:"max_memory_mb"`
	} `mapstructure:"app"`

	Scan struct {
		Workers        int               `mapstructure:"workers"`
		Timeout        time.Duration     `mapstructure:"timeout"`
		Delay          time.Duration     `mapstructure:"delay"`
		FollowRedirect bool              `mapstructure:"follow_redirect"`
		UserAgent      string            `mapstructure:"user_agent"`
		DefaultPorts   []int             `mapstructure:"default_ports"`
		Headers        map[string]string `mapstructure:"headers"`
		EnableSSL      bool              `mapstructure:"enable_ssl_check"`
		EnableZRH      bool              `mapstructure:"enable_zrh"`
		ISPProfile     string            `mapstructure:"isp_profile"`
	} `mapstructure:"scan"`

	Proxy struct {
		Enabled    bool     `mapstructure:"enabled"`
		File       string   `mapstructure:"file"`
		Rotate     bool     `mapstructure:"rotate"`
		Timeout    time.Duration `mapstructure:"timeout"`
		Protocols  []string `mapstructure:"protocols"`
	} `mapstructure:"proxy"`

	Output struct {
		Format     string `mapstructure:"format"`
		Directory  string `mapstructure:"directory"`
		Timestamp  bool   `mapstructure:"timestamp"`
		Screenshot bool   `mapstructure:"screenshot"`
	} `mapstructure:"output"`

	ZRH struct {
		Signatures []models.ZRHSignature `mapstructure:"signatures"`
	} `mapstructure:"zrh"`
}

var Cfg *AppConfig

// Load reads configuration from file and environment
func Load(configPath string) (*AppConfig, error) {
	v := viper.New()

	// Defaults
	v.SetDefault("app.name", "ZRH Scanner")
	v.SetDefault("app.version", "1.0.0")
	v.SetDefault("app.log_level", "info")
	v.SetDefault("app.max_memory_mb", 512)

	v.SetDefault("scan.workers", 50)
	v.SetDefault("scan.timeout", "10s")
	v.SetDefault("scan.delay", "0s")
	v.SetDefault("scan.follow_redirect", true)
	v.SetDefault("scan.user_agent", "ZRH-Scanner/1.0")
	v.SetDefault("scan.default_ports", []int{80, 443, 8080, 8443})
	v.SetDefault("scan.enable_ssl_check", true)
	v.SetDefault("scan.enable_zrh", true)

	v.SetDefault("proxy.enabled", false)
	v.SetDefault("proxy.rotate", true)
	v.SetDefault("proxy.timeout", "5s")

	v.SetDefault("output.format", "json")
	v.SetDefault("output.directory", "./results")
	v.SetDefault("output.timestamp", true)

	// Config file
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath(".")
		v.AddConfigPath("./configs")
		v.AddConfigPath("$HOME/.zrh-scanner")
	}

	// Environment variables
	v.SetEnvPrefix("ZRH")
	v.AutomaticEnv()

	// Read config
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("config file error: %w", err)
		}
	}

	var cfg AppConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("config unmarshal error: %w", err)
	}

	// Ensure output directory exists
	if cfg.Output.Directory != "" {
		os.MkdirAll(cfg.Output.Directory, 0755)
	}

	Cfg = &cfg
	return &cfg, nil
}

// GetDefaultConfigPath returns the default config file path
func GetDefaultConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".zrh-scanner", "config.yaml")
}

// GenerateDefaultConfig creates a default config file
func GenerateDefaultConfig(path string) error {
	defaultConfig := `# ZRH Scanner Configuration
app:
  name: "ZRH Scanner"
  version: "1.0.0"
  debug: false
  log_level: "info"
  log_file: "./logs/scanner.log"
  max_memory_mb: 512

scan:
  workers: 50
  timeout: "10s"
  delay: "0s"
  follow_redirect: true
  user_agent: "ZRH-Scanner/1.0"
  default_ports: [80, 443, 8080, 8443]
  headers:
    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    Accept-Language: "en-US,en;q=0.5"
    Accept-Encoding: "gzip, deflate"
  enable_ssl_check: true
  enable_zrh: true
  isp_profile: "auto"

proxy:
  enabled: false
  file: "./proxies.txt"
  rotate: true
  timeout: "5s"
  protocols: ["http", "socks5"]

output:
  format: "json"
  directory: "./results"
  timestamp: true
  screenshot: false

zrh:
  signatures:
    - isp: "Dialog"
      name: "Dialog Zero Rated"
      status_codes: [200, 204, 301, 302]
      headers: ["X-Zero-Rated", "X-Free-Data"]
      body_patterns: ["zero.rated", "free.data"]
      response_time_max_ms: 3000
      confidence: 0.8
    - isp: "Mobitel"
      name: "Mobitel Free Host"
      status_codes: [200, 403]
      headers: ["X-Mobitel-Free"]
      body_patterns: ["mobitel.free"]
      response_time_max_ms: 5000
      confidence: 0.75
`
	os.MkdirAll(filepath.Dir(path), 0755)
	return os.WriteFile(path, []byte(defaultConfig), 0644)
}
