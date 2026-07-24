package dirbrute

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"go.uber.org/zap"
)

// Result represents a single directory brute-force result
type Result struct {
	URL          string        `json:"url"`
	Path         string        `json:"path"`
	StatusCode   int           `json:"status_code"`
	ContentLength int64        `json:"content_length"`
	ContentType  string        `json:"content_type,omitempty"`
	Location     string        `json:"location,omitempty"`
	Title        string        `json:"title,omitempty"`
	IsRedirect   bool          `json:"is_redirect"`
	ResponseTime time.Duration `json:"response_time"`
	Error        string        `json:"error,omitempty"`
	CheckedAt    time.Time     `json:"checked_at"`
}

// Config holds directory brute-force configuration
type Config struct {
	Workers        int
	Timeout        time.Duration
	Delay          time.Duration
	Extensions     []string
	StatusFilter   []int
	HideStatus     []int
	FollowRedirect bool
	UserAgent      string
	Headers        map[string]string
}

// DefaultConfig returns default configuration
func DefaultConfig() Config {
	return Config{
		Workers:        50,
		Timeout:        10 * time.Second,
		Delay:          0,
		Extensions:     []string{""},
		StatusFilter:   []int{200, 204, 301, 302, 307, 308, 401, 403, 405, 500},
		HideStatus:     []int{404},
		FollowRedirect: false,
		UserAgent:      "ZRH-Scanner/1.0",
		Headers:        make(map[string]string),
	}
}

// BruteForcer handles directory/file brute-forcing
type BruteForcer struct {
	config Config
	client *http.Client
	ctx    context.Context
	cancel context.CancelFunc
}

// NewBruteForcer creates a new directory brute-forcer
func NewBruteForcer(cfg Config) *BruteForcer {
	ctx, cancel := context.WithCancel(context.Background())

	client := &http.Client{
		Timeout: cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirect {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	return &BruteForcer{
		config: cfg,
		client: client,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Brute performs directory brute-forcing on a base URL
func (b *BruteForcer) Brute(baseURL string, wordlistPath string) []Result {
	var results []Result
	var mu sync.Mutex

	// Load wordlist
	words, err := b.loadWordlist(wordlistPath)
	if err != nil {
		logger.Get().Error("Failed to load wordlist", zap.Error(err))
		return results
	}

	// Generate URLs to check
	var urls []string
	for _, word := range words {
		for _, ext := range b.config.Extensions {
			path := word
			if ext != "" {
				path = word + ext
			}
			urls = append(urls, fmt.Sprintf("%s/%s", strings.TrimRight(baseURL, "/"), path))
		}
	}

	logger.Get().Info("Starting directory brute-force",
		zap.String("base_url", baseURL),
		zap.Int("wordlist_size", len(words)),
		zap.Int("total_checks", len(urls)),
		zap.Int("workers", b.config.Workers))

	// Worker pool
	semaphore := make(chan struct{}, b.config.Workers)
	var wg sync.WaitGroup
	var checked int64
	var found int64

	for _, url := range urls {
		select {
		case <-b.ctx.Done():
			logger.Get().Info("Directory brute-force cancelled")
			return results
		default:
		}

		// Rate limiting
		if b.config.Delay > 0 {
			time.Sleep(b.config.Delay)
		}

		semaphore <- struct{}{}
		wg.Add(1)

		go func(u string) {
			defer wg.Done()
			defer func() { <-semaphore }()

			result := b.checkURL(u)

			atomic.AddInt64(&checked, 1)

			// Filter results
			if b.shouldReport(result) {
				atomic.AddInt64(&found, 1)
				mu.Lock()
				results = append(results, result)
				mu.Unlock()
			}
		}(url)
	}

	wg.Wait()

	logger.Get().Info("Directory brute-force completed",
		zap.Int64("checked", checked),
		zap.Int64("found", found))

	return results
}

// checkURL performs a single HTTP check
func (b *BruteForcer) checkURL(url string) Result {
	result := Result{
		URL:       url,
		Path:      strings.TrimPrefix(url, strings.TrimRight(url[:strings.LastIndex(url, "/")], "/")),
		CheckedAt: time.Now(),
	}

	req, err := http.NewRequestWithContext(b.ctx, "GET", url, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	req.Header.Set("User-Agent", b.config.UserAgent)
	for k, v := range b.config.Headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := b.client.Do(req)
	result.ResponseTime = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	result.ContentLength = resp.ContentLength
	result.ContentType = resp.Header.Get("Content-Type")

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.IsRedirect = true
		result.Location = resp.Header.Get("Location")
	}

	// Extract title for HTML responses
	if strings.Contains(result.ContentType, "text/html") {
		// Simplified title extraction
		body := make([]byte, 2048)
		n, _ := resp.Body.Read(body)
		bodyStr := string(body[:n])
		if idx := strings.Index(strings.ToLower(bodyStr), "<title>"); idx != -1 {
			endIdx := strings.Index(strings.ToLower(bodyStr)[idx:], "</title>")
			if endIdx != -1 {
				result.Title = strings.TrimSpace(bodyStr[idx+7 : idx+endIdx])
			}
		}
	}

	return result
}

// shouldReport determines if a result should be reported
func (b *BruteForcer) shouldReport(result Result) bool {
	// Skip if error
	if result.Error != "" {
		return false
	}

	// Hide specific status codes
	for _, code := range b.config.HideStatus {
		if result.StatusCode == code {
			return false
		}
	}

	// Only report filtered status codes
	if len(b.config.StatusFilter) > 0 {
		for _, code := range b.config.StatusFilter {
			if result.StatusCode == code {
				return true
			}
		}
		return false
	}

	return true
}

// loadWordlist loads directory wordlist from file
func (b *BruteForcer) loadWordlist(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var words []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word != "" && !strings.HasPrefix(word, "#") {
			words = append(words, word)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return words, nil
}

// GetDefaultWordlist returns a built-in directory wordlist
func GetDefaultWordlist() []string {
	return []string{
		// Admin panels
		"admin", "administrator", "admin1", "admin2", "adminpanel",
		"admincp", "adm", "admins", "adminarea", "admin-login",
		"admin/login", "admin/login.php", "admin/index.php",
		"admin/dashboard", "admin/home", "admin/main",
		"admin/config", "admin/settings", "admin/setup",
		"manage", "manager", "management", "manage/login",
		"moderator", "moderator/login", "webadmin", "webadmin/login",
		"sysadmin", "sysadmin/login", "control", "control/login",
		"panel", "panel/login", "cp", "cpanel", "cpanel/login",
		"backend", "backend/login", "backoffice", "backoffice/login",
		"operator", "operator/login", "root", "root/login",
		"superuser", "superuser/login", "staff", "staff/login",
		"employee", "employee/login", "user", "user/login",
		"users", "users/login", "account", "account/login",
		"accounts", "accounts/login", "member", "member/login",
		"members", "members/login", "auth", "auth/login",
		"authenticate", "authentication", "login", "login.php",
		"login.html", "login.htm", "signin", "signin.php",
		"sign-in", "sign_in", "log-in", "log_in",
		"wp-login", "wp-login.php", "wp-admin", "wp-admin/",
		"wp-admin/login.php", "wp-admin/admin.php",
		"joomla/administrator", "administrator/index.php",
		"administrator/login.php", "administrator/admin.php",
		"phpmyadmin", "phpMyAdmin", "pma", "dbadmin",
		"mysql", "mysqladmin", "sqladmin", "database",
		"db", "phpmyadmin/index.php", "phpmyadmin/login.php",
		// API endpoints
		"api", "api/v1", "api/v2", "api/v3", "api/v4",
		"api/v1/users", "api/v1/auth", "api/v1/login",
		"api/v1/register", "api/v1/data", "api/v1/info",
		"api/v2/users", "api/v2/auth", "api/v2/login",
		"rest", "rest/api", "rest/v1", "rest/v2",
		"graphql", "graphiql", "graphql/console",
		"swagger", "swagger-ui", "swagger-ui.html",
		"api-docs", "api/docs", "api/documentation",
		"openapi", "openapi.json", "openapi.yaml",
		"postman", "postman/collection", "insomnia",
		// Config & backup files
		"config", "configuration", "settings", "setup",
		"install", "installer", "install.php", "setup.php",
		"configure", "config.php", "config.json", "config.xml",
		"config.yaml", "config.yml", "config.ini",
		"settings.php", "settings.json", "settings.xml",
		"database.yml", "database.yaml", "database.json",
		"db.yml", "db.yaml", "db.json", "db.php",
		"env", ".env", "environment", ".env.local",
		".env.production", ".env.development", ".env.staging",
		"backup", "backups", "bak", "old", "archive",
		"archives", "dump", "dumps", "sql", "sqlbackup",
		"backup.sql", "database.sql", "db.sql", "dump.sql",
		"backup.zip", "backup.tar", "backup.tar.gz",
		"www.zip", "www.tar.gz", "site.zip", "site.tar.gz",
		"source.zip", "source.tar.gz", "code.zip",
		// Common directories
		"uploads", "upload", "files", "file", "download",
		"downloads", "downloader", "media", "images", "img",
		"image", "pictures", "picture", "photo", "photos",
		"video", "videos", "audio", "music", "sound",
		"documents", "document", "doc", "docs", "pdf",
		"assets", "asset", "static", "css", "js",
		"javascript", "script", "scripts", "style", "styles",
		"fonts", "font", "icon", "icons", "favicon",
		"images/upload", "images/uploads", "img/upload",
		"upload/images", "uploads/images", "file/upload",
		// Development & debug
		"dev", "develop", "development", "devel",
		"test", "testing", "tests", "qa", "uat",
		"staging", "stage", "preprod", "preview",
		"beta", "alpha", "demo", "sandbox", "prototype",
		"debug", "debugger", "debug.php", "info.php",
		"phpinfo", "phpinfo.php", "info", "status",
		"health", "healthcheck", "ping", "ready", "alive",
		"metrics", "prometheus", "actuator", "trace",
		"error", "errors", "exception", "log", "logs",
		"logging", "console", "terminal", "shell",
		"cmd", "command", "commands", "exec", "execute",
		// Sensitive files
		".git", ".git/config", ".git/HEAD", ".git/index",
		".gitignore", ".gitattributes", ".gitmodules",
		".svn", ".svn/entries", ".svn/wc.db",
		".hg", ".bzr", "CVS", "RCS", "SCCS",
		".htaccess", ".htpasswd", ".passwd", "passwd",
		"password", "passwords", "credentials", "secret",
		"secrets", "key", "keys", "private", "private.key",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"authorized_keys", "known_hosts", "ssh_config",
		".ssh", ".ssh/id_rsa", ".ssh/authorized_keys",
		"robots.txt", "sitemap.xml", "sitemap.txt",
		"crossdomain.xml", "clientaccesspolicy.xml",
		"security.txt", ".well-known/security.txt",
		"humans.txt", "ads.txt", "app-ads.txt",
		// CMS specific
		"wp-content", "wp-content/uploads", "wp-includes",
		"wp-json", "wp-json/wp/v2", "wp-json/wp/v2/users",
		"xmlrpc.php", "wp-config.php", "wp-config.php.bak",
		"wp-config.php.old", "wp-config.php.save",
		"wp-admin/install.php", "wp-admin/setup-config.php",
		"joomla", "joomla/administrator", "joomla/installation",
		"drupal", "drupal/admin", "drupal/install.php",
		"sites/default", "sites/default/settings.php",
		"sites/default/files", "modules", "themes",
		"node_modules", "package.json", "package-lock.json",
		"yarn.lock", "composer.json", "composer.lock",
		"vendor", "vendor/autoload.php",
		// Cloud & server
		"s3", "bucket", "storage", "cloud", "cdn",
		"server-status", "server-info", "status",
		"nginx-status", "nginx_status", "php-status",
		"apache-status", "apache_status", "balancer-manager",
		"cgi-bin", "cgi", "fcgi-bin", "fcgi",
		"phpmyadmin", "myadmin", "mysqladmin", "pma",
		"adminer", "adminer.php", "sqllite", "sqlite",
		// Misc
		"portal", "dashboard", "home", "main", "index",
		"start", "welcome", "default", "maintenance",
		"maintenance.html", "under-construction", "coming-soon",
		"404", "404.html", "403", "403.html", "500", "500.html",
		"error.html", "errors.html", "not-found", "notfound",
		"search", "find", "query", "results", "result",
		"contact", "about", "team", "careers", "jobs",
		"help", "support", "faq", "knowledgebase", "kb",
		"wiki", "docs", "documentation", "guide", "guides",
		"tutorial", "tutorials", "howto", "how-to",
		"news", "blog", "articles", "article", "post",
		"posts", "feed", "rss", "atom", "newsletter",
		"subscribe", "unsubscribe", "register", "signup",
		"sign-up", "join", "enroll", "activate", "verify",
		"forgot-password", "reset-password", "change-password",
		"password-reset", "recover", "recovery",
		"cart", "basket", "checkout", "order", "orders",
		"payment", "pay", "invoice", "invoices", "billing",
		"receipt", "receipts", "transaction", "transactions",
		"profile", "user/profile", "account/profile",
		"settings", "preferences", "options", "config",
		"dashboard", "overview", "summary", "report",
		"reports", "analytics", "statistics", "stats",
		"chart", "charts", "graph", "graphs", "data",
		"export", "import", "download", "upload",
		"backup", "restore", "sync", "replicate",
		"cache", "cached", "tmp", "temp", "temporary",
		"session", "sessions", "cookie", "cookies",
		"token", "tokens", "jwt", "oauth", "oauth2",
		"callback", "webhook", "hook", "endpoint",
		"proxy", "proxies", "gateway", "relay",
		"tunnel", "vpn", "socks", "socks5", "proxy.pac",
		"ws", "websocket", "socket", "socket.io",
		"events", "event", "stream", "streaming",
		"live", "realtime", "real-time", "push",
		"subscribe", "pubsub", "pub-sub", "queue",
		"job", "jobs", "worker", "workers", "task",
		"tasks", "cron", "scheduler", "schedule",
		"batch", "process", "processing", "pipeline",
	}
}

// SaveDefaultWordlist creates a default wordlist file
func SaveDefaultWordlist(path string) error {
	words := GetDefaultWordlist()
	var sb strings.Builder
	for _, w := range words {
		sb.WriteString(w)
		sb.WriteString("\n")
	}
	return os.WriteFile(path, []byte(sb.String()), 0644)
}

// Stop cancels brute-forcing
func (b *BruteForcer) Stop() {
	b.cancel()
}
