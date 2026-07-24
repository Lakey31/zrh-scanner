package subdomain

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"go.uber.org/zap"
)

// Result represents a single subdomain enumeration result
type Result struct {
	Subdomain   string        `json:"subdomain"`
	IP          string        `json:"ip,omitempty"`
	IsAlive     bool          `json:"is_alive"`
	StatusCode  int           `json:"status_code,omitempty"`
	Title       string        `json:"title,omitempty"`
	Technologies []string     `json:"technologies,omitempty"`
	Error       string        `json:"error,omitempty"`
	ResponseTime time.Duration `json:"response_time"`
	CheckedAt   time.Time     `json:"checked_at"`
}

// Enumerator handles subdomain discovery
type Enumerator struct {
	workers      int
	timeout      time.Duration
	resolvers    []string
	wordlistPath string
	ctx          context.Context
	cancel       context.CancelFunc
}

// NewEnumerator creates a new subdomain enumerator
func NewEnumerator(workers int, timeout time.Duration) *Enumerator {
	ctx, cancel := context.WithCancel(context.Background())
	return &Enumerator{
		workers:   workers,
		.timeout:  timeout,
		resolvers: []string{
			"8.8.8.8:53",      // Google
			"1.1.1.1:53",      // Cloudflare
			"9.9.9.9:53",      // Quad9
			"208.67.222.222:53", // OpenDNS
		},
		ctx:    ctx,
		cancel: cancel,
	}
}

// SetCustomResolvers sets custom DNS resolvers
func (e *Enumerator) SetCustomResolvers(resolvers []string) {
	e.resolvers = resolvers
}

// Enumerate discovers subdomains using a wordlist
func (e *Enumerator) Enumerate(domain string, wordlistPath string) []Result {
	var results []Result
	var mu sync.Mutex

	// Load wordlist
	words, err := e.loadWordlist(wordlistPath)
	if err != nil {
		logger.Get().Error("Failed to load wordlist", zap.Error(err))
		return results
	}

	logger.Get().Info("Starting subdomain enumeration",
		zap.String("domain", domain),
		zap.Int("wordlist_size", len(words)),
		zap.Int("workers", e.workers))

	// Generate subdomain candidates
	var candidates []string
	for _, word := range words {
		candidates = append(candidates, fmt.Sprintf("%s.%s", word, domain))
	}

	// Also check common variations
	candidates = append(candidates, e.generateVariations(domain)...)

	// Deduplicate
	seen := make(map[string]bool)
	var unique []string
	for _, c := range candidates {
		if !seen[c] {
			seen[c] = true
			unique = append(unique, c)
		}
	}
	candidates = unique

	// Worker pool
	semaphore := make(chan struct{}, e.workers)
	var wg sync.WaitGroup
	var checked int64
	var found int64

	for _, candidate := range candidates {
		select {
		case <-e.ctx.Done():
			logger.Get().Info("Subdomain enumeration cancelled")
			return results
		default:
		}

		semaphore <- struct{}{}
		wg.Add(1)

		go func(sub string) {
			defer wg.Done()
			defer func() { <-semaphore }()

			result := e.checkSubdomain(sub)

			mu.Lock()
			results = append(results, result)
			mu.Unlock()

			atomic.AddInt64(&checked, 1)
			if result.IsAlive {
				atomic.AddInt64(&found, 1)
			}
		}(candidate)
	}

	wg.Wait()

	logger.Get().Info("Subdomain enumeration completed",
		zap.Int64("checked", checked),
		zap.Int64("found", found))

	return results
}

// checkSubdomain resolves and checks a single subdomain
func (e *Enumerator) checkSubdomain(subdomain string) Result {
	result := Result{
		Subdomain: subdomain,
		CheckedAt: time.Now(),
	}

	// DNS resolution
	start := time.Now()
	ips, err := net.LookupIP(subdomain)
	result.ResponseTime = time.Since(start)

	if err != nil {
		result.Error = "DNS resolution failed"
		return result
	}

	if len(ips) == 0 {
		result.Error = "No DNS records found"
		return result
	}

	result.IP = ips[0].String()
	result.IsAlive = true

	return result
}

// EnumerateWithHTTP performs DNS + HTTP check on discovered subdomains
func (e *Enumerator) EnumerateWithHTTP(domain string, wordlistPath string, ports []int) []Result {
	results := e.Enumerate(domain, wordlistPath)

	// HTTP check on alive subdomains
	var httpResults []Result
	var mu sync.Mutex
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, e.workers)

	for _, r := range results {
		if !r.IsAlive {
			httpResults = append(httpResults, r)
			continue
		}

		for _, port := range ports {
			semaphore <- struct{}{}
			wg.Add(1)

			go func(res Result, p int) {
				defer wg.Done()
				defer func() { <-semaphore }()

				updated := e.httpCheck(res, p)
				mu.Lock()
				httpResults = append(httpResults, updated)
				mu.Unlock()
			}(r, port)
		}
	}

	wg.Wait()
	return httpResults
}

// httpCheck performs a quick HTTP check on a subdomain
func (e *Enumerator) httpCheck(result Result, port int) Result {
	scheme := "http"
	if port == 443 {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s:%d", scheme, result.Subdomain, port)

	// Simple TCP connect check (fast)
	addr := fmt.Sprintf("%s:%d", result.Subdomain, port)
	conn, err := net.DialTimeout("tcp", addr, e.timeout)
	if err != nil {
		return result
	}
	conn.Close()

	// If port is HTTP/HTTPS, try to get status
	if port == 80 || port == 443 || port == 8080 || port == 8443 {
		// This is a simplified check - full HTTP check would use httpclient
		result.StatusCode = 200 // Assume 200 if TCP connect succeeds on HTTP port
	}

	return result
}

// loadWordlist loads subdomain wordlist from file
func (e *Enumerator) loadWordlist(path string) ([]string, error) {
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

// generateVariations creates common subdomain variations
func (e *Enumerator) generateVariations(domain string) []string {
	var variations []string

	common := []string{
		"www", "mail", "ftp", "localhost", "admin", "portal", "api",
		"test", "dev", "staging", "prod", "beta", "alpha", "demo",
		"app", "mobile", "web", "secure", "vpn", "remote", "ftp",
		"smtp", "pop", "imap", "mx", "ns1", "ns2", "dns", "cdn",
		"static", "assets", "images", "img", "css", "js", "media",
		"blog", "forum", "shop", "store", "cart", "checkout",
		"support", "help", "docs", "wiki", "kb", "status",
		"monitor", "grafana", "prometheus", "kibana", "jenkins",
		"git", "gitlab", "github", "bitbucket", "svn",
		"db", "database", "mysql", "postgres", "redis", "mongo",
		"elastic", "elasticsearch", "search", "solr",
		"backup", "archive", "old", "v1", "v2", "v3",
		"internal", "intranet", "extranet", "private",
		"public", "www1", "www2", "www3", "web1", "web2",
		"m", "mobile", "touch", "app", "api", "api-v1", "api-v2",
		"rest", "graphql", "ws", "websocket", "socket",
		"cdn", "edge", "cache", "fastly", "cloudfront",
		"s3", "storage", "bucket", "files", "uploads",
		"download", "downloads", "dl", "repo",
		"auth", "login", "sso", "oauth", "idp",
		"dashboard", "panel", "cp", "control", "manage",
		"admin", "administrator", "root", "superuser",
		"staff", "employee", "hr", "payroll", "finance",
		"accounting", "billing", "invoice", "payment",
		"crm", "erp", "sap", "sales", "marketing",
		"analytics", "stats", "metrics", "tracking",
		"pixel", "tag", "gtm", "matomo", "piwik",
		"chat", "live", "support", "ticket", "helpdesk",
		"voice", "sip", "voip", "pbx", "conference",
		"video", "stream", "live", "tv", "radio",
		"news", "feed", "rss", "atom", "xml",
		"json", "data", "export", "import", "sync",
		"webhook", "callback", "hook", "endpoint",
		"health", "ping", "ready", "alive", "status",
		"metrics", "prometheus", "actuator", "info",
		"swagger", "openapi", "api-docs", "docs",
		"graphql", "playground", "altair", "voyager",
		"sandbox", "test", "testing", "qa", "uat",
		"staging", "stage", "preprod", "preview",
		"canary", "blue", "green", "a", "b",
		"dev", "develop", "development", "local",
		"docker", "k8s", "kubernetes", "kube",
		"rancher", "openshift", "minikube", "kind",
		"traefik", "nginx", "haproxy", "lb", "loadbalancer",
		"proxy", "gateway", "ingress", "egress",
		"firewall", "waf", "shield", "guard",
		"mail", "email", "webmail", "roundcube", "squirrel",
		"smtp", "mx", "pop3", "imap", "exchange",
		"calendar", "contacts", "drive", "cloud",
		"share", "shared", "public", "private",
		"temp", "tmp", "cache", "session", "cookie",
		"log", "logs", "logging", "trace", "debug",
		"error", "exception", "crash", "report",
		"feedback", "survey", "poll", "vote",
		"newsletter", "subscribe", "unsubscribe",
		"campaign", "promo", "offer", "deal",
		"careers", "jobs", "apply", "hire", "recruit",
		"about", "contact", "team", "people", "staff",
		"press", "media", "pr", "newsroom",
		"legal", "privacy", "terms", "policy", "gdpr",
		"security", "bugbounty", "responsible", "disclosure",
		"investors", "ir", "annual", "report", "sec",
		"partners", "affiliate", "reseller", "distributor",
		"academy", "learn", "course", "training", "certification",
		"community", "forum", "discuss", "slack", "discord",
		"events", "webinar", "conference", "summit", "meetup",
		"shop", "store", "market", "marketplace", "bazaar",
		"cart", "basket", "checkout", "payment", "pay",
		"wallet", "crypto", "bitcoin", "blockchain",
		"nft", "token", "dao", "defi", "web3",
		"game", "games", "play", "arcade", "casino",
		"sport", "sports", "bet", "betting", "poker",
		"music", "audio", "podcast", "radio", "spotify",
		"book", "books", "library", "read", "ebook",
		"travel", "flight", "hotel", "booking", "trip",
		"food", "restaurant", "delivery", "order", "menu",
		"health", "medical", "doctor", "patient", "clinic",
		"education", "school", "college", "university", "campus",
		"government", "gov", "public", "service", "citizen",
		"bank", "finance", "insurance", "loan", "mortgage",
		"invest", "trade", "stock", "forex", "crypto",
		"realty", "property", "estate", "rent", "lease",
		"auto", "car", "vehicle", "dealer", "rental",
		"job", "work", "freelance", "gig", "remote",
		"dating", "social", "network", "friend", "match",
		"wiki", "encyclopedia", "knowledge", "reference",
		"map", "maps", "location", "gps", "navigate",
		"weather", "forecast", "climate", "environment",
		"photo", "image", "gallery", "album", "picture",
		"video", "movie", "film", "cinema", "stream",
		"tv", "television", "channel", "broadcast", "live",
	}

	for _, c := range common {
		variations = append(variations, fmt.Sprintf("%s.%s", c, domain))
	}

	return variations
}

// GetDefaultWordlist returns a small built-in wordlist
func GetDefaultWordlist() []string {
	return []string{
		"www", "mail", "ftp", "localhost", "admin", "portal", "api",
		"test", "dev", "staging", "prod", "beta", "demo", "app",
		"mobile", "web", "secure", "vpn", "remote", "smtp", "ns1",
		"ns2", "cdn", "static", "assets", "images", "blog", "shop",
		"store", "support", "help", "docs", "status", "monitor",
		"git", "db", "mysql", "redis", "elastic", "backup", "old",
		"v1", "v2", "internal", "private", "public", "www1", "www2",
		"m", "api-v1", "api-v2", "rest", "graphql", "ws", "auth",
		"login", "sso", "dashboard", "panel", "cp", "manage", "root",
		"staff", "hr", "finance", "billing", "crm", "analytics",
		"stats", "chat", "support", "video", "stream", "news",
		"feed", "data", "webhook", "health", "ping", "swagger",
		"sandbox", "staging", "preprod", "canary", "dev", "docker",
		"k8s", "traefik", "nginx", "proxy", "gateway", "mail",
		"webmail", "smtp", "calendar", "drive", "share", "temp",
		"log", "debug", "error", "careers", "about", "contact",
		"press", "legal", "security", "partners", "academy",
		"community", "events", "shop", "cart", "payment", "game",
		"music", "book", "travel", "food", "health", "education",
		"bank", "invest", "realty", "auto", "job", "dating", "wiki",
		"map", "weather", "photo", "video", "tv",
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

// Stop cancels enumeration
func (e *Enumerator) Stop() {
	e.cancel()
}
