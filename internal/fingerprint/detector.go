package fingerprint

import (
	"regexp"
	"strings"

	"github.com/mataberiyo/zrh-scanner/internal/models"
)

// Detector identifies technologies from HTTP responses
type Detector struct {
	signatures []TechSignature
}

// TechSignature defines a technology fingerprint
type TechSignature struct {
	Name        string
	Category    string
	Headers     map[string]string // header name -> regex pattern
	BodyRegex   []*regexp.Regexp
	URLPatterns []string
	Confidence  float64
}

// NewDetector creates a new fingerprint detector
func NewDetector() *Detector {
	d := &Detector{
		signatures: defaultSignatures(),
	}
	return d
}

// Detect analyzes a scan result and returns identified technologies
func (d *Detector) Detect(result *models.ScanResult) []string {
	var techs []string
	found := make(map[string]bool)

	for _, sig := range d.signatures {
		if d.matchSignature(result, sig) {
			if !found[sig.Name] {
				techs = append(techs, sig.Name)
				found[sig.Name] = true
			}
		}
	}

	return techs
}

func (d *Detector) matchSignature(result *models.ScanResult, sig TechSignature) bool {
	// Check headers
	for header, pattern := range sig.Headers {
		if value, ok := result.Headers[header]; ok {
			matched, _ := regexp.MatchString(pattern, value)
			if matched {
				return true
			}
		}
	}

	// Check body
	for _, re := range sig.BodyRegex {
		if re.MatchString(result.BodyPreview) {
			return true
		}
	}

	return false
}

func defaultSignatures() []TechSignature {
	return []TechSignature{
		{
			Name:     "WordPress",
			Category: "CMS",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)/wp-content/`),
				regexp.MustCompile(`(?i)/wp-includes/`),
				regexp.MustCompile(`(?i)<meta name="generator" content="WordPress`),
				regexp.MustCompile(`(?i)wp-json`),
			},
			Headers: map[string]string{
				"X-Powered-By": `(?i)wordpress`,
			},
		},
		{
			Name:     "Apache",
			Category: "Web Server",
			Headers: map[string]string{
				"Server": `(?i)apache`,
			},
		},
		{
			Name:     "Nginx",
			Category: "Web Server",
			Headers: map[string]string{
				"Server": `(?i)nginx`,
			},
		},
		{
			Name:     "Cloudflare",
			Category: "CDN",
			Headers: map[string]string{
				"CF-RAY":         `.*`,
				"Server":         `(?i)cloudflare`,
				"CF-Cache-Status": `.*`,
			},
		},
		{
			Name:     "PHP",
			Category: "Programming Language",
			Headers: map[string]string{
				"X-Powered-By": `(?i)php`,
			},
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)\.php`),
			},
		},
		{
			Name:     "React",
			Category: "JavaScript Framework",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)reactroot|reactjs|__react`),
				regexp.MustCompile(`(?i)data-reactroot`),
			},
		},
		{
			Name:     "jQuery",
			Category: "JavaScript Library",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)jquery`),
			},
		},
		{
			Name:     "Bootstrap",
			Category: "CSS Framework",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)bootstrap`),
			},
		},
		{
			Name:     "IIS",
			Category: "Web Server",
			Headers: map[string]string{
				"Server": `(?i)microsoft-iis`,
			},
		},
		{
			Name:     "Express.js",
			Category: "Web Framework",
			Headers: map[string]string{
				"X-Powered-By": `(?i)express`,
			},
		},
		{
			Name:     "Laravel",
			Category: "Web Framework",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)laravel_session`),
			},
			Headers: map[string]string{
				"Set-Cookie": `(?i)laravel`,
			},
		},
		{
			Name:     "Drupal",
			Category: "CMS",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)drupal`),
				regexp.MustCompile(`(?i)/sites/default/files`),
			},
		},
		{
			Name:     "Joomla",
			Category: "CMS",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)joomla`),
				regexp.MustCompile(`(?i)/media/jui`),
			},
		},
		{
			Name:     "Shopify",
			Category: "E-commerce",
			Headers: map[string]string{
				"X-ShopId": `.*`,
				"X-ShardId": `.*`,
			},
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)shopify`),
			},
		},
		{
			Name:     "Wix",
			Category: "Website Builder",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)wixsite|wixstatic`),
			},
		},
		{
			Name:     "Squarespace",
			Category: "Website Builder",
			BodyRegex: []*regexp.Regexp{
				regexp.MustCompile(`(?i)squarespace`),
			},
		},
		{
			Name:     "GitHub Pages",
			Category: "Hosting",
			Headers: map[string]string{
				"Server": `(?i)github`,
			},
		},
		{
			Name:     "Amazon S3",
			Category: "Storage",
			Headers: map[string]string{
				"Server": `(?i)amazons3`,
			},
		},
		{
			Name:     "Akamai",
			Category: "CDN",
			Headers: map[string]string{
				"X-Akamai-Request-BC": `.*`,
			},
		},
		{
			Name:     "Fastly",
			Category: "CDN",
			Headers: map[string]string{
				"X-Fastly-Request-ID": `.*`,
			},
		},
	}
}

// AddCustomSignature allows adding user-defined signatures
func (d *Detector) AddCustomSignature(sig TechSignature) {
	d.signatures = append(d.signatures, sig)
}
