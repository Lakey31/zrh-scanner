# 🔥 ZRH Scanner

**Zero Rated Bug Host Scanner** - A fast, lightweight network scanning tool built with Go.

## Features

- 🔎 **IP & Port Scanning** - Scan single IPs, ranges, or CIDR blocks
- 🌐 **HTTP/HTTPS Analysis** - Auto-detect status codes, technologies, SSL info
- 📂 **Domain Scanner** - Bulk domain scanning with DNS resolution
- 🔍 **Subdomain Enumeration** - Discover hidden subdomains with wordlist
- 📁 **Directory Brute-force** - Find hidden directories, admin panels, config files
- 📸 **Screenshot Capture** - Capture website screenshots with headless Chrome
- 🚀 **Zero Rated Detection** - Detect free/low-cost hosting candidates
- 📊 **Export Options** - JSON, CSV, TXT, HTML formats
- 🔄 **Proxy Rotation** - SOCKS5/HTTP proxy support
- 💾 **Resume Capability** - Pause and resume scans anytime
- ⬆️ **Auto Updater** - Check and install updates from GitHub
- ⚡ **High Performance** - Concurrent scanning with goroutines
- 💻 **Low Resource** - Runs on low-spec PCs

## Installation

### From Source

```bash
git clone https://github.com/mataberiyo/zrh-scanner.git
cd zrh-scanner
chmod +x scripts/build.sh
./scripts/build.sh
```

### Requirements

- Go 1.22+
- 512MB RAM minimum
- Chrome/Chromium (optional, for screenshots)
- No heavy dependencies

## Usage

### Quick Start

```bash
# Scan a single IP
./zrh-scanner scan 192.168.1.1

# Scan IP range
./zrh-scanner scan 192.168.1.0/24 -p 80,443,8080

# Scan domain
./zrh-scanner scan example.com -p 443

# Scan with custom ports
./zrh-scanner scan 10.0.0.1 -p 1-65535 -w 200

# Enable ZRH detection with specific ISP
./zrh-scanner scan targets.txt -i dialog

# Use proxies
./zrh-scanner scan 192.168.1.1 -x proxies.txt
```

### Subdomain Enumeration ⭐

Discover hidden subdomains using wordlist-based brute force.

```bash
# Basic subdomain enumeration (built-in wordlist)
./zrh-scanner subdomain example.com

# With custom wordlist
./zrh-scanner subdomain example.com -w /usr/share/wordlists/subdomains.txt

# With HTTP check
./zrh-scanner subdomain example.com --http -p 80,443,8080

# High performance
./zrh-scanner subdomain example.com -w wordlist.txt -W 200

# Export results
./zrh-scanner subdomain example.com -o subs -f json
```

### Directory Brute-force ⭐

Find hidden directories, admin panels, backup files, and more.

```bash
# Basic directory brute-force (built-in wordlist)
./zrh-scanner dirbrute https://example.com

# With custom wordlist
./zrh-scanner dirbrute https://example.com -w wordlist.txt

# With file extensions
./zrh-scanner dirbrute https://example.com -e .php,.html,.bak,.zip

# Filter status codes
./zrh-scanner dirbrute https://example.com --status 200,301,302,403

# High performance
./zrh-scanner dirbrute https://example.com -W 100 -o dirs

# Export results
./zrh-scanner dirbrute https://example.com -o dirs -f csv
```

**Built-in wordlist** includes 300+ common paths:
- Admin panels: `admin`, `administrator`, `wp-admin`, `phpmyadmin`
- API endpoints: `api`, `api/v1`, `graphql`, `swagger`
- Config files: `.env`, `config.php`, `wp-config.php`
- Backup files: `backup.zip`, `database.sql`, `dump.sql`
- Sensitive: `.git`, `.svn`, `robots.txt`, `id_rsa`
- CMS specific: `wp-content`, `joomla`, `drupal`, `node_modules`
- And many more...

### Screenshot Capture ⭐

Capture website screenshots using headless Chrome/Chromium.

```bash
# Screenshot single URL
./zrh-scanner screenshot https://example.com

# Screenshot multiple URLs
./zrh-scanner screenshot https://example.com https://example2.com

# Read URLs from file
./zrh-scanner screenshot urls.txt --file

# Custom viewport and full page
./zrh-scanner screenshot https://example.com --fullpage --width 1920 --height 1080

# Custom output directory
./zrh-scanner screenshot https://example.com -o ./my-screenshots
```

**Requirements**: Chrome or Chromium must be installed.

### Resume Capability ⭐

ZRH Scanner automatically saves scan state every 10 seconds. If your scan is interrupted (Ctrl+C, crash, power loss), you can resume exactly where you left off.

```bash
# Start a scan (state auto-saved)
./zrh-scanner scan targets.txt -p 80,443

# Press Ctrl+C to stop
# State is automatically saved!

# Resume the scan
./zrh-scanner resume

# Or resume specific scan by ID
./zrh-scanner resume 20240721_143022

# List all saved scans
./zrh-scanner list

# Resume with auto-detect
./zrh-scanner scan targets.txt --resume
```

**State files** are saved to `~/.zrh-state/` and automatically cleaned up when a scan completes.

### Auto Updater ⭐

ZRH Scanner can check for and install updates directly from GitHub releases.

```bash
# Check for updates
./zrh-scanner update

# Check and install update
./zrh-scanner update --apply

# Force reinstall
./zrh-scanner update --force

# Check from custom repo
./zrh-scanner update --owner yourname --repo your-fork
```

**Automatic update check**: On every `scan` command, the tool checks for updates in the background (once per 24 hours). Use `--no-update-check` to skip.

### Commands

| Command | Description |
|---------|-------------|
| `scan` | Main scanning command |
| `portscan` | Fast TCP port scanner |
| `subdomain` | Subdomain enumeration |
| `dirbrute` | Directory/file brute-force |
| `screenshot` | Website screenshot capture |
| `resume` | Resume a saved scan |
| `list` | List saved scans |
| `update` | Check/install updates |
| `config init` | Generate default config |
| `version` | Show version info |

### Flags

#### Scan Command
| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--ports` | `-p` | `80,443,8080` | Ports to scan |
| `--workers` | `-w` | `50` | Concurrent workers |
| `--output` | `-o` | `results` | Output filename |
| `--format` | `-f` | `json` | Output format |
| `--proxy` | `-x` | `` | Proxy file |
| `--zrh` | `-z` | `true` | Enable ZRH detection |
| `--isp` | `-i` | `auto` | ISP profile |
| `--timeout` | `-t` | `10s` | Request timeout |
| `--delay` | `-d` | `0s` | Request delay |
| `--resume` | `-R` | `false` | Resume from saved state |
| `--scan-id` | | auto | Scan ID for tracking |
| `--no-update-check` | | `false` | Skip update check |

#### Subdomain Command
| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--wordlist` | `-w` | built-in | Wordlist file |
| `--http` | | `false` | Also perform HTTP checks |
| `--ports` | `-p` | `80,443` | Ports for HTTP check |
| `--workers` | `-W` | `50` | Concurrent workers |
| `--output` | `-o` | `subdomains` | Output filename |
| `--format` | `-f` | `json` | Output format |
| `--timeout` | `-t` | `5s` | DNS/HTTP timeout |

#### Dirbrute Command
| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--wordlist` | `-w` | built-in | Wordlist file |
| `--extensions` | `-e` | `` | File extensions (e.g., .php,.html) |
| `--workers` | `-W` | `50` | Concurrent workers |
| `--status` | `-s` | `200,204,301,302,307,308,401,403,405,500` | Status codes to report |
| `--hide-status` | | `404` | Status codes to hide |
| `--output` | `-o` | `directories` | Output filename |
| `--format` | `-f` | `json` | Output format |
| `--timeout` | `-t` | `10s` | HTTP timeout |
| `--delay` | `-d` | `0s` | Delay between requests |
| `--follow-redirect` | | `false` | Follow HTTP redirects |

#### Screenshot Command
| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--output` | `-o` | `./screenshots` | Output directory |
| `--fullpage` | | `true` | Capture full page |
| `--width` | | `1920` | Viewport width |
| `--height` | | `1080` | Viewport height |
| `--workers` | `-w` | `5` | Concurrent workers |
| `--timeout` | `-t` | `30s` | Capture timeout |
| `--delay` | | `2s` | Wait time after page load |
| `--file` | | `false` | Read URLs from file |

## Target File Format

Create a text file with one target per line:

```
# Comments start with #
192.168.1.1
example.com
192.168.1.0/24
192.168.1.1-192.168.1.100
192.168.1.1:8080
example.com:443
```

Scan from file:
```bash
./zrh-scanner scan configs/targets.txt -p 80,443
```

## Configuration

Generate default config:

```bash
./zrh-scanner config init
```

Config file location: `~/.zrh-scanner/config.yaml`

## Output Formats

### JSON
```json
[
  {
    "target": {
      "ip": "192.168.1.1",
      "port": 80
    },
    "reachable": true,
    "status_code": 200,
    "technologies": ["Apache", "PHP"],
    "zero_rated": true,
    "zero_rated_reason": "Dialog Zero Rated"
  }
]
```

### Subdomain JSON
```json
[
  {
    "subdomain": "api.example.com",
    "ip": "192.168.1.10",
    "is_alive": true,
    "status_code": 200,
    "title": "API Documentation"
  }
]
```

### Dirbrute JSON
```json
[
  {
    "url": "https://example.com/admin",
    "path": "/admin",
    "status_code": 200,
    "content_length": 4521,
    "content_type": "text/html",
    "title": "Admin Panel"
  }
]
```

### HTML Report
Beautiful HTML report with:
- Summary statistics
- Color-coded results
- Technology badges
- ZRH highlighting

## Project Structure

```
zrh-scanner/
├── cmd/scanner/          # Main entry point
├── internal/
│   ├── scanner/          # Core engine (with resume)
│   ├── subdomain/        # Subdomain enumeration
│   ├── dirbrute/         # Directory brute-force
│   ├── screenshot/       # Screenshot capture (ChromeDP)
│   ├── state/            # State persistence manager
│   ├── updater/          # Auto-updater
│   ├── httpclient/       # HTTP client
│   ├── portscan/         # TCP port scanner
│   ├── fingerprint/      # Technology detection
│   ├── zrh/              # Zero-rated detection
│   ├── proxy/            # Proxy rotation
│   ├── export/           # Output formats
│   ├── config/           # Configuration
│   ├── logger/           # Structured logging
│   ├── models/           # Data models
│   └── utils/            # Helpers
├── configs/              # Config files
│   ├── config.yaml
│   ├── targets.txt
│   ├── subdomains.txt    # Default subdomain wordlist
│   └── directories.txt   # Default directory wordlist
├── scripts/              # Build scripts
└── go.mod
```

## Zero Rated Detection

The tool detects zero-rated hosts by analyzing:
- HTTP status codes (2xx, 4xx patterns)
- Response headers (X-Zero-Rated, etc.)
- Body content patterns
- Response time thresholds
- ISP-specific signatures

Supported ISPs:
- Dialog
- Mobitel
- Hutch
- Airtel
- Generic (fallback)

## Subdomain Enumeration Details

- **DNS resolution** using multiple resolvers (Google, Cloudflare, Quad9, OpenDNS)
- **Concurrent workers** for fast enumeration
- **Built-in wordlist** with 200+ common subdomains
- **Custom wordlist** support
- **HTTP verification** optionally checks if discovered subdomains respond to HTTP/HTTPS
- **Deduplication** ensures no duplicate checks
- **Signal handling** graceful shutdown on Ctrl+C

## Directory Brute-force Details

- **300+ built-in wordlist** covering admin panels, APIs, configs, backups, sensitive files
- **Custom extensions** support (.php, .html, .bak, .zip, etc.)
- **Status code filtering** show only specific codes, hide others
- **Redirect following** optional
- **Concurrent workers** for fast brute-forcing
- **Response metadata** content length, content type, title extraction
- **Custom wordlist** support

## Screenshot Capture Details

- **Headless Chrome/Chromium** via ChromeDP
- **Full page** or viewport-only capture
- **Custom viewport** size configuration
- **Multiple URLs** in one command
- **File input** support for bulk URLs
- **PNG output** with timestamped filenames
- **Concurrent capture** with configurable workers
- **Auto-detection** of Chrome installation

## Performance

- **50 workers**: ~1000 hosts/minute
- **Subdomain enumeration**: ~5000 DNS checks/minute
- **Directory brute-force**: ~3000 HTTP checks/minute
- **Screenshot**: ~10-20 screenshots/minute (depends on page complexity)
- **Memory usage**: <512MB for 10K targets
- **Binary size**: ~15MB
- **No runtime dependencies** (except Chrome for screenshots)

## Resume Feature Details

- Auto-saves every **10 seconds**
- Saves to `~/.zrh-state/<scan-id>.state.json`
- Tracks completed targets, pending targets, and results
- Graceful shutdown on Ctrl+C (saves state before exit)
- Automatic cleanup on successful completion
- Resume with same configuration

## Updater Details

- Checks GitHub releases API
- Compares semantic versions
- Downloads correct binary for OS/arch
- Self-updates in-place (Unix)
- Windows: creates `.old` backup
- Background check once per 24 hours
- Manual check with `update` command

## Development

```bash
# Run tests
go test ./...

# Run with race detector
go run -race ./cmd/scanner scan 127.0.0.1

# Build for release
./scripts/build.sh
```

## License

Educational use only. Use responsibly.

## Author

- **Developer**: @mataberiyo
- **Powered by**: KUDDA Developer ✌️

## Disclaimer

This tool is for educational and authorized testing purposes only. Users are responsible for complying with applicable laws and regulations.
