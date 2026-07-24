package updater

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"go.uber.org/zap"
)

const (
	githubAPIURL    = "https://api.github.com/repos/%s/%s/releases/latest"
	githubOwner     = "mataberiyo"
	githubRepo      = "zrh-scanner"
	updateCheckFile = ".last_update_check"
)

// Release represents a GitHub release
type Release struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
	Assets      []Asset   `json:"assets"`
}

// Asset represents a release asset
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int    `json:"size"`
}

// Updater handles checking and installing updates
type Updater struct {
	currentVersion string
	owner          string
	repo           string
	checkInterval  time.Duration
}

// NewUpdater creates a new updater
func NewUpdater(currentVersion string) *Updater {
	return &Updater{
		currentVersion: currentVersion,
		owner:          githubOwner,
		repo:           githubRepo,
		checkInterval:  24 * time.Hour,
	}
}

// SetRepository allows custom repo (for forks)
func (u *Updater) SetRepository(owner, repo string) {
	u.owner = owner
	u.repo = repo
}

// CheckForUpdate checks if a new version is available
func (u *Updater) CheckForUpdate() (*Release, bool, error) {
	logger.Get().Info("Checking for updates",
		zap.String("current", u.currentVersion),
		zap.String("repo", fmt.Sprintf("%s/%s", u.owner, u.repo)))

	release, err := u.fetchLatestRelease()
	if err != nil {
		return nil, false, err
	}

	latestVersion := strings.TrimPrefix(release.TagName, "v")
	currentVersion := strings.TrimPrefix(u.currentVersion, "v")

	isNewer := u.isVersionNewer(currentVersion, latestVersion)

	if isNewer {
		logger.Get().Info("Update available",
			zap.String("latest", latestVersion),
			zap.String("current", currentVersion))
	} else {
		logger.Get().Info("Already up to date",
			zap.String("version", currentVersion))
	}

	return release, isNewer, nil
}

// fetchLatestRelease fetches the latest release from GitHub API
func (u *Updater) fetchLatestRelease() (*Release, error) {
	url := fmt.Sprintf(githubAPIURL, u.owner, u.repo)

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	// GitHub API requires User-Agent
	req.Header.Set("User-Agent", "ZRH-Scanner-Updater/1.0")
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to check updates: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("repository not found: %s/%s", u.owner, u.repo)
	}
	if resp.StatusCode == 403 {
		return nil, fmt.Errorf("GitHub API rate limit exceeded. Try again later")
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("GitHub API error %d: %s", resp.StatusCode, string(body))
	}

	var release Release
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, fmt.Errorf("failed to parse release: %w", err)
	}

	return &release, nil
}

// isVersionNewer compares semantic versions
func (u *Updater) isVersionNewer(current, latest string) bool {
	current = strings.TrimSpace(current)
	latest = strings.TrimSpace(latest)

	if current == "dev" || current == "unknown" {
		return false
	}

	currentParts := strings.Split(current, ".")
	latestParts := strings.Split(latest, ".")

	for i := 0; i < len(latestParts) && i < len(currentParts); i++ {
		var c, l int
		fmt.Sscanf(currentParts[i], "%d", &c)
		fmt.Sscanf(latestParts[i], "%d", &l)

		if l > c {
			return true
		}
		if l < c {
			return false
		}
	}

	return len(latestParts) > len(currentParts)
}

// DownloadUpdate downloads the appropriate binary for current OS/arch
func (u *Updater) DownloadUpdate(release *Release) (string, error) {
	assetName := u.getAssetName()

	var assetURL string
	var assetSize int
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			assetURL = asset.BrowserDownloadURL
			assetSize = asset.Size
			break
		}
	}

	if assetURL == "" {
		return "", fmt.Errorf("no binary found for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	logger.Get().Info("Downloading update",
		zap.String("asset", assetName),
		zap.Int("size_bytes", assetSize))

	// Download to temp file
	tmpFile, err := os.CreateTemp("", "zrh-scanner-update-*")
	if err != nil {
		return "", err
	}
	defer tmpFile.Close()

	resp, err := http.Get(assetURL)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	written, err := io.Copy(tmpFile, resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to save update: %w", err)
	}

	logger.Get().Info("Update downloaded",
		zap.Int64("bytes", written))

	return tmpFile.Name(), nil
}

// InstallUpdate replaces the current binary with the downloaded one
func (u *Updater) InstallUpdate(updatePath string) error {
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to locate current binary: %w", err)
	}

	// Resolve symlinks
	execPath, err = filepath.EvalSymlinks(execPath)
	if err != nil {
		return err
	}

	// On Windows, we can't replace a running binary directly
	// We need to rename old binary, move new one, then delete old
	if runtime.GOOS == "windows" {
		oldPath := execPath + ".old"

		// Remove old backup if exists
		os.Remove(oldPath)

		// Rename current to old
		if err := os.Rename(execPath, oldPath); err != nil {
			return fmt.Errorf("failed to backup current binary: %w", err)
		}

		// Move new binary to current location
		if err := os.Rename(updatePath, execPath); err != nil {
			// Try to restore old binary
			os.Rename(oldPath, execPath)
			return fmt.Errorf("failed to install update: %w", err)
		}

		// Schedule old binary deletion (Windows can't delete running binary)
		// User needs to manually delete .old file or it will be overwritten next time
	} else {
		// Unix: can replace running binary
		if err := os.Chmod(updatePath, 0755); err != nil {
			return err
		}

		if err := os.Rename(updatePath, execPath); err != nil {
			return fmt.Errorf("failed to install update: %w", err)
		}
	}

	logger.Get().Info("Update installed successfully",
		zap.String("path", execPath))

	return nil
}

// SelfUpdate checks, downloads, and installs update in one go
func (u *Updater) SelfUpdate() error {
	release, isNewer, err := u.CheckForUpdate()
	if err != nil {
		return err
	}

	if !isNewer {
		return fmt.Errorf("already running the latest version: %s", u.currentVersion)
	}

	fmt.Printf("📦 Update available: %s -> %s\n", u.currentVersion, release.TagName)
	fmt.Printf("📝 Release notes: %s\n", release.HTMLURL)
	fmt.Println("⬇️  Downloading update...")

	updatePath, err := u.DownloadUpdate(release)
	if err != nil {
		return err
	}

	fmt.Println("🔧 Installing update...")
	if err := u.InstallUpdate(updatePath); err != nil {
		return err
	}

	fmt.Printf("✅ Updated to %s! Restart to use the new version.\n", release.TagName)
	return nil
}

// getAssetName returns the expected asset name for current platform
func (u *Updater) getAssetName() string {
	var ext string
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("zrh-scanner-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
}

// ShouldCheckUpdate returns true if enough time has passed since last check
func (u *Updater) ShouldCheckUpdate() bool {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return true
	}

	checkFile := filepath.Join(homeDir, ".zrh-scanner", updateCheckFile)
	data, err := os.ReadFile(checkFile)
	if err != nil {
		return true
	}

	var lastCheckSec int64
	if _, err := fmt.Sscanf(string(data), "%d", &lastCheckSec); err != nil {
		return true
	}

	return time.Since(time.Unix(lastCheckSec, 0)) > u.checkInterval
}

// RecordCheckTime records the last update check time
func (u *Updater) RecordCheckTime() error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	stateDir := filepath.Join(homeDir, ".zrh-scanner")
	os.MkdirAll(stateDir, 0755)

	checkFile := filepath.Join(stateDir, updateCheckFile)
	return os.WriteFile(checkFile, []byte(fmt.Sprintf("%d", time.Now().Unix())), 0644)
}

// PrintReleaseInfo prints release information
func (u *Updater) PrintReleaseInfo(release *Release) {
	fmt.Println()
	fmt.Println("══════════════════════════════════════════")
	fmt.Println("           UPDATE AVAILABLE               ")
	fmt.Println("══════════════════════════════════════════")
	fmt.Printf("📦 Version:  %s\n", release.TagName)
	fmt.Printf("📛 Name:     %s\n", release.Name)
	fmt.Printf("📅 Released: %s\n", release.PublishedAt.Format("2006-01-02 15:04"))
	fmt.Printf("🔗 URL:      %s\n", release.HTMLURL)
	fmt.Println()
	fmt.Println("Release Notes:")
	fmt.Println(release.Body)
	fmt.Println()
	fmt.Println("To update, run: zrh-scanner update --apply")
	fmt.Println()
}
