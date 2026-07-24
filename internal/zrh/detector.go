package zrh

import (
	"regexp"
	"strings"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"go.uber.org/zap"
)

// Detector identifies zero-rated hosts
type Detector struct {
	signatures []models.ZRHSignature
}

// NewDetector creates a new ZRH detector
func NewDetector(signatures []models.ZRHSignature) *Detector {
	if len(signatures) == 0 {
		signatures = defaultSignatures()
	}
	return &Detector{signatures: signatures}
}

// Analyze checks if a result matches zero-rated patterns
func (d *Detector) Analyze(result *models.ScanResult) (bool, string, float64) {
	if !result.Reachable {
		return false, "Host unreachable", 0
	}

	var bestMatch *models.ZRHSignature
	var bestScore float64

	for _, sig := range d.signatures {
		score := d.calculateScore(result, sig)
		if score > bestScore && score >= sig.Confidence {
			bestScore = score
			bestMatch = &sig
		}
	}

	if bestMatch != nil {
		logger.Get().Debug("ZRH match found",
			zap.String("isp", bestMatch.ISP),
			zap.Float64("score", bestScore))
		return true, bestMatch.Name, bestScore
	}

	return false, "No ZRH pattern matched", 0
}

func (d *Detector) calculateScore(result *models.ScanResult, sig models.ZRHSignature) float64 {
	var score, checks float64

	// Status code check
	for _, code := range sig.StatusCodes {
		if result.StatusCode == code {
			score += 0.3
			break
		}
	}
	checks++

	// Header check
	for _, header := range sig.Headers {
		for k := range result.Headers {
			if strings.EqualFold(k, header) {
				score += 0.3
				break
			}
		}
	}
	checks++

	// Body pattern check
	for _, pattern := range sig.BodyPatterns {
		matched, _ := regexp.MatchString(`(?i)`+regexp.QuoteMeta(pattern), result.BodyPreview)
		if matched {
			score += 0.2
			break
		}
	}
	checks++

	// Response time check
	if sig.ResponseTimeMaxMs > 0 {
		if int(result.ResponseTime.Milliseconds()) <= sig.ResponseTimeMaxMs {
			score += 0.2
		}
	}
	checks++

	// Normalize score
	if checks > 0 {
		score = score / checks * 4 // Scale to 0-1
	}

	return score
}

// GetISPs returns list of supported ISPs
func (d *Detector) GetISPs() []string {
	ispMap := make(map[string]bool)
	for _, sig := range d.signatures {
		ispMap[sig.ISP] = true
	}

	var isps []string
	for isp := range ispMap {
		isps = append(isps, isp)
	}
	return isps
}

func defaultSignatures() []models.ZRHSignature {
	return []models.ZRHSignature{
		{
			ISP:             "Dialog",
			Name:            "Dialog Zero Rated",
			StatusCodes:     []int{200, 204, 301, 302, 307, 308},
			Headers:         []string{"X-Zero-Rated", "X-Free-Data", "X-Dialog-Free"},
			BodyPatterns:    []string{"zero rated", "free data", "dialog free"},
			ResponseTimeMaxMs: 5000,
			Confidence:      0.6,
		},
		{
			ISP:             "Mobitel",
			Name:            "Mobitel Free Host",
			StatusCodes:     []int{200, 403, 404},
			Headers:         []string{"X-Mobitel-Free", "X-Free-Host"},
			BodyPatterns:    []string{"mobitel free", "free.host"},
			ResponseTimeMaxMs: 8000,
			Confidence:      0.6,
		},
		{
			ISP:             "Hutch",
			Name:            "Hutch Zero Data",
			StatusCodes:     []int{200, 301, 302},
			Headers:         []string{"X-Hutch-Free", "X-Zero-Data"},
			BodyPatterns:    []string{"hutch free", "zero data"},
			ResponseTimeMaxMs: 6000,
			Confidence:      0.6,
		},
		{
			ISP:             "Airtel",
			Name:            "Airtel Free Zone",
			StatusCodes:     []int{200, 204},
			Headers:         []string{"X-Airtel-Free", "X-Free-Zone"},
			BodyPatterns:    []string{"airtel free", "free zone"},
			ResponseTimeMaxMs: 5000,
			Confidence:      0.6,
		},
		{
			ISP:             "Generic",
			Name:            "Generic Zero Rated",
			StatusCodes:     []int{200, 204, 301, 302, 400, 401, 403, 404},
			Headers:         []string{"X-Zero-Rated", "X-Free-Data", "X-No-Charge"},
			BodyPatterns:    []string{"zero rated", "free data", "no charge"},
			ResponseTimeMaxMs: 10000,
			Confidence:      0.8,
		},
	}
}

// AddSignature adds a custom ZRH signature
func (d *Detector) AddSignature(sig models.ZRHSignature) {
	d.signatures = append(d.signatures, sig)
}
