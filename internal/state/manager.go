package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"strings"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"go.uber.org/zap"
)

const (
	stateDirName = ".zrh-state"
	stateExt     = ".state.json"
)

// Manager handles scan state persistence for resume capability
type Manager struct {
	state      *models.ScanState
	statePath  string
	mu         sync.RWMutex
	autoSave   bool
	saveInterval time.Duration
	stopChan   chan struct{}
}

// NewManager creates a new state manager
func NewManager(scanID string, autoSave bool) *Manager {
	homeDir, _ := os.UserHomeDir()
	stateDir := filepath.Join(homeDir, stateDirName)
	os.MkdirAll(stateDir, 0755)

	statePath := filepath.Join(stateDir, scanID+stateExt)

	m := &Manager{
		state: &models.ScanState{
			ScanID:     scanID,
			StartedAt:  time.Now(),
			Status:     "running",
			Pending:    make([]models.Target, 0),
			Results:    make([]models.ScanResult, 0),
		},
		statePath:    statePath,
		autoSave:     autoSave,
		saveInterval: 10 * time.Second,
		stopChan:     make(chan struct{}),
	}

	if autoSave {
		go m.autoSaveLoop()
	}

	return m
}

// LoadState loads existing state from file
func LoadState(scanID string) (*Manager, error) {
	homeDir, _ := os.UserHomeDir()
	statePath := filepath.Join(homeDir, stateDirName, scanID+stateExt)

	data, err := os.ReadFile(statePath)
	if err != nil {
		return nil, fmt.Errorf("state file not found: %w", err)
	}

	var state models.ScanState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("failed to parse state: %w", err)
	}

	m := &Manager{
		state:      &state,
		statePath:  statePath,
		autoSave:   false,
		stopChan:   make(chan struct{}),
	}

	logger.Get().Info("Loaded scan state",
		zap.String("scan_id", state.ScanID),
		zap.Int("completed", state.Completed),
		zap.Int("pending", len(state.Pending)))

	return m, nil
}

// ListSavedScans returns all saved scan states
func ListSavedScans() ([]models.ScanState, error) {
	homeDir, _ := os.UserHomeDir()
	stateDir := filepath.Join(homeDir, stateDirName)

	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return nil, err
	}

	var states []models.ScanState
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".state.json") {
			data, err := os.ReadFile(filepath.Join(stateDir, entry.Name()))
			if err != nil {
				continue
			}
			var state models.ScanState
			if err := json.Unmarshal(data, &state); err == nil {
				states = append(states, state)
			}
		}
	}

	return states, nil
}

// Initialize sets up initial targets
func (m *Manager) Initialize(targets []models.Target, cfg models.ScanConfig, sourceFile string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state.TotalTargets = len(targets)
	m.state.Pending = targets
	m.state.Config = cfg
	m.state.SourceFile = sourceFile
	m.state.LastUpdated = time.Now()

	m.Save()
}

// MarkCompleted marks a target as completed and stores result
func (m *Manager) MarkCompleted(target models.Target, result models.ScanResult) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state.Completed++
	m.state.Results = append(m.state.Results, result)

	// Remove from pending
	for i, t := range m.state.Pending {
		if t.TargetKey() == target.TargetKey() {
			m.state.Pending = append(m.state.Pending[:i], m.state.Pending[i+1:]...)
			break
		}
	}

	m.state.LastUpdated = time.Now()
}

// GetPending returns remaining targets
func (m *Manager) GetPending() []models.Target {
	m.mu.RLock()
	defer m.mu.RUnlock()

	pending := make([]models.Target, len(m.state.Pending))
	copy(pending, m.state.Pending)
	return pending
}

// GetResults returns all results so far
func (m *Manager) GetResults() []models.ScanResult {
	m.mu.RLock()
	defer m.mu.RUnlock()

	results := make([]models.ScanResult, len(m.state.Results))
	copy(results, m.state.Results)
	return results
}

// GetStats returns current progress
func (m *Manager) GetStats() (completed, total int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Completed, m.state.TotalTargets
}

// SetStatus updates scan status
func (m *Manager) SetStatus(status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Status = status
	m.state.LastUpdated = time.Now()
	m.Save()
}

// SetOutputFile sets the output file path
func (m *Manager) SetOutputFile(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.OutputFile = path
}

// Save persists state to disk
func (m *Manager) Save() error {
	m.mu.RLock()
	stateCopy := *m.state
	m.mu.RUnlock()

	data, err := json.MarshalIndent(stateCopy, "", "  ")
	if err != nil {
		return err
	}

	tmpPath := m.statePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return err
	}

	return os.Rename(tmpPath, m.statePath)
}

// autoSaveLoop periodically saves state
func (m *Manager) autoSaveLoop() {
	ticker := time.NewTicker(m.saveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := m.Save(); err != nil {
				logger.Get().Warn("Auto-save failed", zap.Error(err))
			}
		case <-m.stopChan:
			return
		}
	}
}

// Stop stops auto-save and finalizes state
func (m *Manager) Stop() {
	close(m.stopChan)
	m.SetStatus("paused")
}

// Complete marks scan as completed
func (m *Manager) Complete() {
	m.SetStatus("completed")
	m.Save()
}

// Cleanup removes state file
func (m *Manager) Cleanup() error {
	return os.Remove(m.statePath)
}

// GetState returns the current state
func (m *Manager) GetState() *models.ScanState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	stateCopy := *m.state
	return &stateCopy
}

// GenerateScanID creates a unique scan ID
func GenerateScanID() string {
	return time.Now().Format("20060102_150405")
}
