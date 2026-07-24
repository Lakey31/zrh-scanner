package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mataberiyo/zrh-scanner/internal/logger"
	"github.com/mataberiyo/zrh-scanner/internal/models"
	"go.uber.org/zap"
)

// Exporter handles result export
type Exporter struct {
	format    models.ExportFormat
	outputDir string
	timestamp bool
}

// NewExporter creates a new exporter
func NewExporter(format string, outputDir string, timestamp bool) *Exporter {
	return &Exporter{
		format:    models.ExportFormat(format),
		outputDir: outputDir,
		timestamp: timestamp,
	}
}

// Export saves scan results to file
func (e *Exporter) Export(results []models.ScanResult, filename string) (string, error) {
	if e.outputDir != "" {
		os.MkdirAll(e.outputDir, 0755)
	}

	if e.timestamp {
		filename = fmt.Sprintf("%s_%s", filename, time.Now().Format("20060102_150405"))
	}

	switch e.format {
	case models.FormatJSON:
		return e.exportJSON(results, filename)
	case models.FormatCSV:
		return e.exportCSV(results, filename)
	case models.FormatTXT:
		return e.exportTXT(results, filename)
	case models.FormatHTML:
		return e.exportHTML(results, filename)
	default:
		return e.exportJSON(results, filename)
	}
}

func (e *Exporter) exportJSON(results []models.ScanResult, filename string) (string, error) {
	path := filepath.Join(e.outputDir, filename+".json")
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		return "", err
	}

	logger.Get().Info("Exported JSON", zap.String("file", path))
	return path, nil
}

func (e *Exporter) exportCSV(results []models.ScanResult, filename string) (string, error) {
	path := filepath.Join(e.outputDir, filename+".csv")
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Header
	headers := []string{
		"IP", "Domain", "Port", "Reachable", "StatusCode", "StatusText",
		"ResponseTime(ms)", "Server", "Title", "Technologies", "ZeroRated",
		"ZeroRatedReason", "Error", "ScannedAt",
	}
	writer.Write(headers)

	// Data
	for _, r := range results {
		record := []string{
			r.Target.IP.String(),
			r.Target.Domain,
			fmt.Sprintf("%d", r.Target.Port),
			fmt.Sprintf("%t", r.Reachable),
			fmt.Sprintf("%d", r.StatusCode),
			r.StatusText,
			fmt.Sprintf("%d", r.ResponseTime.Milliseconds()),
			r.Server,
			r.Title,
			strings.Join(r.Technologies, "|"),
			fmt.Sprintf("%t", r.ZeroRated),
			r.ZeroRatedReason,
			r.Error,
			r.ScannedAt.Format(time.RFC3339),
		}
		writer.Write(record)
	}

	logger.Get().Info("Exported CSV", zap.String("file", path))
	return path, nil
}

func (e *Exporter) exportTXT(results []models.ScanResult, filename string) (string, error) {
	path := filepath.Join(e.outputDir, filename+".txt")
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	fmt.Fprintf(file, "ZRH Scanner Results\n")
	fmt.Fprintf(file, "Generated: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(file, "Total: %d\n\n", len(results))

	for i, r := range results {
		fmt.Fprintf(file, "[%d] %s:%d\n", i+1, r.Target.IP.String(), r.Target.Port)
		fmt.Fprintf(file, "  Reachable: %t\n", r.Reachable)
		if r.Reachable {
			fmt.Fprintf(file, "  Status: %d %s\n", r.StatusCode, r.StatusText)
			fmt.Fprintf(file, "  Response: %dms\n", r.ResponseTime.Milliseconds())
			fmt.Fprintf(file, "  Server: %s\n", r.Server)
			fmt.Fprintf(file, "  Title: %s\n", r.Title)
			if len(r.Technologies) > 0 {
				fmt.Fprintf(file, "  Tech: %s\n", strings.Join(r.Technologies, ", "))
			}
			fmt.Fprintf(file, "  Zero Rated: %t (%s)\n", r.ZeroRated, r.ZeroRatedReason)
		} else {
			fmt.Fprintf(file, "  Error: %s\n", r.Error)
		}
		fmt.Fprintln(file)
	}

	logger.Get().Info("Exported TXT", zap.String("file", path))
	return path, nil
}

func (e *Exporter) exportHTML(results []models.ScanResult, filename string) (string, error) {
	path := filepath.Join(e.outputDir, filename+".html")
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	htmlTemplate := `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>ZRH Scanner Results</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        h1 { color: #333; }
        .summary { background: #fff; padding: 15px; border-radius: 8px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        table { width: 100%; border-collapse: collapse; background: #fff; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        th { background: #4CAF50; color: white; padding: 12px; text-align: left; }
        td { padding: 10px; border-bottom: 1px solid #ddd; }
        tr:hover { background: #f1f1f1; }
        .success { color: #4CAF50; font-weight: bold; }
        .error { color: #f44336; }
        .zrh { background: #fff3e0; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; margin: 2px; }
        .badge-tech { background: #e3f2fd; color: #1976d2; }
        .badge-zrh { background: #ffebee; color: #c62828; }
    </style>
</head>
<body>
    <h1>🔥 ZRH Scanner Results</h1>
    <div class="summary">
        <p><strong>Generated:</strong> {{.Time}}</p>
        <p><strong>Total Scanned:</strong> {{.Total}}</p>
        <p><strong>Reachable:</strong> {{.Reachable}}</p>
        <p><strong>Zero Rated:</strong> {{.ZRHCount}}</p>
    </div>
    <table>
        <tr>
            <th>#</th>
            <th>Target</th>
            <th>Port</th>
            <th>Status</th>
            <th>Response</th>
            <th>Server</th>
            <th>Title</th>
            <th>Technologies</th>
            <th>Zero Rated</th>
        </tr>
        {{range .Results}}
        <tr {{if .ZeroRated}}class="zrh"{{end}}>
            <td>{{.Index}}</td>
            <td>{{.Target.IP}}<br><small>{{.Target.Domain}}</small></td>
            <td>{{.Target.Port}}</td>
            <td>
                {{if .Reachable}}
                    <span class="success">{{.StatusCode}}</span>
                {{else}}
                    <span class="error">Failed</span>
                {{end}}
            </td>
            <td>{{.ResponseTime}}</td>
            <td>{{.Server}}</td>
            <td>{{.Title}}</td>
            <td>
                {{range .Technologies}}
                    <span class="badge badge-tech">{{.}}</span>
                {{end}}
            </td>
            <td>
                {{if .ZeroRated}}
                    <span class="badge badge-zrh">✓ {{.ZeroRatedReason}}</span>
                {{else}}
                    ✗
                {{end}}
            </td>
        </tr>
        {{end}}
    </table>
</body>
</html>`

	type htmlResult struct {
		Index        int
		Target       models.Target
		Reachable    bool
		StatusCode   int
		ResponseTime string
		Server       string
		Title        string
		Technologies []string
		ZeroRated    bool
		ZeroRatedReason string
	}

	var htmlResults []htmlResult
	reachableCount := 0
	zrhCount := 0

	for i, r := range results {
		if r.Reachable {
			reachableCount++
		}
		if r.ZeroRated {
			zrhCount++
		}
		htmlResults = append(htmlResults, htmlResult{
			Index:           i + 1,
			Target:          r.Target,
			Reachable:       r.Reachable,
			StatusCode:      r.StatusCode,
			ResponseTime:    fmt.Sprintf("%dms", r.ResponseTime.Milliseconds()),
			Server:          r.Server,
			Title:           r.Title,
			Technologies:    r.Technologies,
			ZeroRated:       r.ZeroRated,
			ZeroRatedReason: r.ZeroRatedReason,
		})
	}

	data := struct {
		Time       string
		Total      int
		Reachable  int
		ZRHCount   int
		Results    []htmlResult
	}{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		Total:     len(results),
		Reachable: reachableCount,
		ZRHCount:  zrhCount,
		Results:   htmlResults,
	}

	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return "", err
	}

	if err := tmpl.Execute(file, data); err != nil {
		return "", err
	}

	logger.Get().Info("Exported HTML", zap.String("file", path))
	return path, nil
}
