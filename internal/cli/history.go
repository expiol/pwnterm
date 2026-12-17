package cli

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

const (
	promptHistoryLimit = 500
	promptHistoryBytes = 1 << 20
)

// loadPromptHistory restores the persistent input history so Up-arrow recall
// works across sessions like pi/Claude/Codex. Missing or unreadable files are
// non-fatal; history is a convenience, not engagement state.
func (a *App) loadPromptHistory(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if len(data) > promptHistoryBytes {
		data = data[len(data)-promptHistoryBytes:]
		if i := strings.IndexByte(string(data), '\n'); i >= 0 && i+1 < len(data) {
			data = data[i+1:]
		}
	}
	lines := strings.Split(string(data), "\n")
	history := make([]string, 0, promptHistoryLimit)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		entry := line
		if strings.HasPrefix(line, "\"") {
			var decoded string
			if err := json.Unmarshal([]byte(line), &decoded); err == nil {
				entry = strings.TrimSpace(decoded)
			}
		}
		if entry == "" {
			continue
		}
		history = append(history, entry)
	}
	if len(history) > promptHistoryLimit {
		history = history[len(history)-promptHistoryLimit:]
	}
	a.lineHistory = history
}

// recordPromptHistory appends one submitted line with 0600 permissions. Lines
// carrying inline API keys are skipped so credentials are never persisted in
// the plain-text history file.
func (a *App) recordPromptHistory(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.Contains(line, "--api-key") || strings.Contains(line, "--api_key") || strings.Contains(line, "api_key=") {
		return
	}
	layout := storage.Current()
	path := layout.PromptHistoryFile
	if strings.TrimSpace(path) == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_ = f.Chmod(0o600)
	encoded, err := json.Marshal(line)
	if err != nil {
		encoded = []byte(strings.ReplaceAll(line, "\n", " "))
	}
	_, _ = f.Write(append(encoded, '\n'))
	_ = f.Close()
}
