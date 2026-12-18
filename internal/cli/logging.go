package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/utils"
)

// configureLogging wires --debug and PWNTERM_LOG_FILE into the structured
// logger + API telemetry. Previously --debug only set Config.Debug and
// PWNTERM_LOG_FILE never produced API logs unless PWNTERM_LOG_LEVEL=debug was
// also set; now both paths produce redacted, metadata-only API logs.
func (a *App) configureLogging(layout storage.Layout) {
	debug := a.config != nil && a.config.Debug
	logFile := strings.TrimSpace(os.Getenv("PWNTERM_LOG_FILE"))
	effective := logFile
	if debug && (effective == "" || effective == "stderr") {
		effective = filepath.Join(layout.Home, "logs", "pwnterm.log")
	}
	if !debug && effective == "" {
		return
	}

	var out io.Writer = os.Stderr
	switch effective {
	case "", "stderr":
		out = os.Stderr
	case "stdout":
		out = os.Stdout
	default:
		if err := os.MkdirAll(filepath.Dir(effective), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "[logging] cannot create log directory: %v\n", err)
			effective = "stderr"
			out = os.Stderr
		} else {
			file, err := os.OpenFile(effective, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[logging] cannot open log file %s: %v\n", effective, err)
				effective = "stderr"
				out = os.Stderr
			} else {
				out = file
			}
		}
	}

	level := strings.TrimSpace(os.Getenv("PWNTERM_LOG_LEVEL"))
	if level == "" && debug {
		level = "debug"
	}
	format := strings.TrimSpace(os.Getenv("PWNTERM_LOG_FORMAT"))
	if format == "" {
		format = "text"
	}
	utils.ConfigureLogger(level, format, out)
	internalapi.SetAPILoggingEnabled(true)
	if debug {
		fmt.Fprintf(os.Stderr, "[debug] API/structured log: %s\n", effective)
	}
}
