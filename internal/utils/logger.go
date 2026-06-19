package utils

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
)

var (
	loggerMu       sync.RWMutex
	loggerInitOnce sync.Once
)

// ensureLoggerConfigured lazily configures the default logger from the
// environment on first use. This keeps the file-open side effect out of
// package-init time. Explicit ConfigureLogger calls take precedence.
func ensureLoggerConfigured() {
	loggerInitOnce.Do(func() {
		ConfigureLogger(os.Getenv("AUTOPENTEST_LOG_LEVEL"), os.Getenv("AUTOPENTEST_LOG_FORMAT"), logOutputFromEnv())
	})
}

func logOutputFromEnv() io.Writer {
	path := strings.TrimSpace(os.Getenv("AUTOPENTEST_LOG_FILE"))
	if path == "" || path == "stderr" {
		return os.Stderr
	}
	if path == "stdout" {
		return os.Stdout
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return os.Stderr
	}
	return file
}

// ConfigureLogger installs the process-wide structured logger.
func ConfigureLogger(level, format string, output io.Writer) {
	// Mark lazy init as done so an explicit configuration is not later
	// overwritten by the env-based default.
	loggerInitOnce.Do(func() {})
	if output == nil {
		output = os.Stderr
	}

	var slogLevel slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		slogLevel = slog.LevelDebug
	case "warn", "warning":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		slogLevel = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: slogLevel}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(output, opts)
	} else {
		handler = slog.NewTextHandler(output, opts)
	}

	loggerMu.Lock()
	defer loggerMu.Unlock()
	slog.SetDefault(slog.New(handler))
}

func logf(level slog.Level, format string, args ...any) {
	ensureLoggerConfigured()
	message := fmt.Sprintf(format, args...)
	loggerMu.RLock()
	defer loggerMu.RUnlock()
	slog.Default().Log(context.Background(), level, message)
}

func Debugf(format string, args ...any) {
	logf(slog.LevelDebug, format, args...)
}

func Infof(format string, args ...any) {
	logf(slog.LevelInfo, format, args...)
}

func Warnf(format string, args ...any) {
	logf(slog.LevelWarn, format, args...)
}

func Errorf(format string, args ...any) {
	logf(slog.LevelError, format, args...)
}
