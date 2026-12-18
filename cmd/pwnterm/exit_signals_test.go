package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func parseJSONObjects(t *testing.T, stdout string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		out = append(out, obj)
	}
	return out
}

func TestPrintModeErrorProducesStructuredResultAndNonZeroExit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"mock upstream down","type":"server_error"}}`))
	}))
	defer srv.Close()

	home := t.TempDir()
	args := []string{
		"-p", "--json", "--yes", "--provider", "openai", "--base-url", srv.URL,
		"--api-key", "sk-e2e", "--model", "mock-model", "hello",
	}
	res := runCLI(t, home, []string{"PWNTERM_NO_RETRY=1"}, args...)
	if res.exitCode == 0 {
		t.Fatalf("print/JSON mode error exited 0; stdout=%s stderr=%s", res.stdout, res.stderr)
	}
	events := parseJSONObjects(t, res.stdout)
	var result map[string]any
	for _, ev := range events {
		if ev["type"] == "result" {
			result = ev
		}
	}
	if result == nil {
		t.Fatalf("no structured result event on error; stdout=%s stderr=%s", res.stdout, res.stderr)
	}
	if isErr, _ := result["is_error"].(bool); !isErr {
		t.Fatalf("result is_error = %v, want true: %v", result["is_error"], result)
	}
	if msg, _ := result["result"].(string); !strings.Contains(msg, "mock upstream down") {
		t.Fatalf("result message = %q, want upstream error detail", msg)
	}

	// Plain print mode must also exit non-zero on provider failure.
	plainArgs := []string{"-p", "--yes", "--provider", "openai", "--base-url", srv.URL, "--api-key", "sk-e2e", "--model", "mock-model", "hello"}
	plain := runCLI(t, t.TempDir(), []string{"PWNTERM_NO_RETRY=1"}, plainArgs...)
	if plain.exitCode == 0 {
		t.Fatalf("plain print mode error exited 0; stderr=%s", plain.stderr)
	}
}

func TestPrintModeInterruptReturns130AndStructuredResult(t *testing.T) {
	hit := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	home := t.TempDir()
	cmd := exec.Command(cliBinary,
		"-p", "--json", "--yes", "--provider", "openai", "--base-url", srv.URL,
		"--api-key", "sk-e2e", "--model", "mock-model", "hello",
	)
	cmd.Dir = home
	cmd.Env = baseEnv(home, []string{"PWNTERM_NO_RETRY=1"})
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start CLI: %v", err)
	}
	select {
	case <-hit:
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("mock model was never called; stderr=%s", stderr.String())
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("CLI did not exit after SIGINT; stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("wait error: %v", waitErr)
		}
	}
	if code != 130 {
		t.Fatalf("interrupted exit code = %d, want 130; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	events := parseJSONObjects(t, stdout.String())
	var result map[string]any
	for _, ev := range events {
		if ev["type"] == "result" {
			result = ev
		}
	}
	if result == nil {
		t.Fatalf("interrupted run emitted no result event; stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
	if isErr, _ := result["is_error"].(bool); !isErr || result["subtype"] != "interrupted" {
		t.Fatalf("interrupted result = %v, want is_error=true subtype=interrupted", result)
	}
}
