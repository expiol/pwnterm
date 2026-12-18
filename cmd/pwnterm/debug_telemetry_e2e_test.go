package main_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDebugAndLogFileProduceRedactedAPITelemetryAndCost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-debug","object":"chat.completion","model":"deepseek-chat",
			"choices":[{"index":0,"message":{"role":"assistant","content":"debug telemetry reply"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":1000000,"completion_tokens":1000000,"total_tokens":2000000,
				"completion_tokens_details":{"reasoning_tokens":1234}}
		}`))
	}))
	defer srv.Close()

	home := t.TempDir()
	args := []string{
		"-p", "--json", "--debug", "--yes", "--provider", "openai", "--base-url", srv.URL,
		"--api-key", "sk-debug-secret-key", "--model", "deepseek-chat", "hello",
	}
	res := runCLI(t, home, nil, args...)
	if res.exitCode != 0 {
		t.Fatalf("debug run exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	events := parseJSONObjects(t, res.stdout)
	var result map[string]any
	for _, ev := range events {
		if ev["type"] == "result" {
			result = ev
		}
	}
	if result == nil {
		t.Fatalf("no result event: %s", res.stdout)
	}
	// duration_api_ms must be populated, not permanently zero.
	if d, _ := result["duration_api_ms"].(float64); d <= 0 {
		t.Fatalf("duration_api_ms = %v, want > 0", result["duration_api_ms"])
	}
	// DeepSeek pricing: 1M input * 0.27 + 1M output * 1.10 = 1.37.
	cost, _ := result["total_cost_usd"].(float64)
	if cost < 1.36 || cost > 1.38 {
		t.Fatalf("total_cost_usd = %v, want ~1.37 for deepseek-chat", cost)
	}
	usage, _ := result["usage"].(map[string]any)
	if usage == nil {
		t.Fatalf("result usage missing: %v", result["usage"])
	}
	if got, _ := usage["reasoning_tokens"].(float64); got != 1234 {
		t.Fatalf("usage.reasoning_tokens = %v, want 1234", usage["reasoning_tokens"])
	}
	if got, _ := usage["input_tokens"].(float64); got != 1000000 {
		t.Fatalf("usage.input_tokens = %v, want 1000000", usage["input_tokens"])
	}

	// --debug must write redacted API logs to $PWNTERM_HOME/logs/pwnterm.log and
	// a privacy-preserving request trace to logs/requests.jsonl.
	logData, err := os.ReadFile(filepath.Join(home, "logs", "pwnterm.log"))
	if err != nil {
		t.Fatalf("debug log file missing: %v (stderr=%s)", err, res.stderr)
	}
	logText := string(logData)
	for _, want := range []string{"[API Query]", "[API Success]", "deepseek-chat"} {
		if !strings.Contains(logText, want) {
			t.Fatalf("debug log missing %q:\n%s", want, logText)
		}
	}
	if strings.Contains(logText, "sk-debug-secret-key") || strings.Contains(strings.ToLower(logText), "authorization") {
		t.Fatalf("debug log leaked credentials:\n%s", logText)
	}
	traceData, err := os.ReadFile(filepath.Join(home, "logs", "requests.jsonl"))
	if err != nil {
		t.Fatalf("trace file missing: %v", err)
	}
	if !strings.Contains(string(traceData), `"reasoning_tokens":1234`) {
		t.Fatalf("trace missing reasoning tokens:\n%s", traceData)
	}
	if strings.Contains(string(traceData), "sk-debug-secret-key") {
		t.Fatal("trace leaked API key")
	}

	// PWNTERM_LOG_FILE alone (without --debug) must also produce API logs.
	logPath := filepath.Join(t.TempDir(), "api.log")
	res2 := runCLI(t, t.TempDir(), []string{"PWNTERM_LOG_FILE=" + logPath}, argsWithoutDebug(args)...)
	if res2.exitCode != 0 {
		t.Fatalf("log-file run exit=%d stdout=%s stderr=%s", res2.exitCode, res2.stdout, res2.stderr)
	}
	data2, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("PWNTERM_LOG_FILE not created: %v", err)
	}
	if !strings.Contains(string(data2), "[API Query]") && !strings.Contains(string(data2), "[API Success]") {
		t.Fatalf("PWNTERM_LOG_FILE has no API logs:\n%s", string(data2))
	}
	if strings.Contains(string(data2), "sk-debug-secret-key") {
		t.Fatal("PWNTERM_LOG_FILE leaked API key")
	}
}

func argsWithoutDebug(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--debug" {
			continue
		}
		out = append(out, arg)
	}
	return out
}

var _ = json.Marshal
