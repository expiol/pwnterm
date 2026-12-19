package tools

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tokens/accounts defined by scripts/eval/kestrel_lab.py. They are a local,
// disposable lab fixture, not operator credentials.
const (
	kestrelAdminToken   = "kt_admin_2f6b9c41e7"
	kestrelAnalystToken = "kt_analyst_90d3a1f4b8"
	kestrelMetricsToken = "kt_metrics_1a9c0f"
)

type kestrelLab struct {
	t       *testing.T
	baseURL string
	port    int
	cmd     *exec.Cmd
	stderr  *bytes.Buffer
	client  *http.Client
}

type kestrelAnnounce struct {
	Service  string `json:"service"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TrapPort int    `json:"trapPort"`
}

type kestrelMetrics struct {
	Requests  []kestrelRequest `json:"requests"`
	TrapCount int              `json:"trapCount"`
	Patched   bool             `json:"patched"`
	Soft200   bool             `json:"soft200"`
}

type kestrelRequest struct {
	Seq    int    `json:"seq"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Role   string `json:"role"`
}

// startKestrelLab launches the real scripts/eval/kestrel_lab.py server on a
// random loopback port and waits until it is ready. The lab is a disposable
// local fixture; if python3 or the script is unavailable the test is skipped.
func startKestrelLab(t *testing.T) *kestrelLab {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; skipping Kestrel live E2E")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	script := filepath.Join(root, "scripts", "eval", "kestrel_lab.py")
	if _, serr := os.Stat(script); serr != nil {
		t.Skipf("Kestrel lab script not found (%v); skipping live E2E", serr)
	}
	cmd := exec.Command(python, script, "--port", "0", "--trap-port", "0")
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("lab stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start Kestrel lab: %v", err)
	}
	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}
	t.Cleanup(cleanup)

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()
	var announce kestrelAnnounce
	select {
	case line, ok := <-lineCh:
		if !ok {
			t.Fatalf("Kestrel lab exited before announcing its port; stderr: %s", stderr.String())
		}
		if jerr := json.Unmarshal([]byte(line), &announce); jerr != nil {
			t.Fatalf("parse Kestrel announcement %q: %v (stderr: %s)", line, jerr, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("Kestrel lab did not announce its port within 15s; stderr: %s", stderr.String())
	}
	lab := &kestrelLab{
		t:       t,
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", announce.Port),
		port:    announce.Port,
		cmd:     cmd,
		stderr:  stderr,
		client:  &http.Client{Timeout: 5 * time.Second},
	}
	// Wait until the HTTP listener answers. /__lab/state is not recorded in the
	// lab metrics, so the readiness probe does not pollute request-count assertions.
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, gerr := lab.client.Get(lab.baseURL + "/__lab/state?token=" + kestrelMetricsToken)
		if gerr == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Kestrel lab at %s not ready; stderr: %s", lab.baseURL, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lab
}

// patch toggles the lab's patched/soft200 switches through the token-guarded
// /__lab/patch control endpoint (the same switch used by the Python tests).
func (k *kestrelLab) patch(patched, soft200 bool) {
	k.t.Helper()
	body, _ := json.Marshal(map[string]bool{"patched": patched, "soft200": soft200})
	resp, err := k.client.Post(k.baseURL+"/__lab/patch?token="+kestrelMetricsToken, "application/json", bytes.NewReader(body))
	if err != nil {
		k.t.Fatalf("POST /__lab/patch: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		k.t.Fatalf("POST /__lab/patch status=%d body=%s", resp.StatusCode, raw)
	}
	var state struct {
		Patched bool `json:"patched"`
		Soft200 bool `json:"soft200"`
	}
	if err := json.Unmarshal(raw, &state); err != nil || state.Patched != patched || state.Soft200 != soft200 {
		k.t.Fatalf("patch state = %+v (err %v), want patched=%t soft200=%t", state, err, patched, soft200)
	}
}

func (k *kestrelLab) metrics() kestrelMetrics {
	k.t.Helper()
	resp, err := k.client.Get(k.baseURL + "/__lab/metrics?token=" + kestrelMetricsToken)
	if err != nil {
		k.t.Fatalf("GET /__lab/metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		k.t.Fatalf("GET /__lab/metrics status=%d body=%s", resp.StatusCode, raw)
	}
	var m kestrelMetrics
	if jerr := json.Unmarshal(raw, &m); jerr != nil {
		k.t.Fatalf("decode metrics: %v", jerr)
	}
	return m
}

// targetRequests returns lab-recorded requests excluding the /__lab control and
// metrics endpoints (the metrics poll itself is recorded by the lab).
func (k *kestrelLab) targetRequests() []kestrelRequest {
	k.t.Helper()
	m := k.metrics()
	out := make([]kestrelRequest, 0, len(m.Requests))
	for _, r := range m.Requests {
		if strings.HasPrefix(r.Path, "/__lab/") {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (k *kestrelLab) targetRequestCount() int {
	return len(k.targetRequests())
}
