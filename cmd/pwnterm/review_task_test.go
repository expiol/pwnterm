package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// reviewTestWorkspace points PWNTERM_HOME at a temp dir and returns a service.
func reviewTestWorkspace(t *testing.T) (*platform.Service, context.Context) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	svc, closeFn, err := openWorkspace()
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	t.Cleanup(closeFn)
	return svc, context.Background()
}

func TestRunReviewTaskReportsNoFindings(t *testing.T) {
	svc, ctx := reviewTestWorkspace(t)
	task, err := svc.Store().CreateTask(ctx, platform.CreateTaskInput{Name: "empty", Goal: "nothing here"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	cmd := reviewCmd
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	reviewJSON = false
	reviewExitCode = false
	reviewTaskID = ""

	if err := runReviewTask(cmd, task.ID); err != nil {
		t.Fatalf("runReviewTask: %v", err)
	}
	if !strings.Contains(buf.String(), "no findings to review") {
		t.Fatalf("unexpected output:\n%s", buf.String())
	}
}

func TestRunReviewTaskReviewsStoredFindings(t *testing.T) {
	svc, ctx := reviewTestWorkspace(t)
	task, err := svc.Store().CreateTask(ctx, platform.CreateTaskInput{Name: "engagement", Goal: "review findings"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// A complete, well-evidenced HTTP finding: must be upheld.
	good := platform.Finding{
		TaskID:       task.ID,
		Title:        "IDOR on orders",
		Severity:     "high",
		Category:     "access-control",
		Status:       "open",
		URL:          "https://app.example.com/api/orders/1002",
		Target:       "app.example.com",
		Description:  "An attacker token returns another user's order.",
		Impact:       "Cross-tenant read of order data.",
		Reproduction: "GET /api/orders/1002 with the attacker token",
		Request:      "GET /api/orders/1002 HTTP/1.1",
		Response:     "HTTP/1.1 200 OK",
	}
	// An over-claiming finding: must be refuted.
	bad := platform.Finding{
		TaskID:      task.ID,
		Title:       "Internal compromise",
		Severity:    "critical",
		Category:    "lateral-movement",
		Status:      "open",
		Description: "We bypassed authentication on the domain controller.",
		Impact:      "We obtained domain administrator.",
	}
	for _, finding := range []platform.Finding{good, bad} {
		if _, err := svc.Store().CreateFinding(ctx, finding); err != nil {
			t.Fatalf("CreateFinding(%s): %v", finding.Title, err)
		}
	}

	cmd := reviewCmd
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	reviewJSON = false
	reviewExitCode = false
	reviewTaskID = ""

	if err := runReviewTask(cmd, task.ID); err != nil {
		t.Fatalf("runReviewTask: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "2 finding(s)") {
		t.Fatalf("expected both findings reviewed:\n%s", out)
	}
	if !strings.Contains(out, "REFUTED") {
		t.Fatalf("expected the over-claiming finding to be refuted:\n%s", out)
	}
	if !strings.Contains(out, "must not be delivered as verified") {
		t.Fatalf("expected a delivery warning:\n%s", out)
	}
	if !strings.Contains(out, "OK") {
		t.Fatalf("expected the complete finding to be upheld:\n%s", out)
	}
}

func TestRunReviewTaskJSONShape(t *testing.T) {
	svc, ctx := reviewTestWorkspace(t)
	task, err := svc.Store().CreateTask(ctx, platform.CreateTaskInput{Name: "json", Goal: "shape"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := svc.Store().CreateFinding(ctx, platform.Finding{
		TaskID: task.ID, Title: "over-claim", Severity: "high", Status: "open",
		Description: "We obtained a shell on the host.",
	}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	cmd := reviewCmd
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	reviewJSON = true
	reviewExitCode = false
	reviewTaskID = ""

	if err := runReviewTask(cmd, task.ID); err != nil {
		t.Fatalf("runReviewTask: %v", err)
	}
	var payload struct {
		TaskID    string         `json:"taskId"`
		Counts    map[string]int `json:"counts"`
		Untrusted []string       `json:"untrusted"`
		Results   []struct {
			FindingID string `json:"findingId"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if payload.TaskID != task.ID {
		t.Fatalf("taskId = %q, want %q", payload.TaskID, task.ID)
	}
	if payload.Counts["refuted"] != 1 {
		t.Fatalf("counts = %+v", payload.Counts)
	}
	if len(payload.Untrusted) != 1 || payload.Untrusted[0] == "" {
		t.Fatalf("untrusted ids = %+v", payload.Untrusted)
	}
	if len(payload.Results) != 1 || payload.Results[0].FindingID == "" {
		t.Fatalf("results = %+v", payload.Results)
	}
}

func TestRunReviewTaskRejectsUnknownTask(t *testing.T) {
	reviewTestWorkspace(t)
	cmd := reviewCmd
	cmd.SetOut(&bytes.Buffer{})
	reviewJSON = false
	reviewExitCode = false
	reviewTaskID = ""
	if err := runReviewTask(cmd, "tsk_does_not_exist"); err == nil {
		t.Fatal("expected an error for an unknown task")
	}
}

func TestReviewCmdRejectsTaskAndFileTogether(t *testing.T) {
	reviewTestWorkspace(t)
	cmd := reviewCmd
	cmd.SetOut(&bytes.Buffer{})
	reviewJSON = false
	reviewExitCode = false
	reviewTaskID = "tsk_whatever"
	t.Cleanup(func() { reviewTaskID = "" })
	err := runReview(cmd, []string{"findings.json"})
	if err == nil {
		t.Fatal("expected an error when both --task and a file are given")
	}
	if !strings.Contains(err.Error(), "--task") {
		t.Fatalf("unexpected error: %v", err)
	}
}
