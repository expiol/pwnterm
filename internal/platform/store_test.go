package platform

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestTaskLifecycleAndStats(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "评估 example.com 的外部攻击面",
		Scope: []string{"example.com", " *.example.com ", "example.com"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if task.ID == "" || task.Status != TaskQueued {
		t.Fatalf("unexpected task: %+v", task)
	}
	if len(task.Scope) != 2 {
		t.Fatalf("scope should be normalized/deduped, got %v", task.Scope)
	}
	if task.Name == "" {
		t.Fatal("name should default from goal")
	}

	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "api.example.com"}); err != nil {
		t.Fatalf("upsert asset: %v", err)
	}
	// Same key must update instead of duplicating.
	asset, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "api.example.com", URL: "https://api.example.com", StatusCode: 200})
	if err != nil {
		t.Fatalf("upsert asset again: %v", err)
	}
	if asset.URL != "https://api.example.com" || asset.StatusCode != 200 {
		t.Fatalf("asset not updated: %+v", asset)
	}
	assets, err := store.ListAssets(ctx, task.ID, "", 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %d err = %v", len(assets), err)
	}

	finding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Reflected XSS", Severity: "HIGH", Target: "api.example.com",
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	if finding.Severity != SeverityHigh || finding.Status != FindingOpen {
		t.Fatalf("finding defaults wrong: %+v", finding)
	}
	// Finding stats are evidence-derived: verify the finding's evidence with an
	// operator row so it counts, and add an unverified candidate that must not.
	evidence, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: finding.ID, Kind: EvidenceHTTP, Title: "XSS proof",
		Content: "HTTP/1.1 200 OK <script>", SourceTool: "http_request", Trust: TrustTarget,
	})
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Model-only candidate", Severity: "critical", Status: FindingCandidate,
	}); err != nil {
		t.Fatalf("create candidate finding: %v", err)
	}

	started, err := store.SetTaskStatus(ctx, task.ID, TaskRunning)
	if err != nil {
		t.Fatalf("start task: %v", err)
	}
	if started.StartedAt == nil {
		t.Fatal("started_at should be stamped")
	}
	done, err := store.SetTaskStatus(ctx, task.ID, TaskDone)
	if err != nil {
		t.Fatalf("finish task: %v", err)
	}
	if done.CompletedAt == nil {
		t.Fatal("completed_at should be stamped")
	}
	if done.Stats.Assets != 1 || done.Stats.Findings != 1 || done.Stats.High != 1 {
		t.Fatalf("stats wrong: %+v", done.Stats)
	}

	if _, err := store.SetTaskStatus(ctx, task.ID, "bogus"); err == nil {
		t.Fatal("invalid status should be rejected")
	}

	stats, err := store.Dashboard(ctx)
	if err != nil {
		t.Fatalf("dashboard: %v", err)
	}
	if stats.Tasks != 1 || stats.Assets != 1 || stats.Findings != 1 || stats.High != 1 || stats.Completed != 1 {
		t.Fatalf("dashboard counters wrong: %+v", stats)
	}
	// RecentFind is the raw recent-findings feed (both verified and candidate
	// rows); counters above are verified-only.
	if len(stats.RecentTasks) != 1 || len(stats.RecentFind) != 2 {
		t.Fatalf("dashboard recents wrong: %+v", stats)
	}
}

func TestActivityOrderingAndSessionLookup(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "g"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "session-1"); err != nil {
		t.Fatal(err)
	}
	found, err := store.TaskForSession(ctx, "session-1")
	if err != nil || found.ID != task.ID {
		t.Fatalf("session lookup: %+v %v", found, err)
	}
	if _, err := store.TaskForSession(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	for i := 0; i < 5; i++ {
		if _, err := store.AppendActivity(ctx, Activity{TaskID: task.ID, Kind: ActivityTool, Title: "step"}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := store.ListActivity(ctx, task.ID, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0].Seq >= items[2].Seq {
		t.Fatalf("activity should be ascending, got %+v", items)
	}
	last := items[len(items)-1]
	after, err := store.ListActivity(ctx, task.ID, last.Seq, 10)
	if err != nil || len(after) != 0 {
		t.Fatalf("after last seq should be empty: %v %v", after, err)
	}
	if items[0].CreatedAt.IsZero() {
		t.Fatal("activity timestamp missing")
	}
}

func TestApprovalsDecideOnce(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	approval, err := store.CreateApproval(ctx, Approval{
		ToolName: "Bash", ToolInput: `{"command":"nmap -sV example.com"}`, ToolUseID: "tu-1", SessionID: "s1",
	})
	if err != nil {
		t.Fatal(err)
	}
	dup, err := store.CreateApproval(ctx, Approval{
		ToolName: "Bash", ToolInput: `{"command":"nmap -sV example.com"}`, ToolUseID: "tu-1", SessionID: "s1",
	})
	if err != nil || dup.ID != approval.ID {
		t.Fatalf("duplicate approval should dedupe: %+v %v", dup, err)
	}
	if n, _ := store.PendingApprovalCount(ctx, ""); n != 1 {
		t.Fatalf("pending = %d", n)
	}
	decided, err := store.DecideApproval(ctx, approval.ID, ApprovalApproved, "operator", "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if decided.Status != ApprovalApproved || decided.DecidedAt == nil || decided.DecidedBy != "operator" {
		t.Fatalf("decision not recorded: %+v", decided)
	}
	if _, err := store.DecideApproval(ctx, approval.ID, ApprovalDenied, "operator", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double decision should fail with ErrNotFound, got %v", err)
	}
}

func TestTrafficReportsAndFindingUpdate(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "g"})

	traffic, err := store.AddTraffic(ctx, Traffic{
		TaskID: task.ID, URL: "https://example.com/login", StatusCode: 200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if traffic.Host != "example.com" {
		t.Fatalf("host derived wrong: %q", traffic.Host)
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, URL: "https://api.example.com/x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, URL: "http://lab-target:8080/%66lag", StatusCode: 200}); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Host: "example.com"})
	if err != nil || len(items) != 1 {
		t.Fatalf("traffic filter: %d %v", len(items), err)
	}
	// Agents commonly search by the bare hostname while the stored authority
	// includes an explicit port. The host filter must match both forms.
	items, err = store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Host: "lab-target"})
	if err != nil || len(items) != 1 || items[0].Host != "lab-target:8080" {
		t.Fatalf("traffic filter without port: %+v %v", items, err)
	}
	items, err = store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Host: "lab-target:8080"})
	if err != nil || len(items) != 1 {
		t.Fatalf("traffic filter with port: %+v %v", items, err)
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, URL: "http://lab-target:8080/missing", StatusCode: 404}); err != nil {
		t.Fatal(err)
	}
	items, err = store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Status: 200})
	if err != nil || len(items) != 2 {
		t.Fatalf("status=200 filter: %+v %v", items, err)
	}
	items, err = store.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Host: "lab-target", Status: 404})
	if err != nil || len(items) != 1 || items[0].StatusCode != 404 {
		t.Fatalf("host+status filter: %+v %v", items, err)
	}

	finding, _ := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "SQLi", Severity: "critical"})
	finding.Status = FindingConfirmed
	finding.Remediation = "参数化查询"
	updated, err := store.UpdateFinding(ctx, finding)
	if err != nil || updated.Status != FindingConfirmed || updated.Remediation == "" {
		t.Fatalf("update finding: %+v %v", updated, err)
	}

	evidence, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, FindingID: finding.ID, Kind: EvidenceHTTP, Title: "req", Content: "GET /?id=1'"})
	if err != nil || evidence.SHA256 == "" {
		t.Fatalf("evidence hash: %+v %v", evidence, err)
	}

	report, err := store.AddReport(ctx, Report{TaskID: task.ID, Title: "报告", Content: "# hi", FindingCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	reports, err := store.ListReports(ctx, task.ID, 10)
	if err != nil || len(reports) != 1 || reports[0].Content != "" {
		t.Fatalf("list reports should omit content: %+v %v", reports, err)
	}
	full, err := store.GetReport(ctx, report.ID)
	if err != nil || full.Content != "# hi" {
		t.Fatalf("get report: %+v %v", full, err)
	}

	graph, err := store.GetGraph(ctx, task.ID)
	if err != nil || len(graph.Nodes) != 1 || graph.Nodes[0].Kind != NodeGoal {
		t.Fatalf("origin goal node missing: %+v %v", graph, err)
	}
	node, err := store.UpsertGraphNode(ctx, GraphNode{TaskID: task.ID, Kind: NodeFinding, Title: "SQLi"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{TaskID: task.ID, Src: graph.Nodes[0].ID, Dst: node.ID, Rel: EdgeYields}); err != nil {
		t.Fatal(err)
	}
	graph, _ = store.GetGraph(ctx, task.ID)
	if len(graph.Edges) != 1 {
		t.Fatalf("edge missing: %+v", graph)
	}

	if err := store.DeleteTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetTask(ctx, task.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cascade delete failed: %v", err)
	}
	if items, _ := store.ListFindings(ctx, FindingFilter{TaskID: task.ID}); len(items) != 0 {
		t.Fatalf("findings should cascade: %d", len(items))
	}
	_ = time.Now
}

func TestTaskAutoRunState(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "auto", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !task.AutoRun || task.AutoTurns != 0 {
		t.Fatalf("auto-run defaults wrong: %+v", task)
	}
	if err := store.SetTaskAutoRun(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	loaded, _ := store.GetTask(ctx, task.ID)
	if loaded.AutoRun {
		t.Fatalf("auto-run not disabled: %+v", loaded)
	}
	for i := 1; i <= 3; i++ {
		turns, err := store.IncrementTaskAutoTurns(ctx, task.ID)
		if err != nil || turns != i {
			t.Fatalf("increment %d: turns=%d err=%v", i, turns, err)
		}
	}
	if err := store.ResetTaskAutoTurns(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	loaded, _ = store.GetTask(ctx, task.ID)
	if loaded.AutoTurns != 0 {
		t.Fatalf("auto-turns not reset: %+v", loaded)
	}
	// list path must scan the new columns too
	tasks, err := store.ListTasks(ctx, TaskFilter{})
	if err != nil || len(tasks) != 1 || tasks[0].AutoTurns != 0 {
		t.Fatalf("list scan wrong: %+v %v", tasks, err)
	}
}
