package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

func TestDaemonExplorationProjectionEndpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	store, err := platform.Open(filepath.Join(tmp, "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: tmp, Platform: svc})

	const token = "ap_exploration_test_secret_token_123456"
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  token,
		Platform:   svc,
		Scheduler:  sched,
	})
	if err != nil {
		t.Fatalf("new daemon server: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Seed one fully linked task: goal, two hypotheses (parent/child with a
	// dependency), one confirmed finding, two evidence items and one asset.
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Daemon exploration API test",
		Goal:  "Assess exploration.acme.test order access",
		Scope: []string{"exploration.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	ev1, err := store.AddEvidence(ctx, platform.Evidence{
		ID:                 "exploration_evd_1",
		TaskID:             task.ID,
		Kind:               platform.EvidenceHTTP,
		Title:              "Order 1001 readable cross-tenant",
		Host:               "exploration.acme.test",
		VerificationStatus: platform.VerificationVerified,
		Content:            "GET /v1/orders/1001 -> 200",
	})
	if err != nil {
		t.Fatalf("AddEvidence ev1: %v", err)
	}

	asset, err := store.UpsertAsset(ctx, platform.Asset{
		TaskID:           task.ID,
		Type:             platform.AssetURL,
		Value:            "https://exploration.acme.test/v1/orders/1001",
		URL:              "https://exploration.acme.test/v1/orders/1001",
		RootDomain:       "exploration.acme.test",
		SourceEvidenceID: ev1.ID,
	})
	if err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}

	finding, err := store.CreateFinding(ctx, platform.Finding{
		ID:          "exploration_fnd_1",
		TaskID:      task.ID,
		AssetID:     asset.ID,
		Title:       "IDOR on order endpoint",
		Severity:    platform.SeverityHigh,
		Status:      platform.FindingConfirmed,
		EvidenceIDs: []string{ev1.ID},
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	ev2, err := store.AddEvidence(ctx, platform.Evidence{
		ID:                 "exploration_evd_2",
		TaskID:             task.ID,
		Kind:               platform.EvidenceNote,
		Title:              "Follow-up note on order endpoint",
		Host:               "exploration.acme.test",
		FindingID:          finding.ID,
		VerificationStatus: "unverified",
		Content:            "operator note",
	})
	if err != nil {
		t.Fatalf("AddEvidence ev2: %v", err)
	}

	parent, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		ID:            "exploration_hyp_parent",
		TaskID:        task.ID,
		Title:         "Test order endpoint authorization",
		TargetAssetID: asset.ID,
		FindingID:     finding.ID,
		Priority:      80,
	})
	if err != nil {
		t.Fatalf("CreateHypothesis parent: %v", err)
	}
	child, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		ID:            "exploration_hyp_child",
		TaskID:        task.ID,
		ParentID:      parent.ID,
		DependsOn:     []string{parent.ID},
		Title:         "Confirm cross-tenant read with second account",
		TargetAssetID: asset.ID,
		Priority:      60,
	})
	if err != nil {
		t.Fatalf("CreateHypothesis child: %v", err)
	}
	if err := store.LinkEvidence(ctx, platform.EvidenceLink{
		EvidenceID: ev1.ID, TargetKind: "finding", TargetID: finding.ID, Relation: platform.EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("LinkEvidence finding: %v", err)
	}
	if err := store.LinkEvidence(ctx, platform.EvidenceLink{
		EvidenceID: ev1.ID, TargetKind: "hypothesis", TargetID: parent.ID, Relation: platform.EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("LinkEvidence hypothesis: %v", err)
	}

	base := srv.URL()
	client := &http.Client{}

	do := func(method, path string, auth bool, body string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, rerr := http.NewRequest(method, base+path, rdr)
		if rerr != nil {
			t.Fatalf("new request %s %s: %v", method, path, rerr)
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := client.Do(req)
		if derr != nil {
			t.Fatalf("%s %s: %v", method, path, derr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	queryPath := "/api/v1/exploration?task_id=" + task.IssueKey
	subPath := "/api/v1/tasks/" + task.IssueKey + "/exploration"

	// Unauthenticated reads follow withAuth and return 401 on both routes.
	for _, p := range []string{queryPath, subPath, "/api/v1/exploration"} {
		resp, _ := do(http.MethodGet, p, false, "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s status = %d, want 401", p, resp.StatusCode)
		}
	}

	// Both routes return the same projection for the issue key, and the query
	// route also accepts the canonical tsk_* id.
	var firstBody []byte
	for i, p := range []string{queryPath, subPath, "/api/v1/exploration?task_id=" + task.ID} {
		resp, body := do(http.MethodGet, p, true, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d body = %s", p, resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s Content-Type = %q, want application/json", p, ct)
		}
		if i == 0 {
			firstBody = body
		} else if !bytes.Equal(firstBody, body) {
			t.Fatalf("GET %s body differs from first route:\nfirst: %s\ngot:   %s", p, string(firstBody), string(body))
		}

		var proj platform.ExplorationProjection
		if err := json.Unmarshal(body, &proj); err != nil {
			t.Fatalf("decode ExplorationProjection from %s: %v", p, err)
		}
		if proj.SchemaVersion != platform.ExplorationProjectionSchemaVersion {
			t.Fatalf("schemaVersion = %q, want %q", proj.SchemaVersion, platform.ExplorationProjectionSchemaVersion)
		}
		if proj.TaskID != task.ID || proj.IssueKey != task.IssueKey {
			t.Fatalf("unexpected task header from %s: taskId=%q issueKey=%q", p, proj.TaskID, proj.IssueKey)
		}

		nodes := make(map[string]platform.ExplorationNode, len(proj.Nodes))
		for _, n := range proj.Nodes {
			nodes[n.ID] = n
		}
		wantNodes := []string{
			"goal:" + task.ID,
			"intent:" + parent.ID,
			"intent:" + child.ID,
			"fact:" + ev1.ID,
			"fact:" + ev2.ID,
			"finding:" + finding.ID,
		}
		for _, id := range wantNodes {
			if _, ok := nodes[id]; !ok {
				t.Fatalf("missing node %q from %s; nodes=%v", id, p, proj.Nodes)
			}
		}
		if got := nodes["goal:"+task.ID]; got.Kind != platform.NodeGoal || got.Title != task.Goal {
			t.Fatalf("unexpected goal node from %s: %+v", p, got)
		}
		if got := nodes["intent:"+parent.ID]; got.Kind != platform.NodeIntent || got.Title != parent.Title {
			t.Fatalf("unexpected parent intent node from %s: %+v", p, got)
		}
		if got := nodes["finding:"+finding.ID]; got.Kind != platform.NodeFinding || got.Status != platform.FindingConfirmed {
			t.Fatalf("unexpected finding node from %s: %+v", p, got)
		}
		if got := nodes["fact:"+ev1.ID]; got.Kind != platform.NodeFact || got.Status != platform.VerificationVerified {
			t.Fatalf("unexpected verified fact node from %s: %+v", p, got)
		}

		edges := make(map[string]bool, len(proj.Edges))
		for _, e := range proj.Edges {
			edges[e.Src+" -["+e.Relation+"]-> "+e.Dst] = true
		}
		wantEdges := []string{
			"goal:" + task.ID + " -[spawns]-> intent:" + parent.ID,
			"intent:" + parent.ID + " -[spawns]-> intent:" + child.ID,
			"intent:" + child.ID + " -[derived_from]-> intent:" + parent.ID,
			"intent:" + parent.ID + " -[yields]-> finding:" + finding.ID,
			"goal:" + task.ID + " -[yields]-> finding:" + finding.ID,
			"intent:" + parent.ID + " -[yields]-> fact:" + ev1.ID,
			"fact:" + ev1.ID + " -[proves]-> finding:" + finding.ID,
			"fact:" + ev2.ID + " -[proves]-> finding:" + finding.ID,
		}
		for _, key := range wantEdges {
			if !edges[key] {
				t.Fatalf("missing edge %q from %s; edges=%v", key, p, proj.Edges)
			}
		}

		anchors := make(map[string]bool, len(proj.Anchors))
		for _, a := range proj.Anchors {
			anchors[a.NodeID+"|"+a.AssetID+"|"+a.AssetType] = true
		}
		for _, nodeID := range []string{"intent:" + parent.ID, "intent:" + child.ID, "fact:" + ev1.ID, "fact:" + ev2.ID, "finding:" + finding.ID} {
			key := nodeID + "|" + asset.ID + "|" + asset.Type
			if !anchors[key] {
				t.Fatalf("missing anchor %q from %s; anchors=%v", key, p, proj.Anchors)
			}
		}
	}

	// Unknown task references return 404 on both routes.
	for _, p := range []string{
		"/api/v1/exploration?task_id=tsk_missing",
		"/api/v1/exploration?task_id=PWN-99999",
		"/api/v1/tasks/tsk_missing/exploration",
		"/api/v1/tasks/PWN-99999/exploration",
	} {
		resp, body := do(http.MethodGet, p, true, "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d body = %s, want 404", p, resp.StatusCode, string(body))
		}
	}

	// The API is read-only: non-GET requests return 405 on both routes.
	for _, p := range []string{queryPath, subPath, "/api/v1/exploration"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			resp, body := do(method, p, true, `{}`)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status = %d body = %s, want 405", method, p, resp.StatusCode, string(body))
			}
		}
	}
}
