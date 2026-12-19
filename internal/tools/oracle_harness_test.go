package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// oracleHarness wires a real platform store + a real egress scope gateway whose
// DialScoped is installed as the process-wide scoped egress hook (the same hook
// the CLI app installs). run_oracle therefore dials only through the gateway;
// h.dials counts gateway dials so tests can prove the gateway was used and that
// refused probes never reached the network.
type oracleHarness struct {
	t       *testing.T
	ctx     context.Context
	store   *platform.Store
	service *platform.Service
	task    platform.Task
	gw      *egress.Gateway
	dials   *atomic.Int32
	set     *platformToolset
	wb      map[string]types.Tool
	session string
}

func newOracleHarness(t *testing.T, goal string, include ...string) *oracleHarness {
	t.Helper()
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc := platform.NewService(store)
	h := &oracleHarness{
		t: t, ctx: ctx, store: store, service: svc,
		dials: &atomic.Int32{}, session: "sess_oracle_" + platform.NewID("s"),
	}
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal: goal, ScopePolicy: &platform.ScopePolicy{Include: include},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("create task: %v", err)
	}
	h.task = task
	if err := store.SetTaskSession(ctx, task.ID, h.session); err != nil {
		_ = store.Close()
		t.Fatalf("set task session: %v", err)
	}

	gw, err := egress.New(ctx, egress.Config{
		TrafficStore: store,
		WAFCoolDown:  150 * time.Millisecond,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			fresh, gerr := store.GetTask(ctx, task.ID)
			if gerr != nil {
				return "", platform.ScopePolicy{}, false, gerr
			}
			return fresh.ID, fresh.ScopePolicy, true, nil
		},
		RoEResolver: func(context.Context) (string, *platform.RoEVersion, bool, error) {
			rv, rerr := store.GetActiveRoE(ctx, task.ID)
			if rerr != nil {
				return task.ID, nil, false, nil
			}
			enforce := len(rv.RoE.Targets.Include) > 0 || len(rv.RoE.TimeWindows) > 0 ||
				len(rv.RoE.Targets.ForbiddenSystems) > 0 || rv.RoE.Authorization.KillSwitch ||
				strings.TrimSpace(rv.RoE.Authorization.ExpiresAt) != ""
			return task.ID, &rv, enforce, nil
		},
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("start egress gateway: %v", err)
	}
	h.gw = gw

	// Install the same process-wide hooks the CLI host installs in app.go.
	dialHook := func(dialCtx context.Context, targetForScope, addr string) (net.Conn, error) {
		h.dials.Add(1)
		conn, _, derr := gw.DialScoped(dialCtx, targetForScope, addr)
		return conn, derr
	}
	SetScopedDialHook(dialHook)
	SetEgressTransportHook(gw.HasPinnedUpstreamOrLock, dialHook)
	t.Cleanup(func() {
		SetScopedDialHook(nil)
		SetEgressTransportHook(nil, nil)
		_ = gw.Close()
		_ = store.Close()
	})

	h.set = &platformToolset{service: svc, sessionID: h.session, boundTaskID: task.ID}
	h.wb = map[string]types.Tool{}
	for _, tool := range NewWorkbenchTools(h.set, nil) {
		h.wb[tool.Name()] = tool
	}
	if h.wb[toolRunOracle] == nil {
		t.Fatalf("run_oracle tool is not registered by NewWorkbenchTools (got %v)", sortedToolNames(h.wb))
	}
	return h
}

func sortedToolNames(m map[string]types.Tool) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	return out
}

func (h *oracleHarness) registerBearer(role, token string) {
	h.t.Helper()
	if _, err := h.store.UpsertIdentity(h.ctx, platform.Identity{
		TaskID: h.task.ID, RoleName: role, Kind: "bearer",
		Headers: map[string]string{"Authorization": "Bearer " + token},
	}); err != nil {
		h.t.Fatalf("upsert identity %s: %v", role, err)
	}
}

// reportCandidate creates a candidate finding through the real report_finding
// tool (no evidence, inline text only -> candidate).
func (h *oracleHarness) reportCandidate(title, target, url, category string) platform.Finding {
	h.t.Helper()
	tool := findPlatformTool(h.t, h.service, h.session, toolReportFinding)
	_, _ = callReportFinding(h.t, tool, map[string]any{
		"title": title, "severity": "high", "target": target, "url": url,
		"category": category, "description": "candidate awaiting deterministic oracle verification",
	})
	findings, err := h.store.ListFindings(h.ctx, platform.FindingFilter{TaskID: h.task.ID, Limit: 100})
	if err != nil {
		h.t.Fatalf("list findings: %v", err)
	}
	for _, f := range findings {
		if f.Title == title {
			return f
		}
	}
	h.t.Fatalf("finding %q was not recorded", title)
	return platform.Finding{}
}

func (h *oracleHarness) callOracle(args map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		h.t.Fatalf("marshal oracle args: %v", err)
	}
	res, err := h.wb[toolRunOracle].Call(h.ctx, raw, &types.ToolContext{ToolUseId: "tu_oracle"}, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	out := fmt.Sprint(res.Output)
	var payload map[string]any
	if jerr := json.Unmarshal([]byte(out), &payload); jerr != nil {
		h.t.Fatalf("run_oracle output is not JSON: %v\n%s", jerr, out)
	}
	return payload, nil
}

func (h *oracleHarness) mustOracle(args map[string]any) map[string]any {
	h.t.Helper()
	out, err := h.callOracle(args)
	if err != nil {
		h.t.Fatalf("run_oracle failed: %v", err)
	}
	return out
}

func (h *oracleHarness) finding(id string) platform.Finding {
	h.t.Helper()
	f, err := h.store.GetFinding(h.ctx, id)
	if err != nil {
		h.t.Fatalf("get finding %s: %v", id, err)
	}
	return f
}

func (h *oracleHarness) truthFinding(id string) platform.FindingVerification {
	h.t.Helper()
	f := h.finding(id)
	truth, err := h.store.EvaluateFindingVerification(h.ctx, f)
	if err != nil {
		h.t.Fatalf("evaluate finding verification: %v", err)
	}
	return truth
}

func (h *oracleHarness) evidenceForTask() []platform.Evidence {
	h.t.Helper()
	ev, err := h.store.ListEvidence(h.ctx, h.task.ID, "", 200)
	if err != nil {
		h.t.Fatalf("list evidence: %v", err)
	}
	return ev
}

func (h *oracleHarness) trafficForTask() []platform.Traffic {
	h.t.Helper()
	tr, err := h.store.ListTrafficAll(h.ctx, h.task.ID, 1000)
	if err != nil {
		h.t.Fatalf("list traffic: %v", err)
	}
	return tr
}

func (h *oracleHarness) linksToFinding(findingID string) []platform.EvidenceLink {
	h.t.Helper()
	links, err := h.store.ListEvidenceLinksForTarget(h.ctx, "finding", findingID)
	if err != nil {
		h.t.Fatalf("list evidence links: %v", err)
	}
	return links
}

func (h *oracleHarness) verifications() []platform.EvidenceVerification {
	h.t.Helper()
	rows, err := h.store.ListEvidenceVerifications(h.ctx, h.task.ID)
	if err != nil {
		h.t.Fatalf("list evidence verifications: %v", err)
	}
	return rows
}

// assertionItem returns the {id,pass,detail} map of an assertion from tool output.
func assertionItem(t *testing.T, out map[string]any, id string) map[string]any {
	t.Helper()
	items, ok := out["assertions"].([]any)
	if !ok {
		t.Fatalf("output has no assertions array: %v", out["assertions"])
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fmt.Sprint(m["id"]) == id {
			return m
		}
	}
	t.Fatalf("assertion %q not found in output", id)
	return nil
}

// assertionPass returns the pass state of an assertion id from a tool output.
func assertionPass(t *testing.T, out map[string]any, id string) bool {
	t.Helper()
	pass, _ := assertionItem(t, out, id)["pass"].(bool)
	return pass
}

func assertionDetail(t *testing.T, out map[string]any, id string) string {
	t.Helper()
	return fmt.Sprint(assertionItem(t, out, id)["detail"])
}

func oracleOutString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	return fmt.Sprint(m[key])
}

func oracleOutInt(m map[string]any, key string) int {
	v, ok := m[key].(float64)
	if !ok {
		return 0
	}
	return int(v)
}

func (h *oracleHarness) findingOutput(out map[string]any) map[string]any {
	h.t.Helper()
	f, ok := out["finding"].(map[string]any)
	if !ok {
		h.t.Fatalf("output missing finding summary: %v", out["finding"])
	}
	return f
}
