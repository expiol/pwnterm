package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolProposeRoE      = "propose_roe"
	toolManageCriteria  = "manage_criteria"
	toolRecordEvidence  = "record_evidence"
	toolSyncRecon       = "sync_recon"
	toolRecordGraphEdge = "record_graph_edge"
	toolAttackPaths     = "attack_paths"
	toolMemoryNote      = "memory_note"
)

// NewWorldV2Tools builds the 2.0 world-model tool surface: RoE proposals,
// objective/criteria management with hard evidence gates, evidence registration,
// recon JSON/XML ingestion, directed attack paths and durable memory notes.
func NewWorldV2Tools(store *platform.Store, activeTaskID func() string, confirmRoE func(ctx context.Context, draft platform.RoEVersion) (bool, error)) []types.Tool {
	return NewWorldV2ToolsWithProvenance(store, activeTaskID, confirmRoE, "", "")
}

func NewWorldV2ToolsWithProvenance(store *platform.Store, activeTaskID func() string, confirmRoE func(ctx context.Context, draft platform.RoEVersion) (bool, error), pinnedNode, pinnedVia string) []types.Tool {
	if store == nil {
		return nil
	}
	return []types.Tool{
		&proposeRoETool{
			BaseTool: newPlatformBase(toolProposeRoE,
				"Propose a structured Rules of Engagement (RoE) draft for the current task. The draft never activates without explicit operator approval.", proposeRoESchema()),
			store: store, activeTaskID: activeTaskID, confirmRoE: confirmRoE,
		},
		&manageCriteriaTool{
			BaseTool: newPlatformBase(toolManageCriteria,
				"Manage the engagement Objective and verifiable Criteria: set_objective (optionally with initial criteria), upsert_criterion (status/evidence_ids/artifact_ids/confidence/blocker), or list the achievement matrix and GoalGate gap.", manageCriteriaSchema()),
			store: store, activeTaskID: activeTaskID,
		},
		&recordEvidenceTool{
			BaseTool: newPlatformBase(toolRecordEvidence,
				"Record an evidence item from a key text slice, an HTTP traffic_id, or a cold artifact_id. Returns evidence_id and SHA-256. Pure text content is model-authored and recorded with agent/untrusted trust; it can never promote a finding by itself. Only real traffic_id/artifact_id captures are trustworthy target evidence, and still need a deterministic_rule oracle or operator verification before a finding is verified.", recordEvidenceSchema()),
			store: store, activeTaskID: activeTaskID, pinnedNode: pinnedNode, pinnedVia: pinnedVia,
		},
		&syncReconTool{
			BaseTool: newPlatformBase(toolSyncRecon,
				"Ingest structured recon output (httpx_json, nuclei_jsonl, naabu_json, subfinder_json, nmap_xml, openapi_json, graphql_introspection, grpc_proto) into the world model idempotently while storing the raw output as a CAS artifact. openapi_json, graphql_introspection, and grpc_proto seed documented endpoint assets for endpoint×role coverage without recording any traffic.", syncReconSchema()),
			store: store, activeTaskID: activeTaskID,
		},
		&recordGraphEdgeTool{
			BaseTool: newPlatformBase(toolRecordGraphEdge,
				"Record a typed, evidence-backed directed edge in the attack path graph (reaches/owns/has_credential/trusts/exploits/requires/accessed).", recordGraphEdgeSchema()),
			store: store, activeTaskID: activeTaskID,
		},
		&attackPathsTool{
			BaseTool: newReadOnlyPlatformBase(toolAttackPaths,
				"Query directed attack paths between entry and target nodes, including per-hop evidence and unverified gaps.", attackPathsSchema()),
			store: store, activeTaskID: activeTaskID,
		},
		&memoryNoteTool{
			BaseTool: newPlatformBase(toolMemoryNote,
				"Save or list durable cross-day memory notes (fact/decision/dead_end/constraint) and track post-engagement target cleanup footprints (record_cleanup/list_cleanup/update_cleanup -> /cleanup & cleanup_manifest.json). Memory notes are hints, never verification evidence.", memoryNoteSchema()),
			store: store, activeTaskID: activeTaskID,
		},
	}
}

func worldV2TaskID(activeTaskID func() string) (string, error) {
	if activeTaskID == nil {
		return "", fmt.Errorf("world-model tools require an active task context")
	}
	taskID := strings.TrimSpace(activeTaskID())
	if taskID == "" {
		return "", fmt.Errorf("world-model tools require an active task context")
	}
	return taskID, nil
}

func uniqueStrings(base []string, extra ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(base)+len(extra))
	for _, item := range base {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	for _, item := range extra {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// ---------------------------------------------------------------------------
// Schemas

func proposeRoESchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"include":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"exclude":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"ports":             map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"allow_private_ips": map[string]any{"type": "boolean"},
			"forbidden_systems": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"time_windows":      map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"allow_techniques":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"deny_techniques":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"expires_at":        map[string]any{"type": "string", "description": "RFC3339 authorization expiry"},
			"authorized_by":     map[string]any{"type": "string"},
			"max_rps":           map[string]any{"type": "number"},
			"waf_error_ratio":   map[string]any{"type": "number"},
		},
	}
}

func criterionInputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"criterion_id":            map[string]any{"type": "string"},
			"id":                      map[string]any{"type": "string"},
			"statement":               map[string]any{"type": "string"},
			"check_mode":              map[string]any{"type": "string", "enum": []string{"evidence", "regex", "command", "verifier"}},
			"required":                map[string]any{"type": "boolean"},
			"required_evidence_kinds": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"status":                  map[string]any{"type": "string", "enum": []string{"unmet", "partial", "verified", "falsified"}, "description": "status=verified requires at least one evidence_ids item already verified by a deterministic_rule oracle or operator; model-authored text evidence cannot self-verify and the call is rejected with ErrCriterionUnverified"},
			"confidence":              map[string]any{"type": "number"},
			"blocker":                 map[string]any{"type": "string"},
			"evidence_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "evidence ids (evd_/trf_/art_); for status=verified at least one must carry trusted deterministic_rule/operator verification"},
			"artifact_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	}
}

func manageCriteriaSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action":            map[string]any{"type": "string", "enum": []string{"set_objective", "upsert_criterion", "list"}},
			"statement":         map[string]any{"type": "string", "description": "objective or criterion statement"},
			"objective":         map[string]any{"type": "string"},
			"authorization_ref": map[string]any{"type": "string"},
			"criteria": map[string]any{
				"type":  "array",
				"items": criterionInputSchema(),
			},
			"criterion_id":            map[string]any{"type": "string"},
			"id":                      map[string]any{"type": "string"},
			"check_mode":              map[string]any{"type": "string", "enum": []string{"evidence", "regex", "command", "verifier"}},
			"required":                map[string]any{"type": "boolean"},
			"required_evidence_kinds": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"status":                  map[string]any{"type": "string", "enum": []string{"unmet", "partial", "verified", "falsified"}},
			"confidence":              map[string]any{"type": "number"},
			"blocker":                 map[string]any{"type": "string"},
			"evidence_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"artifact_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
		"required": []string{"action"},
	}
}

func recordEvidenceSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":         map[string]any{"type": "string"},
			"kind":          map[string]any{"type": "string", "enum": []string{"command", "http", "file", "screenshot", "note"}},
			"host":          map[string]any{"type": "string"},
			"source_tool":   map[string]any{"type": "string"},
			"content":       map[string]any{"type": "string", "description": "explicit text slice to register"},
			"text":          map[string]any{"type": "string", "description": "alias for content"},
			"traffic_id":    map[string]any{"type": "string", "description": "recorded HTTP traffic id to snapshot as evidence"},
			"artifact_id":   map[string]any{"type": "string", "description": "cold artifact id to bind as evidence"},
			"session_id":    map[string]any{"type": "string"},
			"finding_id":    map[string]any{"type": "string"},
			"hypothesis_id": map[string]any{"type": "string"},
			"category": map[string]any{
				"type": "string",
				"enum": []string{"finding_proof", "control_verified", "surface_proof"},
			},
			"claim":     map[string]any{"type": "string"},
			"repro_cmd": map[string]any{"type": "string"},
			"highlight": map[string]any{"type": "string"},
			"command":   map[string]any{"type": "string"},
			"node":      map[string]any{"type": "string", "description": "optional fleet node provenance"},
			"via":       map[string]any{"type": "string", "description": "optional relay node provenance"},
		},
	}
}

func syncReconSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"format":      map[string]any{"type": "string", "enum": []string{"auto", "httpx_json", "nuclei_jsonl", "naabu_json", "subfinder_json", "nmap_xml", "openapi_json", "graphql_introspection", "grpc_proto"}},
			"content":     map[string]any{"type": "string", "description": "raw scanner output text (or OpenAPI JSON / GraphQL introspection JSON / .proto schema text)"},
			"artifact_id": map[string]any{"type": "string", "description": "existing CAS artifact containing scanner output"},
			"file_path":   map[string]any{"type": "string", "description": "local file containing scanner output"},
			"endpoint_url": map[string]any{
				"type":        "string",
				"description": "Optional base endpoint URL (e.g. https://api.example.com/graphql or https://rpc.example.com) for graphql_introspection or grpc_proto.",
			},
			"openapi_json": map[string]any{
				"type": "string",
				"description": "OpenAPI 3.x / Swagger 2.0 JSON document to import as endpoint assets. Accepts inline JSON text, a local file path, or an http(s) URL inside the task's authorized scope. " +
					"Seeds one endpoint asset per documented operation, canonically valued 'METHOD /path/template' (with openapi/method:/security: tags), and never records traffic or marks endpoints tested. " +
					"format is implied as openapi_json; do not combine with content/artifact_id/file_path.",
			},
		},
	}
}

func recordGraphEdgeSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"src":         map[string]any{"type": "string"},
			"dst":         map[string]any{"type": "string"},
			"rel":         map[string]any{"type": "string", "enum": []string{"reaches", "owns", "has_credential", "trusts", "exploits", "requires", "accessed", "spawns", "derived_from", "yields", "proves"}},
			"evidence_id": map[string]any{"type": "string"},
			"attempt_id":  map[string]any{"type": "string"},
			"confidence":  map[string]any{"type": "number"},
			"verified":    map[string]any{"type": "boolean"},
		},
		"required": []string{"src", "dst", "rel"},
	}
}

func attackPathsSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"start_node":  map[string]any{"type": "string"},
			"target_node": map[string]any{"type": "string"},
			"max_depth":   map[string]any{"type": "integer", "description": "default 6, max 12"},
			"max_paths":   map[string]any{"type": "integer", "description": "default 15, max 50"},
		},
	}
}

func memoryNoteSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action":       map[string]any{"type": "string", "enum": []string{"save", "list", "record_cleanup", "list_cleanup", "update_cleanup"}},
			"kind":         map[string]any{"type": "string", "enum": []string{"fact", "decision", "dead_end", "constraint"}},
			"text":         map[string]any{"type": "string"},
			"refs":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"importance":   map[string]any{"type": "integer", "description": "1..10 (default 1)"},
			"ttl_hours":    map[string]any{"type": "number", "description": "optional expiry in hours"},
			"limit":        map[string]any{"type": "integer", "description": "list limit (default 20)"},
			"cleanup_id":   map[string]any{"type": "string", "description": "cleanup item ID (cln_...) for update_cleanup"},
			"cleanup_kind": map[string]any{"type": "string", "enum": []string{"account", "file", "process", "session", "listener", "config_change", "record"}, "description": "footprint kind for record_cleanup/update_cleanup"},
			"target":       map[string]any{"type": "string", "description": "target artifact requiring cleanup (e.g. registered email/UID, uploaded file URL/path, created test object ID)"},
			"detail":       map[string]any{"type": "string", "description": "concise cleanup context (role alias, endpoint, purpose; redact raw secrets)"},
			"cleanup_cmd":  map[string]any{"type": "string", "description": "optional cleanup instruction or API/CLI command for operator/client teardown"},
			"status":       map[string]any{"type": "string", "enum": []string{"open", "approved", "cleaned", "failed", "skipped", "all"}, "description": "cleanup status for update_cleanup or filter for list_cleanup"},
			"evidence_id":  map[string]any{"type": "string", "description": "optional trf_.../evd_... reference"},
		},
		"required": []string{"action"},
	}
}

// ---------------------------------------------------------------------------
// propose_roe

type proposeRoETool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
	confirmRoE   func(ctx context.Context, draft platform.RoEVersion) (bool, error)
}

func (t *proposeRoETool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Include          []string                 `json:"include"`
		Exclude          []string                 `json:"exclude"`
		Ports            []int                    `json:"ports"`
		AllowPrivateIPs  bool                     `json:"allow_private_ips"`
		ForbiddenSystems []string                 `json:"forbidden_systems"`
		TimeWindows      []platform.RoETimeWindow `json:"time_windows"`
		AllowTechniques  []string                 `json:"allow_techniques"`
		DenyTechniques   []string                 `json:"deny_techniques"`
		ExpiresAt        string                   `json:"expires_at"`
		AuthorizedBy     string                   `json:"authorized_by"`
		MaxRPS           float64                  `json:"max_rps"`
		WAFErrorRatio    float64                  `json:"waf_error_ratio"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	task, err := t.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	include := in.Include
	if len(include) == 0 {
		if len(task.Scope) > 0 {
			include = task.Scope
		} else {
			include = task.ScopePolicy.Include
		}
	}
	exclude := in.Exclude
	if len(exclude) == 0 {
		exclude = task.ScopePolicy.Exclude
	}
	roe := platform.DefaultConservativeRoE(task.IssueKey, include, exclude)
	if len(in.Ports) > 0 {
		roe.Targets.Ports = append([]int(nil), in.Ports...)
	} else if len(task.ScopePolicy.AllowedPorts) > 0 {
		roe.Targets.Ports = append([]int(nil), task.ScopePolicy.AllowedPorts...)
	}
	roe.Targets.AllowPrivateIPs = in.AllowPrivateIPs
	if len(in.ForbiddenSystems) > 0 {
		roe.Targets.ForbiddenSystems = append([]string(nil), in.ForbiddenSystems...)
	}
	if len(in.TimeWindows) > 0 {
		roe.TimeWindows = append([]platform.RoETimeWindow(nil), in.TimeWindows...)
	}
	if in.AllowTechniques != nil {
		roe.Techniques.Allow = append([]string(nil), in.AllowTechniques...)
	}
	if in.DenyTechniques != nil {
		roe.Techniques.Deny = append([]string(nil), in.DenyTechniques...)
		if in.AllowTechniques == nil {
			denySet := map[string]bool{}
			for _, tech := range in.DenyTechniques {
				denySet[strings.ToLower(strings.TrimSpace(tech))] = true
			}
			filtered := make([]string, 0, len(roe.Techniques.Allow))
			for _, tech := range roe.Techniques.Allow {
				if !denySet[strings.ToLower(strings.TrimSpace(tech))] {
					filtered = append(filtered, tech)
				}
			}
			roe.Techniques.Allow = filtered
		}
	}
	if strings.TrimSpace(in.ExpiresAt) != "" {
		roe.Authorization.ExpiresAt = strings.TrimSpace(in.ExpiresAt)
	}
	if strings.TrimSpace(in.AuthorizedBy) != "" {
		roe.Authorization.AuthorizedBy = strings.TrimSpace(in.AuthorizedBy)
		roe.Authorization.AuthorizedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if in.MaxRPS > 0 {
		roe.Targets.MaxRPS = in.MaxRPS
	}
	if in.WAFErrorRatio > 0 {
		roe.Targets.WAFErrorRatio = in.WAFErrorRatio
	}

	draft, err := t.store.ProposeRoE(ctx, taskID, roe, "model")
	if err != nil {
		return nil, err
	}
	if t.confirmRoE != nil {
		approved, cerr := t.confirmRoE(ctx, draft)
		if cerr != nil {
			return nil, cerr
		}
		if approved {
			approver := strings.TrimSpace(in.AuthorizedBy)
			if approver == "" {
				approver = "operator"
			}
			active, aerr := t.store.ApproveRoEProposal(ctx, draft.ID, approver)
			if aerr != nil {
				return nil, aerr
			}
			out := fmt.Sprintf("RoE approved and activated: proposal_id=%s id=%s roe_version=%d status=%s active=true hash=%s approved_by=%s",
				draft.ID, active.ID, active.Version, active.Status, active.Hash, active.ApprovedBy)
			return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
		out := fmt.Sprintf("RoE proposal saved as draft_proposal and NOT activated (operator declined): proposal_id=%s id=%s roe_version=%d status=%s active=false hash=%s",
			draft.ID, draft.ID, draft.Version, draft.Status, draft.Hash)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	out := fmt.Sprintf("RoE proposal saved as draft_proposal and NOT activated: proposal_id=%s id=%s roe_version=%d status=%s active=false hash=%s\nUse /roe approve (or operator approval) to ratify it.",
		draft.ID, draft.ID, draft.Version, draft.Status, draft.Hash)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

// ---------------------------------------------------------------------------
// manage_criteria

type manageCriteriaTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
}

func (t *manageCriteriaTool) isListAction(input json.RawMessage) bool {
	var in struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(input, &in)
	return strings.EqualFold(strings.TrimSpace(in.Action), "list")
}

func (t *manageCriteriaTool) IsReadOnly(input json.RawMessage) bool {
	return t.isListAction(input)
}

func (t *manageCriteriaTool) IsConcurrencySafe(input json.RawMessage) bool {
	return t.isListAction(input)
}

type criterionInput struct {
	ID                    string   `json:"id"`
	CriterionID           string   `json:"criterion_id"`
	Statement             string   `json:"statement"`
	CheckMode             string   `json:"check_mode"`
	Required              *bool    `json:"required"`
	RequiredEvidenceKinds []string `json:"required_evidence_kinds"`
	Status                string   `json:"status"`
	Confidence            *float64 `json:"confidence"`
	Blocker               *string  `json:"blocker"`
	EvidenceIDs           []string `json:"evidence_ids"`
	ArtifactIDs           []string `json:"artifact_ids"`
}

func (t *manageCriteriaTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Action           string           `json:"action"`
		Statement        string           `json:"statement"`
		Objective        string           `json:"objective"`
		AuthorizationRef string           `json:"authorization_ref"`
		Criteria         []criterionInput `json:"criteria"`
		criterionInput
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "set_objective":
		statement := strings.TrimSpace(in.Statement)
		if statement == "" {
			statement = strings.TrimSpace(in.Objective)
		}
		if statement == "" {
			return nil, fmt.Errorf("statement is required for set_objective")
		}
		// Preflight every criterion read-only before touching the objective or
		// any criterion row. Objective lives in engagement.json and criteria in
		// SQLite, so the two cannot share a transaction; validating the whole
		// batch up front keeps a rejected request from leaving a half-applied
		// objective/criteria set behind.
		if err := preflightSetObjectiveCriteria(ctx, t.store, taskID, in.Criteria); err != nil {
			return nil, err
		}
		obj := platform.Objective{
			TaskID:           taskID,
			Statement:        statement,
			AuthorizationRef: strings.TrimSpace(in.AuthorizationRef),
		}
		if roe, rerr := t.store.GetActiveRoE(ctx, taskID); rerr == nil {
			obj.RoEVersionID = roe.ID
		}
		saved, err := t.store.UpsertObjective(ctx, obj)
		if err != nil {
			return nil, err
		}
		updated := 0
		for _, ci := range in.Criteria {
			if _, err := upsertCriterionFromInput(ctx, t.store, taskID, ci, "model"); err != nil {
				return nil, err
			}
			updated++
		}
		gate, _ := t.store.EvaluateGoalGate(ctx, taskID)
		out := fmt.Sprintf("Objective saved: objective_id=%s statement=%q criteria_updated=%d goal_allowed=%v recommended_status=%s total_required=%d verified_required=%d",
			saved.ID, saved.Statement, updated, gate.Allowed, gate.RecommendedStatus, gate.TotalRequired, gate.VerifiedRequired)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "upsert_criterion":
		ci := in.criterionInput
		if strings.TrimSpace(ci.Statement) == "" {
			ci.Statement = in.Statement
		}
		saved, err := upsertCriterionFromInput(ctx, t.store, taskID, ci, "model")
		if err != nil {
			return nil, err
		}
		gate, _ := t.store.EvaluateGoalGate(ctx, taskID)
		out := fmt.Sprintf("Criterion saved: criterion_id=%s id=%s status=%s required=%v confidence=%.2f evidence_count=%d blocker=%q goal_allowed=%v recommended_status=%s",
			saved.ID, saved.ID, saved.Status, saved.Required, saved.Confidence, len(saved.EvidenceIDs), saved.Blocker,
			gate.Allowed, gate.RecommendedStatus)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "list":
		var b strings.Builder
		if obj, err := t.store.GetObjective(ctx, taskID); err == nil && obj.ID != "" {
			fmt.Fprintf(&b, "Objective: %s (id=%s)\n", obj.Statement, obj.ID)
		} else {
			b.WriteString("Objective: (not set)\n")
		}
		criteria, err := t.store.ListCriteria(ctx, taskID)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "Criteria (%d):\n", len(criteria))
		for _, c := range criteria {
			evidence := strings.Join(c.EvidenceIDs, ",")
			if evidence == "" {
				evidence = "-"
			}
			fmt.Fprintf(&b, "- [%s] required=%v id=%s confidence=%.2f evidence=%s statement=%q",
				c.Status, c.Required, c.ID, c.Confidence, evidence, c.Statement)
			if strings.TrimSpace(c.Blocker) != "" {
				fmt.Fprintf(&b, " blocker=%q", c.Blocker)
			}
			b.WriteString("\n")
		}
		gate, err := t.store.EvaluateGoalGate(ctx, taskID)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "GoalGate: allowed=%v recommended_status=%s total_required=%d verified_required=%d\n",
			gate.Allowed, gate.RecommendedStatus, gate.TotalRequired, gate.VerifiedRequired)
		if len(gate.Remaining) > 0 {
			b.WriteString("Remaining:\n")
			for _, c := range gate.Remaining {
				fmt.Fprintf(&b, "- [%s] id=%s statement=%q", c.Status, c.ID, c.Statement)
				if strings.TrimSpace(c.Blocker) != "" {
					fmt.Fprintf(&b, " blocker=%q", c.Blocker)
				}
				b.WriteString("\n")
			}
		}
		if len(gate.Blockers) > 0 {
			b.WriteString("Blockers:\n")
			for _, blocker := range gate.Blockers {
				fmt.Fprintf(&b, "- %s\n", blocker)
			}
		}
		return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	default:
		return nil, fmt.Errorf("unsupported action %q (want set_objective|upsert_criterion|list)", in.Action)
	}
}

func criterionInputID(in criterionInput) string {
	id := strings.TrimSpace(in.CriterionID)
	if id == "" {
		id = strings.TrimSpace(in.ID)
	}
	return id
}

// criterionArtifactResolver turns artifact ids into evidence ids. The write
// path materializes evidence for new artifacts; the preflight path only reads
// existing evidence so validation stays side-effect free.
type criterionArtifactResolver func(ctx context.Context, store *platform.Store, taskID string, artifactIDs []string) ([]string, error)

func materializeArtifactEvidence(ctx context.Context, store *platform.Store, taskID string, artifactIDs []string) ([]string, error) {
	return ensureEvidenceForArtifacts(ctx, store, taskID, artifactIDs, "", "")
}

func lookupCriterionForInput(ctx context.Context, store *platform.Store, taskID, id string) (platform.Criterion, bool, error) {
	if id == "" {
		return platform.Criterion{}, false, nil
	}
	found, err := store.GetCriterion(ctx, id)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			return platform.Criterion{}, false, nil
		}
		return platform.Criterion{}, false, err
	}
	if found.TaskID != taskID {
		return platform.Criterion{}, false, fmt.Errorf("criterion %s does not belong to the current task", id)
	}
	return found, true, nil
}

// buildCriterionFromInput resolves one criterion input against its current
// state without writing anything. Both the write path and the set_objective
// preflight path use it, so statement/evidence/artifact resolution cannot
// drift between validation and persistence.
func buildCriterionFromInput(ctx context.Context, store *platform.Store, taskID string, in criterionInput, existing platform.Criterion, exists bool, resolveArtifacts criterionArtifactResolver) (platform.Criterion, error) {
	var criterion platform.Criterion
	if exists {
		criterion = existing
	} else {
		criterion = platform.Criterion{ID: criterionInputID(in), TaskID: taskID, Status: platform.CriterionUnmet}
	}
	if strings.TrimSpace(in.Statement) != "" {
		criterion.Statement = strings.TrimSpace(in.Statement)
	}
	if strings.TrimSpace(criterion.Statement) == "" {
		return platform.Criterion{}, fmt.Errorf("criterion statement is required")
	}
	if strings.TrimSpace(in.CheckMode) != "" {
		criterion.CheckMode = strings.ToLower(strings.TrimSpace(in.CheckMode))
	}
	if in.Required != nil {
		criterion.Required = *in.Required
	} else if !exists {
		criterion.Required = true
	}
	if len(in.RequiredEvidenceKinds) > 0 {
		criterion.RequiredEvidenceKinds = append([]string(nil), in.RequiredEvidenceKinds...)
	}
	if strings.TrimSpace(in.Status) != "" {
		criterion.Status = strings.ToLower(strings.TrimSpace(in.Status))
	}
	if in.Confidence != nil {
		criterion.Confidence = *in.Confidence
	}
	if in.Blocker != nil {
		criterion.Blocker = strings.TrimSpace(*in.Blocker)
	}
	evidenceIDs := append([]string(nil), criterion.EvidenceIDs...)
	evidenceIDs = uniqueStrings(evidenceIDs, in.EvidenceIDs...)
	if len(in.ArtifactIDs) > 0 {
		artEvidenceIDs, err := resolveArtifacts(ctx, store, taskID, in.ArtifactIDs)
		if err != nil {
			return platform.Criterion{}, err
		}
		evidenceIDs = uniqueStrings(evidenceIDs, artEvidenceIDs...)
	}
	criterion.EvidenceIDs = evidenceIDs
	criterion.TaskID = taskID
	return criterion, nil
}

func upsertCriterionFromInput(ctx context.Context, store *platform.Store, taskID string, in criterionInput, linkedBy string) (platform.Criterion, error) {
	id := criterionInputID(in)
	existing, exists, err := lookupCriterionForInput(ctx, store, taskID, id)
	if err != nil {
		return platform.Criterion{}, err
	}
	criterion, err := buildCriterionFromInput(ctx, store, taskID, in, existing, exists, materializeArtifactEvidence)
	if err != nil {
		return platform.Criterion{}, err
	}
	return store.UpsertCriterion(ctx, criterion, linkedBy)
}

// resolveArtifactEvidenceReadOnly mirrors ensureEvidenceForArtifacts without
// creating evidence. Artifacts that already have evidence contribute that
// evidence id (and can therefore satisfy a verified criterion only if that
// existing evidence is trusted-verified). Artifacts without evidence yet are
// checked for existence and task ownership; the write path would create
// unverified target-trust evidence for them, which can never satisfy the
// verified-criterion requirement.
func resolveArtifactEvidenceReadOnly(ctx context.Context, store *platform.Store, taskID string, artifactIDs []string) ([]string, error) {
	if len(artifactIDs) == 0 {
		return nil, nil
	}
	existing, _ := store.ListEvidence(ctx, taskID, "", 1000)
	byArtifact := map[string]string{}
	for _, ev := range existing {
		if ev.ArtifactID != "" {
			if _, ok := byArtifact[ev.ArtifactID]; !ok {
				byArtifact[ev.ArtifactID] = ev.ID
			}
		}
	}
	var out []string
	for _, rawID := range artifactIDs {
		artID := strings.TrimSpace(rawID)
		if artID == "" {
			continue
		}
		if evID, ok := byArtifact[artID]; ok {
			out = append(out, evID)
			continue
		}
		art, err := store.GetArtifact(ctx, artID)
		if err != nil {
			return nil, err
		}
		if art.TaskID != taskID {
			return nil, fmt.Errorf("artifact %s does not belong to the current task", art.ID)
		}
	}
	return out, nil
}

func setObjectiveCriterionError(index int, id, statement string, err error) error {
	label := id
	if label == "" {
		label = "(new)"
	}
	return fmt.Errorf("set_objective rejected before writing: criterion[%d] id=%s statement=%q: %w; objective and criteria were not modified", index+1, label, statement, err)
}

// preflightSetObjectiveCriteria performs the read-only validation that
// store.UpsertCriterion applies to each criterion (status validity, trusted
// evidence for status=verified, evidence existence and task ownership) for the
// whole batch. It also simulates earlier inputs in the same batch so duplicate
// criterion ids see the state the write path would produce. Any failure rejects
// the entire set_objective request before the objective or any criterion is
// written.
func preflightSetObjectiveCriteria(ctx context.Context, store *platform.Store, taskID string, inputs []criterionInput) error {
	if len(inputs) == 0 {
		return nil
	}
	verifications, err := store.ListEvidenceVerifications(ctx, taskID)
	if err != nil {
		return err
	}
	// Match the read-time authority ledger: the latest trusted verification row
	// per evidence item decides whether it is verified; untrusted advisory rows
	// never count.
	lastTrusted := map[string]platform.EvidenceVerification{}
	for _, v := range verifications {
		evID := strings.TrimSpace(v.EvidenceID)
		if evID == "" || !platform.TrustedVerificationRow(v) {
			continue
		}
		lastTrusted[evID] = v
	}
	planned := map[string]platform.Criterion{}
	for i, ci := range inputs {
		id := criterionInputID(ci)
		var existing platform.Criterion
		exists := false
		if id != "" {
			if c, ok := planned[id]; ok {
				existing, exists = c, true
			} else {
				existing, exists, err = lookupCriterionForInput(ctx, store, taskID, id)
				if err != nil {
					return setObjectiveCriterionError(i, id, strings.TrimSpace(ci.Statement), err)
				}
			}
		}
		displayStatement := strings.TrimSpace(ci.Statement)
		if displayStatement == "" {
			displayStatement = existing.Statement
		}
		criterion, err := buildCriterionFromInput(ctx, store, taskID, ci, existing, exists, resolveArtifactEvidenceReadOnly)
		if err != nil {
			return setObjectiveCriterionError(i, id, displayStatement, err)
		}
		displayStatement = criterion.Statement
		displayID := criterion.ID
		if displayID == "" {
			displayID = id
		}
		switch criterion.Status {
		case platform.CriterionUnmet, platform.CriterionPartial, platform.CriterionVerified, platform.CriterionFalsified:
		default:
			return setObjectiveCriterionError(i, displayID, displayStatement, fmt.Errorf("invalid criterion status %q", criterion.Status))
		}
		if criterion.Status == platform.CriterionVerified {
			trustedEvidence := false
			for _, evID := range criterion.EvidenceIDs {
				if v, ok := lastTrusted[strings.TrimSpace(evID)]; ok && strings.EqualFold(strings.TrimSpace(v.Result), "verified") {
					trustedEvidence = true
					break
				}
			}
			if !trustedEvidence {
				return setObjectiveCriterionError(i, displayID, displayStatement, fmt.Errorf("%w: criterion %s cannot be marked verified without at least one supporting evidence item verified by deterministic_rule or operator", platform.ErrCriterionUnverified, criterion.ID))
			}
		}
		for _, rawID := range criterion.EvidenceIDs {
			evID := strings.TrimSpace(rawID)
			if evID == "" {
				continue
			}
			ev, err := store.GetEvidence(ctx, evID)
			if err != nil {
				if errors.Is(err, platform.ErrNotFound) {
					return setObjectiveCriterionError(i, displayID, displayStatement, fmt.Errorf("%w: evidence %s does not exist in task %s", platform.ErrCriterionUnverified, evID, taskID))
				}
				return setObjectiveCriterionError(i, displayID, displayStatement, err)
			}
			if ev.TaskID != taskID {
				return setObjectiveCriterionError(i, displayID, displayStatement, fmt.Errorf("%w: evidence %s does not exist in task %s", platform.ErrCriterionUnverified, evID, taskID))
			}
		}
		if id != "" {
			planned[id] = criterion
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// record_evidence

type recordEvidenceTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
	pinnedNode   string
	pinnedVia    string
}

func (t *recordEvidenceTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Title        string `json:"title"`
		Kind         string `json:"kind"`
		Host         string `json:"host"`
		SourceTool   string `json:"source_tool"`
		Content      string `json:"content"`
		Text         string `json:"text"`
		TrafficID    string `json:"traffic_id"`
		ArtifactID   string `json:"artifact_id"`
		SessionID    string `json:"session_id"`
		FindingID    string `json:"finding_id"`
		HypothesisID string `json:"hypothesis_id"`
		Category     string `json:"category"`
		Claim        string `json:"claim"`
		ReproCmd     string `json:"repro_cmd"`
		Highlight    string `json:"highlight"`
		Command      string `json:"command"`
		Node         string `json:"node,omitempty"`
		Via          string `json:"via,omitempty"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	existing, _ := t.store.ListEvidence(ctx, taskID, "", 1000)

	if strings.TrimSpace(in.ArtifactID) != "" {
		art, err := t.store.GetArtifact(ctx, strings.TrimSpace(in.ArtifactID))
		if err != nil {
			return nil, err
		}
		if art.TaskID != taskID {
			return nil, fmt.Errorf("artifact %s does not belong to the current task", art.ID)
		}
		for _, ev := range existing {
			if ev.ArtifactID == art.ID {
				return &types.ToolResult{
					Output:    fmt.Sprintf("Evidence already registered (reused): evidence_id=%s id=%s sha256=%s kind=%s artifact_id=%s", ev.ID, ev.ID, ev.SHA256, ev.Kind, art.ID),
					ToolUseID: toolUseIDFromContext(toolCtx),
				}, nil
			}
		}
		kind := strings.TrimSpace(in.Kind)
		if kind == "" {
			kind = platform.EvidenceFile
		}
		title := strings.TrimSpace(in.Title)
		if title == "" {
			title = fmt.Sprintf("Artifact %s (%s)", art.ID, art.ToolName)
		}
		sourceTool := strings.TrimSpace(in.SourceTool)
		if sourceTool == "" {
			sourceTool = art.ToolName
		}
		rtNode, rtVia := canonicalProvenance(ctx, t.store, in.Node, in.Via, firstNonEmptyString(art.RuntimeID, t.pinnedNode), firstNonEmptyString(art.ViaRuntimeID, t.pinnedVia))
		ev, err := t.store.AddEvidence(ctx, platform.Evidence{
			TaskID:       taskID,
			ArtifactID:   art.ID,
			BlobRef:      art.SHA256,
			Kind:         kind,
			Title:        title,
			SHA256:       art.SHA256,
			Size:         art.ByteSize,
			SourceTool:   sourceTool,
			Host:         strings.TrimSpace(in.Host),
			SessionID:    strings.TrimSpace(in.SessionID),
			FindingID:    strings.TrimSpace(in.FindingID),
			Trust:        platform.TrustTarget,
			RuntimeID:    rtNode,
			ViaRuntimeID: rtVia,
		})
		if err != nil {
			return nil, err
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Evidence recorded: evidence_id=%s id=%s sha256=%s kind=%s artifact_id=%s", ev.ID, ev.ID, ev.SHA256, ev.Kind, art.ID),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	var content string
	var evCategory, evClaim, evRepro string
	var evMeta *platform.EvidenceMeta
	kind := strings.TrimSpace(in.Kind)
	title := strings.TrimSpace(in.Title)
	host := strings.TrimSpace(in.Host)
	sourceTool := strings.TrimSpace(in.SourceTool)
	if strings.TrimSpace(in.TrafficID) != "" {
		tr, err := t.store.GetTraffic(ctx, strings.TrimSpace(in.TrafficID))
		if err != nil {
			return nil, err
		}
		if tr.TaskID != taskID {
			return nil, fmt.Errorf("traffic %s does not belong to the current task", tr.ID)
		}
		cat := platform.NormalizeEvidenceCategory(in.Category)
		if cat == "" {
			cat = platform.EvidenceCategorySurfaceProof
		}
		built := platform.BuildTrafficEvidence(tr, cat, in.Title, in.Claim, in.Highlight)
		if strings.TrimSpace(in.ReproCmd) != "" {
			built.ReproCmd = strings.TrimSpace(in.ReproCmd)
		}
		content = built.Content
		evCategory = built.Category
		evClaim = built.Claim
		evRepro = built.ReproCmd
		evMeta = built.Meta
		if kind == "" {
			kind = built.Kind
		}
		if title == "" {
			title = built.Title
		}
		if host == "" {
			host = built.Host
		}
		if sourceTool == "" {
			sourceTool = built.SourceTool
		}
	} else {
		content = in.Content
		if content == "" {
			content = in.Text
		}
		if content == "" {
			return nil, fmt.Errorf("content, text, traffic_id, or artifact_id is required")
		}
		if kind == "" {
			kind = platform.EvidenceNote
		}
		if title == "" {
			title = singleLinePreview(content, 80)
			if title == "" {
				title = "Evidence " + time.Now().UTC().Format(time.RFC3339)
			}
		}
	}
	if sourceTool == "" {
		sourceTool = "agent"
	}
	if evCategory == "" {
		evCategory = platform.NormalizeEvidenceCategory(in.Category)
	}
	if evClaim == "" {
		evClaim = strings.TrimSpace(in.Claim)
	}
	if evRepro == "" {
		evRepro = strings.TrimSpace(in.ReproCmd)
	}
	if evMeta == nil && (kind == platform.EvidenceCommand || strings.TrimSpace(in.Command) != "") {
		cmd := strings.TrimSpace(in.Command)
		if cmd == "" {
			cmd = title
		}
		evMeta = &platform.EvidenceMeta{Command: &platform.EvidenceCommandMeta{Command: cmd, Output: content, Highlight: strings.TrimSpace(in.Highlight)}}
	}
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	for _, ev := range existing {
		if strings.EqualFold(ev.SHA256, sha) {
			return &types.ToolResult{
				Output:    fmt.Sprintf("Evidence already registered (reused): evidence_id=%s id=%s sha256=%s kind=%s", ev.ID, ev.ID, ev.SHA256, ev.Kind),
				ToolUseID: toolUseIDFromContext(toolCtx),
			}, nil
		}
	}
	rtNode, rtVia := canonicalProvenance(ctx, t.store, in.Node, in.Via, t.pinnedNode, t.pinnedVia)
	if strings.TrimSpace(in.TrafficID) != "" {
		if tr, terr := t.store.GetTraffic(ctx, strings.TrimSpace(in.TrafficID)); terr == nil {
			if rtNode == "" {
				rtNode = tr.RuntimeID
			}
			if rtVia == "" {
				rtVia = tr.ViaRuntimeID
			}
		}
	}
	// Trust classification: only a real captured traffic snapshot is
	// TrustTarget. Pure model-authored text (content/text/command) is
	// TrustAgent and can never be authoritative verification evidence.
	trust := platform.TrustAgent
	if strings.TrimSpace(in.TrafficID) != "" {
		trust = platform.TrustTarget
	}
	ev, err := t.store.AddEvidence(ctx, platform.Evidence{
		TaskID:       taskID,
		Kind:         kind,
		Category:     evCategory,
		Title:        title,
		Claim:        evClaim,
		ReproCmd:     evRepro,
		Content:      content,
		Meta:         evMeta,
		SourceTool:   sourceTool,
		Host:         host,
		SessionID:    strings.TrimSpace(in.SessionID),
		RuntimeID:    rtNode,
		ViaRuntimeID: rtVia,
		FindingID:    strings.TrimSpace(in.FindingID),
		Trust:        trust,
	})
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.FindingID) != "" {
		_ = t.store.LinkEvidence(ctx, platform.EvidenceLink{EvidenceID: ev.ID, TargetKind: "finding", TargetID: strings.TrimSpace(in.FindingID), Relation: "supports", CreatedBy: "agent"})
	}
	if strings.TrimSpace(in.HypothesisID) != "" {
		_ = t.store.LinkEvidence(ctx, platform.EvidenceLink{EvidenceID: ev.ID, TargetKind: "hypothesis", TargetID: strings.TrimSpace(in.HypothesisID), Relation: "supports", CreatedBy: "agent"})
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Evidence recorded: evidence_id=%s id=%s sha256=%s kind=%s category=%s title=%q", ev.ID, ev.ID, ev.SHA256, ev.Kind, ev.Category, ev.Title),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

// dedupeEvidenceID returns an existing evidence id for taskID whose SHA-256
// matches ev's canonical content, reusing ev.SHA256 when already populated.
func dedupeEvidenceID(ctx context.Context, store *platform.Store, taskID string, ev platform.Evidence) (string, bool) {
	sum := strings.TrimSpace(ev.SHA256)
	if sum == "" && strings.TrimSpace(ev.Content) != "" {
		s := sha256.Sum256([]byte(ev.Content))
		sum = hex.EncodeToString(s[:])
	}
	if sum == "" {
		return "", false
	}
	existing, err := store.ListEvidence(ctx, taskID, "", 1000)
	if err != nil {
		return "", false
	}
	for _, e := range existing {
		if e.SHA256 != "" && strings.EqualFold(e.SHA256, sum) {
			return e.ID, true
		}
	}
	return "", false
}

func ensureEvidenceForArtifacts(ctx context.Context, store *platform.Store, taskID string, artifactIDs []string, defaultTitle, host string) ([]string, error) {
	if len(artifactIDs) == 0 {
		return nil, nil
	}
	existing, _ := store.ListEvidence(ctx, taskID, "", 1000)
	byArtifact := map[string]string{}
	for _, ev := range existing {
		if ev.ArtifactID != "" {
			if _, ok := byArtifact[ev.ArtifactID]; !ok {
				byArtifact[ev.ArtifactID] = ev.ID
			}
		}
	}
	var out []string
	for _, rawID := range artifactIDs {
		artID := strings.TrimSpace(rawID)
		if artID == "" {
			continue
		}
		if evID, ok := byArtifact[artID]; ok {
			out = append(out, evID)
			continue
		}
		art, err := store.GetArtifact(ctx, artID)
		if err != nil {
			return nil, err
		}
		if art.TaskID != taskID {
			return nil, fmt.Errorf("artifact %s does not belong to the current task", art.ID)
		}
		title := strings.TrimSpace(defaultTitle)
		if title == "" {
			title = fmt.Sprintf("Artifact %s (%s)", art.ID, art.ToolName)
		}
		ev, err := store.AddEvidence(ctx, platform.Evidence{
			TaskID:     taskID,
			ArtifactID: art.ID,
			BlobRef:    art.SHA256,
			Kind:       platform.EvidenceFile,
			Title:      title,
			SHA256:     art.SHA256,
			Size:       art.ByteSize,
			SourceTool: art.ToolName,
			Host:       strings.TrimSpace(host),
			Trust:      platform.TrustTarget,
		})
		if err != nil {
			return nil, err
		}
		byArtifact[art.ID] = ev.ID
		out = append(out, ev.ID)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// sync_recon

type syncReconTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
}

type reconStats struct {
	Parsed      int
	Assets      int
	Attempts    int
	Findings    int
	Skipped     int
	Errors      int
	Diagnostics []string
}

func (s *reconStats) addDiag(msg string) {
	if len(s.Diagnostics) < 20 {
		s.Diagnostics = append(s.Diagnostics, msg)
	}
}

func (t *syncReconTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Format      string `json:"format"`
		Content     string `json:"content"`
		ArtifactID  string `json:"artifact_id"`
		FilePath    string `json:"file_path"`
		EndpointURL string `json:"endpoint_url"`
		OpenAPIJSON string `json:"openapi_json"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var raw []byte
	var artifact platform.Artifact
	openapiRef := strings.TrimSpace(in.OpenAPIJSON)
	forcedFormat := ""
	switch {
	case openapiRef != "":
		if strings.TrimSpace(in.Content) != "" || strings.TrimSpace(in.ArtifactID) != "" || strings.TrimSpace(in.FilePath) != "" {
			return nil, fmt.Errorf("openapi_json cannot be combined with content/artifact_id/file_path; pass exactly one source")
		}
		declared := strings.ToLower(strings.TrimSpace(in.Format))
		if declared != "" && declared != "auto" && declared != "openapi_json" {
			return nil, fmt.Errorf("openapi_json implies format=openapi_json (got format=%q)", in.Format)
		}
		data, rerr := t.readOpenAPIJSON(ctx, taskID, openapiRef)
		if rerr != nil {
			return nil, rerr
		}
		forcedFormat = "openapi_json"
		raw = data
	case strings.TrimSpace(in.Content) != "":
		raw = []byte(in.Content)
	case strings.TrimSpace(in.ArtifactID) != "":
		art, aerr := t.store.GetArtifact(ctx, strings.TrimSpace(in.ArtifactID))
		if aerr != nil {
			return nil, aerr
		}
		if art.TaskID != taskID {
			return nil, fmt.Errorf("artifact %s does not belong to the current task", art.ID)
		}
		if art.SHA256 != "" {
			if data, berr := t.store.GetBlob(ctx, art.SHA256); berr == nil {
				raw = data
			}
		}
		if len(raw) == 0 && art.BlobPath != "" {
			data, rerr := os.ReadFile(art.BlobPath)
			if rerr != nil {
				return nil, rerr
			}
			raw = data
		}
		if len(raw) == 0 {
			return nil, fmt.Errorf("artifact %s has no readable output", art.ID)
		}
		artifact = art
	case strings.TrimSpace(in.FilePath) != "":
		data, rerr := os.ReadFile(strings.TrimSpace(in.FilePath))
		if rerr != nil {
			return nil, rerr
		}
		raw = data
	default:
		return nil, fmt.Errorf("content, artifact_id, or file_path is required")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("recon output is empty")
	}

	format := forcedFormat
	if format == "" {
		format = strings.ToLower(strings.TrimSpace(in.Format))
		if format == "" || format == "auto" {
			format = detectReconFormat(raw)
		}
	}
	switch format {
	case "httpx_json", "nuclei_jsonl", "naabu_json", "subfinder_json", "nmap_xml", "graphql_introspection", "grpc_proto":
	case "openapi_json":
		if err := validateOpenAPIDocument(raw); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported recon format %q", in.Format)
	}

	if artifact.ID == "" {
		artifact, err = t.store.SaveArtifact(ctx, platform.Artifact{
			TaskID:           taskID,
			ToolName:         "sync_recon",
			Kind:             "recon_output",
			DistilledSummary: fmt.Sprintf("format=%s bytes=%d", format, len(raw)),
		}, raw)
		if err != nil {
			return nil, err
		}
	}

	stats := &reconStats{}
	switch format {
	case "httpx_json":
		t.parseHttpx(ctx, taskID, raw, stats)
	case "nuclei_jsonl":
		t.parseNuclei(ctx, taskID, artifact, raw, stats)
	case "naabu_json":
		t.parseNaabu(ctx, taskID, raw, stats)
	case "subfinder_json":
		t.parseSubfinder(ctx, taskID, raw, stats)
	case "nmap_xml":
		t.parseNmap(ctx, taskID, raw, stats)
	case "openapi_json":
		t.parseOpenAPI(ctx, taskID, raw, stats)
	case "graphql_introspection":
		t.parseGraphQLIntrospection(ctx, taskID, raw, in.EndpointURL, stats)
	case "grpc_proto":
		t.parseGRPCProto(ctx, taskID, raw, in.EndpointURL, stats)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "sync_recon format=%s artifact_id=%s sha256=%s bytes=%d parsed=%d assets=%d attempts=%d findings=%d skipped=%d errors=%d diagnostics=%d",
		format, artifact.ID, artifact.SHA256, len(raw), stats.Parsed, stats.Assets, stats.Attempts,
		stats.Findings, stats.Skipped, stats.Errors, len(stats.Diagnostics))
	for _, diag := range stats.Diagnostics {
		fmt.Fprintf(&b, "\n- diagnostic: %s", diag)
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func detectReconFormat(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	head := string(trimmed)
	if len(head) > 512 {
		head = head[:512]
	}
	if strings.HasPrefix(strings.TrimSpace(head), "<") || strings.Contains(strings.ToLower(head), "<nmaprun") {
		return "nmap_xml"
	}
	// OpenAPI is one JSON document (not JSONL): "paths" plus a version/info
	// marker identifies it before the generic single-record heuristics below.
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &doc); err == nil {
		if _, hasPaths := doc["paths"]; hasPaths {
			if _, ok := doc["openapi"]; ok {
				return "openapi_json"
			}
			if _, ok := doc["swagger"]; ok {
				return "openapi_json"
			}
			if _, ok := doc["info"]; ok {
				return "openapi_json"
			}
		}
		if _, hasSchema := doc["__schema"]; hasSchema {
			return "graphql_introspection"
		}
		if dataRaw, hasData := doc["data"]; hasData {
			var dataObj map[string]json.RawMessage
			if json.Unmarshal(dataRaw, &dataObj) == nil {
				if _, hasSchema := dataObj["__schema"]; hasSchema {
					return "graphql_introspection"
				}
			}
		}
	}
	if looksLikeGRPCProto(string(trimmed)) {
		return "grpc_proto"
	}
	records, _ := parseJSONRecords(raw)
	if len(records) > 0 {
		m := records[0]
		has := func(keys ...string) bool {
			for _, k := range keys {
				if _, ok := m[k]; ok {
					return true
				}
			}
			return false
		}
		if has("template-id", "templateID", "template_id", "matched-at", "matched_at", "matcher-name") {
			return "nuclei_jsonl"
		}
		if has("status_code", "statusCode", "webserver", "tech") && has("url", "input", "host") {
			return "httpx_json"
		}
		if has("port") && has("ip", "host") {
			return "naabu_json"
		}
		if has("host") && has("source", "input") {
			return "subfinder_json"
		}
		if has("url") {
			return "httpx_json"
		}
		if has("port") {
			return "naabu_json"
		}
		if has("host") {
			return "subfinder_json"
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// OpenAPI import (endpoint assets)
//
// The importer is deliberately minimal: it needs only enough of OpenAPI 3.x /
// Swagger 2.0 to seed the endpoint×role coverage denominator. It creates one
// "endpoint" asset per documented operation with the canonical value
// "METHOD /path/template" and does NOT record any traffic, evidence or finding:
// a documented path/example is never treated as tested.
//
// Security metadata is stored as tags (security:<scheme> or security:none,
// method:<METHOD>, openapi, deprecated). x-pwnterm-excluded / x-pwnterm-blocked
// at path or operation level map to "excluded" / "blocked" coverage tags.

const maxOpenAPIJSONBytes = 4 << 20

type openAPIDocument struct {
	OpenAPI string `json:"openapi"`
	Swagger string `json:"swagger"`
	Info    struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	} `json:"info"`
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	BasePath   string                     `json:"basePath"`
	Security   json.RawMessage            `json:"security"`
	Paths      map[string]json.RawMessage `json:"paths"`
	Components struct {
		SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
	} `json:"components"`
	SecurityDefinitions map[string]json.RawMessage `json:"securityDefinitions"`
}

type openAPIOperation struct {
	Summary     string          `json:"summary"`
	Description string          `json:"description"`
	OperationID string          `json:"operationId"`
	Deprecated  bool            `json:"deprecated"`
	Security    json.RawMessage `json:"security"`
	Excluded    bool            `json:"x-pwnterm-excluded"`
	Blocked     bool            `json:"x-pwnterm-blocked"`
}

var openAPIMethodOrder = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// validateOpenAPIDocument gives the caller a clear error for input that is not
// an importable OpenAPI/Swagger JSON document. Per-operation issues are
// reported as diagnostics by parseOpenAPI instead.
func validateOpenAPIDocument(raw []byte) error {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\xef\xbb\xbf")))
	var doc openAPIDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return fmt.Errorf("openapi_json is not valid JSON: %w", err)
	}
	if strings.TrimSpace(doc.OpenAPI) == "" && strings.TrimSpace(doc.Swagger) == "" {
		return fmt.Errorf("openapi_json is not an OpenAPI/Swagger document: missing openapi/swagger version field")
	}
	if doc.Paths == nil {
		return fmt.Errorf("openapi_json is not an OpenAPI document: missing paths object")
	}
	if len(doc.Paths) == 0 {
		return fmt.Errorf("openapi_json has no documented paths")
	}
	return nil
}

// readOpenAPIJSON resolves the openapi_json argument: inline JSON text, a local
// file path, or an http(s) URL that must be inside the task's authorized scope.
func (t *syncReconTool) readOpenAPIJSON(ctx context.Context, taskID, ref string) ([]byte, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "\ufeff"))
	switch {
	case strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
		return []byte(trimmed), nil
	case strings.HasPrefix(strings.ToLower(trimmed), "http://") || strings.HasPrefix(strings.ToLower(trimmed), "https://"):
		return t.fetchOpenAPIJSONURL(ctx, taskID, trimmed)
	default:
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read openapi_json file %q: %w", trimmed, err)
		}
		return data, nil
	}
}

// fetchOpenAPIJSONURL fetches a spec over HTTP under the same guards as the
// native HTTP tools: the URL must be inside the task's authorized scope, every
// redirect hop is re-checked, the scope-aware dial hook is used when installed,
// and resolved IPs pass ValidateDialIP. The fetch is not recorded as traffic
// and never marks an endpoint tested.
func (t *syncReconTool) fetchOpenAPIJSONURL(ctx context.Context, taskID, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("openapi_json URL must be an absolute http(s) URL")
	}
	task, err := t.store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope; refusing to fetch openapi_json URL %q (pass inline JSON or a local file instead)", task.ID, rawURL)
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
		return nil, fmt.Errorf("openapi_json URL %q is outside the authorized scope (%s)", rawURL, reason)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if conn, used, derr := dialPinnedEgressIfActive(dialCtx, rawURL, addr); used {
				return conn, derr
			}
			if conn, used, derr := dialScopedIfActive(dialCtx, rawURL, addr); used {
				return conn, derr
			}
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				host, port = addr, "80"
				if parsed.Scheme == "https" {
					port = "443"
				}
			}
			if ip := net.ParseIP(host); ip != nil {
				if ok, reason := platform.ValidateDialIP(task.ScopePolicy, host, ip); !ok {
					return nil, fmt.Errorf("scope IP guard blocked %s: %s", ip, reason)
				}
				return dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
			}
			addrs, lerr := net.DefaultResolver.LookupIPAddr(dialCtx, host)
			if lerr != nil {
				return nil, lerr
			}
			var lastReason string
			for _, candidate := range addrs {
				if ok, reason := platform.ValidateDialIP(task.ScopePolicy, host, candidate.IP); ok {
					return dialer.DialContext(dialCtx, network, net.JoinHostPort(candidate.IP.String(), port))
				} else {
					lastReason = reason
				}
			}
			return nil, fmt.Errorf("scope IP guard blocked %s: %s", host, lastReason)
		},
	}
	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return fmt.Errorf("too many redirects fetching openapi_json")
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, next.URL.String()); !ok {
				return fmt.Errorf("redirect target %q is outside the authorized scope (%s)", next.URL.Host, reason)
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "PwnTerm-Go/2")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch openapi_json URL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch openapi_json URL: HTTP %d", resp.StatusCode)
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPIJSONBytes+1))
	if rerr != nil {
		return nil, rerr
	}
	if len(raw) > maxOpenAPIJSONBytes {
		return nil, fmt.Errorf("openapi_json document exceeds %d bytes", maxOpenAPIJSONBytes)
	}
	return raw, nil
}

func openAPIRawBool(raw json.RawMessage) bool {
	var value bool
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	return value
}

// openAPISecuritySchemes flattens a security requirement array into the sorted
// names of the schemes it references. It is metadata only; coverage roles come
// from registered identities plus "unauth", never from scheme names.
func openAPISecuritySchemes(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var requirements []map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &requirements); err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(requirements))
	for _, requirement := range requirements {
		for name := range requirement {
			name = strings.TrimSpace(name)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeOpenAPIBasePath(path string) string {
	path = strings.TrimSpace(path)
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "" || path == "/" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = strings.TrimRight(path, "/")
	if path == "/" {
		return ""
	}
	return path
}

// openAPIServerBase returns the absolute server base URL (when usable) and its
// base path for a servers[].url entry. Relative server URLs (e.g. "/") and
// templated hosts (e.g. "https://{region}.example.com/v1") contribute only the
// base path: the importer never invents a concrete host.
func openAPIServerBase(serverURL string) (baseURL, basePath string) {
	serverURL = strings.TrimSpace(serverURL)
	if serverURL == "" {
		return "", ""
	}
	lower := strings.ToLower(serverURL)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if parsed, err := url.Parse(serverURL); err == nil && parsed.Host != "" && !strings.Contains(parsed.Host, "{") {
			// The origin alone is used to build absolute endpoint URLs; the
			// server base path is joined into the endpoint path template.
			return parsed.Scheme + "://" + parsed.Host, normalizeOpenAPIBasePath(parsed.Path)
		}
		rest := serverURL[strings.Index(serverURL, "://")+3:]
		if i := strings.Index(rest, "/"); i >= 0 {
			return "", normalizeOpenAPIBasePath(rest[i:])
		}
		return "", ""
	}
	return "", normalizeOpenAPIBasePath(serverURL)
}

func joinOpenAPIPaths(basePath, path string) string {
	basePath = strings.TrimRight(basePath, "/")
	if basePath == "" {
		return path
	}
	if path == "/" {
		return basePath
	}
	return basePath + "/" + strings.TrimPrefix(path, "/")
}

func openAPIURLMetadata(baseURL, pathTemplate string) (endpointURL, rootDomain, protocol string) {
	if baseURL == "" || strings.Contains(baseURL, "{") {
		return "", "", ""
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" {
		return "", "", ""
	}
	return strings.TrimRight(baseURL, "/") + pathTemplate, parsed.Hostname(), parsed.Scheme
}

func (t *syncReconTool) parseOpenAPI(ctx context.Context, taskID string, raw []byte, stats *reconStats) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\xef\xbb\xbf")))
	var doc openAPIDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		stats.Skipped++
		stats.addDiag("openapi: invalid JSON: " + err.Error())
		return
	}
	if len(doc.Paths) == 0 {
		stats.Skipped++
		stats.addDiag("openapi: document has no paths")
		return
	}
	baseURL, basePath := "", ""
	if len(doc.Servers) > 0 {
		baseURL, basePath = openAPIServerBase(doc.Servers[0].URL)
	}
	if basePath == "" && strings.TrimSpace(doc.BasePath) != "" {
		basePath = normalizeOpenAPIBasePath(doc.BasePath)
	}
	topSecurity := openAPISecuritySchemes(doc.Security)

	paths := make([]string, 0, len(doc.Paths))
	for path := range doc.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, rawPath := range paths {
		if !strings.HasPrefix(rawPath, "/") {
			stats.Skipped++
			stats.addDiag(fmt.Sprintf("openapi: path %q must start with '/'", rawPath))
			continue
		}
		var item map[string]json.RawMessage
		if err := json.Unmarshal(doc.Paths[rawPath], &item); err != nil {
			stats.Skipped++
			stats.addDiag(fmt.Sprintf("openapi: path %q is not an object", rawPath))
			continue
		}
		if _, isRef := item["$ref"]; isRef {
			stats.Skipped++
			stats.addDiag(fmt.Sprintf("openapi: path %q uses $ref (not supported); skipped", rawPath))
			continue
		}
		pathExcluded := openAPIRawBool(item["x-pwnterm-excluded"])
		pathBlocked := openAPIRawBool(item["x-pwnterm-blocked"])
		for _, method := range openAPIMethodOrder {
			opRaw, present := item[method]
			if !present {
				continue
			}
			var op openAPIOperation
			if err := json.Unmarshal(opRaw, &op); err != nil || string(bytes.TrimSpace(opRaw)) == "null" {
				stats.Skipped++
				stats.addDiag(fmt.Sprintf("openapi: %s %s operation is not an object", strings.ToUpper(method), rawPath))
				continue
			}
			stats.Parsed++
			methodUpper := strings.ToUpper(method)
			pathTemplate := joinOpenAPIPaths(basePath, rawPath)
			security := topSecurity
			if len(bytes.TrimSpace(op.Security)) > 0 {
				security = openAPISecuritySchemes(op.Security)
			}
			tags := []string{"openapi", "method:" + methodUpper}
			if len(security) == 0 {
				tags = append(tags, "security:none")
			} else {
				for _, scheme := range security {
					tags = append(tags, "security:"+scheme)
				}
			}
			if op.Deprecated {
				tags = append(tags, "deprecated")
			}
			if pathExcluded || op.Excluded {
				tags = append(tags, "excluded")
			}
			if pathBlocked || op.Blocked {
				tags = append(tags, "blocked")
			}
			title := strings.TrimSpace(op.Summary)
			if title == "" {
				title = strings.TrimSpace(op.OperationID)
			}
			if title == "" {
				title = pathTemplate
			}
			endpointURL, rootDomain, protocol := openAPIURLMetadata(baseURL, pathTemplate)
			upsertReconAsset(ctx, t.store, stats, platform.Asset{
				TaskID:     taskID,
				Type:       platform.AssetEndpoint,
				Value:      methodUpper + " " + pathTemplate,
				RootDomain: rootDomain,
				Protocol:   protocol,
				URL:        endpointURL,
				Title:      title,
				Service:    strings.TrimSpace(doc.Info.Title),
				Version:    strings.TrimSpace(doc.Info.Version),
				Tags:       tags,
				Source:     "sync_recon:openapi_json",
			})
		}
	}
	if stats.Parsed == 0 {
		stats.addDiag("openapi: no HTTP operations found")
	}
}

func looksLikeGRPCProto(s string) bool {
	hasService := false
	hasRPC := false
	for _, rawLine := range strings.Split(s, "\n") {
		line := strings.TrimSpace(strings.Split(rawLine, "//")[0])
		if strings.HasPrefix(line, "service ") {
			hasService = true
		} else if strings.HasPrefix(line, "rpc ") && strings.Contains(line, "returns") {
			hasRPC = true
		}
		if hasService && hasRPC {
			return true
		}
	}
	return false
}

func (t *syncReconTool) parseGraphQLIntrospection(ctx context.Context, taskID string, raw []byte, endpointURL string, stats *reconStats) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\xef\xbb\xbf")))
	var root struct {
		Data struct {
			Schema json.RawMessage `json:"__schema"`
		} `json:"data"`
		Schema json.RawMessage `json:"__schema"`
	}
	if err := json.Unmarshal(trimmed, &root); err != nil {
		stats.Errors++
		stats.addDiag("graphql_introspection: invalid JSON: " + err.Error())
		return
	}
	schemaBytes := root.Schema
	if len(bytes.TrimSpace(schemaBytes)) == 0 {
		schemaBytes = root.Data.Schema
	}
	if len(bytes.TrimSpace(schemaBytes)) == 0 {
		schemaBytes = trimmed
	}
	var schema struct {
		QueryType        *struct{ Name string } `json:"queryType"`
		MutationType     *struct{ Name string } `json:"mutationType"`
		SubscriptionType *struct{ Name string } `json:"subscriptionType"`
		Types            []struct {
			Name   string `json:"name"`
			Fields []struct {
				Name         string `json:"name"`
				Description  string `json:"description"`
				IsDeprecated bool   `json:"isDeprecated"`
				Args         []struct {
					Name string `json:"name"`
				} `json:"args"`
			} `json:"fields"`
		} `json:"types"`
	}
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		stats.Errors++
		stats.addDiag("graphql_introspection: decode __schema: " + err.Error())
		return
	}
	qName := "Query"
	if schema.QueryType != nil && strings.TrimSpace(schema.QueryType.Name) != "" {
		qName = strings.TrimSpace(schema.QueryType.Name)
	}
	mName := "Mutation"
	if schema.MutationType != nil && strings.TrimSpace(schema.MutationType.Name) != "" {
		mName = strings.TrimSpace(schema.MutationType.Name)
	}
	sName := "Subscription"
	if schema.SubscriptionType != nil && strings.TrimSpace(schema.SubscriptionType.Name) != "" {
		sName = strings.TrimSpace(schema.SubscriptionType.Name)
	}

	baseOrigin, gqlPath := "", "/graphql"
	if strings.TrimSpace(endpointURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(endpointURL)); err == nil && u.Host != "" {
			baseOrigin = u.Scheme + "://" + u.Host
			if strings.TrimSpace(u.Path) != "" {
				gqlPath = u.Path
			}
		} else if strings.HasPrefix(strings.TrimSpace(endpointURL), "/") {
			gqlPath = strings.TrimSpace(endpointURL)
		}
	}
	fullURL, rootDomain, protocol := openAPIURLMetadata(baseOrigin, gqlPath)

	for _, ty := range schema.Types {
		var kind string
		switch ty.Name {
		case qName:
			kind = "query"
		case mName:
			kind = "mutation"
		case sName:
			kind = "subscription"
		default:
			continue
		}
		for _, f := range ty.Fields {
			opName := strings.TrimSpace(f.Name)
			if opName == "" || strings.HasPrefix(opName, "__") {
				continue
			}
			stats.Parsed++
			argNames := make([]string, 0, len(f.Args))
			for _, a := range f.Args {
				if an := strings.TrimSpace(a.Name); an != "" {
					argNames = append(argNames, an)
				}
			}
			sort.Strings(argNames)
			tags := []string{"graphql", "method:POST", "graphql:" + kind}
			if len(argNames) > 0 {
				tags = append(tags, "args:"+strings.Join(argNames, ","))
			}
			if f.IsDeprecated {
				tags = append(tags, "deprecated")
			}
			title := strings.TrimSpace(f.Description)
			if title == "" {
				title = fmt.Sprintf("GraphQL %s %s(%s)", kind, opName, strings.Join(argNames, ", "))
			}
			opURL := fullURL
			if opURL != "" {
				opURL = opURL + "#" + kind + "." + opName
			}
			upsertReconAsset(ctx, t.store, stats, platform.Asset{
				TaskID:     taskID,
				Type:       platform.AssetEndpoint,
				Value:      fmt.Sprintf("POST %s#%s.%s", gqlPath, kind, opName),
				RootDomain: rootDomain,
				Protocol:   protocol,
				URL:        opURL,
				Title:      title,
				Service:    "graphql",
				Tags:       tags,
				Source:     "sync_recon:graphql_introspection",
			})
		}
	}
	if stats.Parsed == 0 {
		stats.addDiag("graphql_introspection: no Query/Mutation/Subscription fields found")
	}
}

func (t *syncReconTool) parseGRPCProto(ctx context.Context, taskID string, raw []byte, endpointURL string, stats *reconStats) {
	text := string(raw)
	pkgName := ""
	curService := ""
	baseOrigin := ""
	if strings.TrimSpace(endpointURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(endpointURL)); err == nil && u.Host != "" {
			baseOrigin = u.Scheme + "://" + u.Host
		}
	}

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.Split(rawLine, "//")[0])
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "package "); ok {
			pkgName = strings.TrimSpace(strings.TrimSuffix(rest, ";"))
			continue
		}
		if rest, ok := strings.CutPrefix(line, "service "); ok {
			fields := strings.FieldsFunc(rest, func(r rune) bool { return r == '{' || r == ' ' || r == '\t' })
			if len(fields) > 0 {
				curService = strings.TrimSpace(fields[0])
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, "rpc "); ok {
			methodPart, tail, hasOpen := strings.Cut(rest, "(")
			if !hasOpen {
				continue
			}
			methodName := strings.TrimSpace(methodPart)
			reqType, afterReq, _ := strings.Cut(tail, ")")
			reqType = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(reqType), "stream "))
			respType := ""
			if _, retTail, hasRet := strings.Cut(afterReq, "returns"); hasRet {
				if _, p1, ok1 := strings.Cut(retTail, "("); ok1 {
					r1, _, _ := strings.Cut(p1, ")")
					respType = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(r1), "stream "))
				}
			}
			if methodName == "" {
				continue
			}
			svc := curService
			if svc == "" {
				svc = "DefaultService"
			}
			qualifiedSvc := svc
			if pkgName != "" && !strings.Contains(svc, ".") {
				qualifiedSvc = pkgName + "." + svc
			}
			rpcPath := "/" + qualifiedSvc + "/" + methodName
			stats.Parsed++
			fullURL, rootDomain, protocol := openAPIURLMetadata(baseOrigin, rpcPath)
			tags := []string{"grpc", "method:POST"}
			if reqType != "" {
				tags = append(tags, "rpc_req:"+reqType)
			}
			if respType != "" {
				tags = append(tags, "rpc_resp:"+respType)
			}
			upsertReconAsset(ctx, t.store, stats, platform.Asset{
				TaskID:     taskID,
				Type:       platform.AssetEndpoint,
				Value:      "POST " + rpcPath,
				RootDomain: rootDomain,
				Protocol:   protocol,
				URL:        fullURL,
				Title:      fmt.Sprintf("gRPC %s(%s) returns (%s)", rpcPath, reqType, respType),
				Service:    qualifiedSvc,
				Tags:       tags,
				Source:     "sync_recon:grpc_proto",
			})
		}
	}
	if stats.Parsed == 0 {
		stats.addDiag("grpc_proto: no service rpc declarations found")
	}
}

func parseJSONRecords(raw []byte) ([]map[string]any, []string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var diags []string
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err == nil {
			var out []map[string]any
			for i, item := range arr {
				var m map[string]any
				if err := json.Unmarshal(item, &m); err != nil || m == nil {
					diags = append(diags, fmt.Sprintf("array item %d: invalid JSON object", i))
					continue
				}
				out = append(out, m)
			}
			return out, diags
		}
	}
	var single map[string]any
	if err := json.Unmarshal(trimmed, &single); err == nil && single != nil {
		return []map[string]any{single}, nil
	}
	var out []map[string]any
	for lineNo, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m == nil {
			diags = append(diags, fmt.Sprintf("line %d: invalid or truncated JSON", lineNo+1))
			continue
		}
		out = append(out, m)
	}
	return out, diags
}

func mapString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return strings.TrimSpace(t)
			}
		case float64:
			if t != 0 {
				if t == float64(int64(t)) {
					return strconv.FormatInt(int64(t), 10)
				}
				return strconv.FormatFloat(t, 'f', -1, 64)
			}
		case bool:
			if t {
				return "true"
			}
		case map[string]any:
			if len(t) > 0 {
				if raw, err := json.Marshal(t); err == nil {
					return string(raw)
				}
			}
		default:
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func mapInt(m map[string]any, keys ...string) int {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case float64:
			return int(t)
		case int:
			return t
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
				return n
			}
		}
	}
	return 0
}

func mapStringSlice(m map[string]any, keys ...string) []string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case []any:
			var out []string
			for _, item := range t {
				s := strings.TrimSpace(fmt.Sprint(item))
				if s != "" && s != "<nil>" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		case []string:
			return append([]string(nil), t...)
		case string:
			if strings.TrimSpace(t) == "" {
				return nil
			}
			parts := strings.Split(t, ",")
			var out []string
			for _, part := range parts {
				if p := strings.TrimSpace(part); p != "" {
					out = append(out, p)
				}
			}
			return out
		}
	}
	return nil
}

func mapSubMap(m map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if sub, ok := v.(map[string]any); ok {
				return sub
			}
		}
	}
	return nil
}

func upsertReconAsset(ctx context.Context, store *platform.Store, stats *reconStats, asset platform.Asset) {
	if _, err := store.UpsertAsset(ctx, asset); err != nil {
		stats.Errors++
		stats.addDiag(fmt.Sprintf("asset %s: %v", asset.Value, err))
		return
	}
	stats.Assets++
}

func (t *syncReconTool) parseHttpx(ctx context.Context, taskID string, raw []byte, stats *reconStats) {
	records, diags := parseJSONRecords(raw)
	for _, d := range diags {
		stats.Errors++
		stats.Skipped++
		stats.addDiag("httpx " + d)
	}
	for _, m := range records {
		stats.Parsed++
		url := mapString(m, "url")
		input := mapString(m, "input", "host")
		host := mapString(m, "host")
		if host == "" {
			host = hostOnly(input)
		}
		ip := mapString(m, "ip")
		port := mapInt(m, "port")
		scheme := mapString(m, "scheme", "protocol")
		title := mapString(m, "title", "page_title")
		statusCode := mapInt(m, "status_code", "statusCode", "status-code", "status")
		tech := mapStringSlice(m, "tech", "technologies", "techs")
		webserver := mapString(m, "webserver", "web_server")
		value := url
		assetType := platform.AssetURL
		if value == "" {
			value = input
			assetType = platform.AssetDomain
		}
		if value == "" {
			value = host
			assetType = platform.AssetDomain
		}
		if value == "" {
			stats.Skipped++
			stats.addDiag("httpx record missing url/host")
			continue
		}
		tlsJSON := ""
		if tls := mapSubMap(m, "tls"); tls != nil {
			if rawTLS, err := json.Marshal(tls); err == nil {
				tlsJSON = string(rawTLS)
			}
		}
		if scheme == "" {
			if port == 443 || strings.HasPrefix(strings.ToLower(url), "https://") {
				scheme = "https"
			} else if strings.HasPrefix(strings.ToLower(url), "http://") {
				scheme = "http"
			}
		}
		banner := mapString(m, "header", "headers", "raw_header")
		if banner == "" {
			banner = webserver
		}
		upsertReconAsset(ctx, t.store, stats, platform.Asset{
			TaskID:     taskID,
			Type:       assetType,
			Value:      value,
			RootDomain: input,
			IP:         ip,
			Port:       port,
			Protocol:   scheme,
			Service:    webserver,
			Banner:     banner,
			TLSJSON:    tlsJSON,
			URL:        url,
			Title:      title,
			StatusCode: statusCode,
			Tech:       tech,
			Source:     "sync_recon:httpx_json",
		})
	}
}

func (t *syncReconTool) parseNaabu(ctx context.Context, taskID string, raw []byte, stats *reconStats) {
	records, diags := parseJSONRecords(raw)
	for _, d := range diags {
		stats.Errors++
		stats.Skipped++
		stats.addDiag("naabu " + d)
	}
	for _, m := range records {
		stats.Parsed++
		ip := mapString(m, "ip")
		host := mapString(m, "host")
		if host == "" {
			host = ip
		}
		port := mapInt(m, "port")
		if host == "" || port <= 0 {
			stats.Skipped++
			stats.addDiag("naabu record missing host/port")
			continue
		}
		protocol := strings.ToLower(mapString(m, "protocol"))
		if protocol == "" {
			protocol = "tcp"
		}
		tlsJSON := ""
		if tlsVal, ok := m["tls"]; ok {
			switch tv := tlsVal.(type) {
			case bool:
				if tv {
					tlsJSON = `{"tls":true}`
				}
			default:
				if rawTLS, err := json.Marshal(tv); err == nil {
					tlsJSON = string(rawTLS)
				}
			}
		}
		service := mapString(m, "service")
		upsertReconAsset(ctx, t.store, stats, platform.Asset{
			TaskID:   taskID,
			Type:     platform.AssetService,
			Value:    net.JoinHostPort(host, strconv.Itoa(port)),
			IP:       ip,
			Port:     port,
			Protocol: protocol,
			Service:  service,
			TLSJSON:  tlsJSON,
			Source:   "sync_recon:naabu_json",
		})
	}
}

func (t *syncReconTool) parseSubfinder(ctx context.Context, taskID string, raw []byte, stats *reconStats) {
	records, diags := parseJSONRecords(raw)
	for _, d := range diags {
		stats.Errors++
		stats.Skipped++
		stats.addDiag("subfinder " + d)
	}
	for _, m := range records {
		stats.Parsed++
		host := mapString(m, "host")
		if host == "" {
			stats.Skipped++
			stats.addDiag("subfinder record missing host")
			continue
		}
		root := mapString(m, "input", "root_domain")
		src := mapString(m, "source")
		var tags []string
		if src != "" {
			tags = append(tags, src)
		}
		upsertReconAsset(ctx, t.store, stats, platform.Asset{
			TaskID:     taskID,
			Type:       platform.AssetDomain,
			Value:      host,
			RootDomain: root,
			IP:         mapString(m, "ip"),
			Tags:       tags,
			Source:     "sync_recon:subfinder_json",
		})
	}
}

func (t *syncReconTool) parseNuclei(ctx context.Context, taskID string, artifact platform.Artifact, raw []byte, stats *reconStats) {
	records, diags := parseJSONRecords(raw)
	for _, d := range diags {
		stats.Errors++
		stats.Skipped++
		stats.addDiag("nuclei " + d)
	}
	findings, _ := t.store.ListFindings(ctx, platform.FindingFilter{TaskID: taskID, Limit: 1000})
	existingFindings := map[string]bool{}
	for _, f := range findings {
		existingFindings[findingDedupKey(f)] = true
	}
	for _, m := range records {
		stats.Parsed++
		templateID := mapString(m, "template-id", "templateID", "template_id")
		templatePath := mapString(m, "template-path", "template_path")
		if templateID == "" {
			templateID = templatePath
		}
		info := mapSubMap(m, "info")
		matchedAt := mapString(m, "matched-at", "matched_at", "host")
		host := mapString(m, "host")
		if host == "" {
			host = hostOnly(matchedAt)
		}
		if templateID == "" && matchedAt == "" {
			stats.Skipped++
			stats.addDiag("nuclei record missing template-id and matched-at")
			continue
		}
		name := ""
		severity := platform.SeverityInfo
		description := ""
		remediation := ""
		var tags []string
		cve := ""
		cvss := 0.0
		if info != nil {
			name = mapString(info, "name")
			if s := mapString(info, "severity"); s != "" {
				severity = s
			}
			description = mapString(info, "description")
			remediation = mapString(info, "remediation")
			tags = mapStringSlice(info, "tags")
			if class := mapSubMap(info, "classification"); class != nil {
				switch cveVal := class["cve-id"].(type) {
				case string:
					cve = cveVal
				case []any:
					if len(cveVal) > 0 {
						cve = strings.TrimSpace(fmt.Sprint(cveVal[0]))
					}
				}
				if cve == "" {
					cve = mapString(class, "cve-id")
				}
				if v, ok := class["cvss-score"].(float64); ok {
					cvss = v
				}
			}
		}
		title := name
		if title == "" {
			title = templateID
		}
		if title == "" {
			title = "Nuclei match at " + matchedAt
		}

		assetURL := ""
		if strings.HasPrefix(strings.ToLower(matchedAt), "http://") || strings.HasPrefix(strings.ToLower(matchedAt), "https://") {
			assetURL = matchedAt
		}
		ip := mapString(m, "ip")
		port := mapInt(m, "port")
		assetValue := assetURL
		assetType := platform.AssetURL
		if assetValue == "" {
			assetValue = host
			assetType = platform.AssetDomain
		}
		var assetID string
		if assetValue != "" {
			asset, aerr := t.store.UpsertAsset(ctx, platform.Asset{
				TaskID: taskID,
				Type:   assetType,
				Value:  assetValue,
				IP:     ip,
				Port:   port,
				URL:    assetURL,
				Title:  title,
				Tech:   tags,
				Source: "sync_recon:nuclei_jsonl",
			})
			if aerr != nil {
				stats.Errors++
				stats.addDiag(fmt.Sprintf("nuclei asset %s: %v", assetValue, aerr))
			} else {
				assetID = asset.ID
				stats.Assets++
			}
		}

		now := time.Now().UTC()
		matchKey := strings.TrimSpace(templateID + "|" + matchedAt + "|" + mapString(m, "matcher-name", "matcher_name"))
		sum := sha256.Sum256([]byte(taskID + "|" + matchKey))
		attemptID := "att_nuc_" + hex.EncodeToString(sum[:8])
		targetAddr := matchedAt
		if targetAddr == "" {
			targetAddr = host
		}
		if _, aerr := t.store.RecordAttempt(ctx, platform.AttemptRecord{
			ID:            attemptID,
			TaskID:        taskID,
			TargetAssetID: assetID,
			TargetAddr:    targetAddr,
			Technique:     platform.TechniqueControlledPoC,
			Tool:          "nuclei",
			ArtifactID:    artifact.ID,
			Result:        "success",
			NoiseLevel:    "medium",
			StartedAt:     now,
			EndedAt:       now,
		}); aerr != nil {
			stats.Errors++
			stats.addDiag(fmt.Sprintf("nuclei attempt %s: %v", targetAddr, aerr))
		} else {
			stats.Attempts++
		}

		matcher := mapString(m, "matcher-name", "matcher_name")
		extracted := mapStringSlice(m, "extracted-results", "extracted_results")
		reproduction := fmt.Sprintf("template=%s matched-at=%s", templateID, matchedAt)
		if matcher != "" {
			reproduction += " matcher=" + matcher
		}
		if len(extracted) > 0 {
			reproduction += " extracted=" + strings.Join(extracted, ",")
		}
		if description == "" {
			description = fmt.Sprintf("Scanner template %s matched at %s (unverified candidate).", templateID, matchedAt)
		}
		finding := platform.Finding{
			TaskID:   taskID,
			AssetID:  assetID,
			Title:    title,
			Severity: severity,
			// Scanner template matches are unverified candidates until a trusted
			// oracle or operator verifies supporting evidence.
			Status:       platform.FindingCandidate,
			Category:     strings.Join(tags, ","),
			Target:       host,
			URL:          assetURL,
			Description:  description,
			Remediation:  remediation,
			Reproduction: reproduction,
			Request:      mapString(m, "request"),
			Response:     mapString(m, "response"),
			CVE:          cve,
			CVSS:         cvss,
			Source:       "sync_recon:nuclei_jsonl",
			Tool:         templateID,
			Confidence:   0.5,
		}
		key := findingDedupKey(finding)
		if existingFindings[key] {
			continue
		}
		if _, ferr := t.store.CreateFinding(ctx, finding); ferr != nil {
			stats.Errors++
			stats.addDiag(fmt.Sprintf("nuclei finding %s: %v", title, ferr))
			continue
		}
		existingFindings[key] = true
		stats.Findings++
	}
}

func findingDedupKey(f platform.Finding) string {
	return strings.ToLower(strings.TrimSpace(strings.Join([]string{f.TaskID, f.Title, f.Target, f.URL, f.Tool, f.Source, f.Reproduction}, "|")))
}

type nmapHost struct {
	Addresses []nmapAddress   `xml:"address"`
	Hostnames []nmapHostnames `xml:"hostnames"`
	Ports     []nmapPorts     `xml:"ports"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostnames struct {
	Hostnames []nmapHostname `xml:"hostname"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPorts struct {
	Ports []nmapPort `xml:"port"`
}

type nmapPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   int          `xml:"portid,attr"`
	State    nmapState    `xml:"state"`
	Service  nmapService  `xml:"service"`
	Scripts  []nmapScript `xml:"script"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Tunnel    string `xml:"tunnel,attr"`
	Method    string `xml:"method,attr"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

func (t *syncReconTool) parseNmap(ctx context.Context, taskID string, raw []byte, stats *reconStats) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var hosts []nmapHost
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			stats.Errors++
			stats.Skipped++
			stats.addDiag(fmt.Sprintf("nmap xml: %v", err))
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "host" {
			continue
		}
		var host nmapHost
		if derr := decoder.DecodeElement(&host, &se); derr != nil {
			stats.Errors++
			stats.Skipped++
			stats.addDiag(fmt.Sprintf("nmap host element: %v", derr))
			break
		}
		hosts = append(hosts, host)
	}
	lowerXML := strings.ToLower(string(raw))
	if !strings.Contains(lowerXML, "</nmaprun>") && !strings.Contains(lowerXML, "/>") {
		stats.Errors++
		stats.Skipped++
		stats.addDiag("nmap xml: missing </nmaprun> closing tag (truncated input)")
	}
	for _, host := range hosts {
		ip := ""
		for _, addr := range host.Addresses {
			ip = strings.TrimSpace(addr.Addr)
			if strings.EqualFold(addr.AddrType, "ipv4") || strings.EqualFold(addr.AddrType, "ipv6") {
				break
			}
		}
		hostname := ""
		for _, hs := range host.Hostnames {
			for _, h := range hs.Hostnames {
				if strings.TrimSpace(h.Name) != "" {
					hostname = strings.TrimSpace(h.Name)
					break
				}
			}
			if hostname != "" {
				break
			}
		}
		hostLabel := hostname
		if hostLabel == "" {
			hostLabel = ip
		}
		for _, portsWrap := range host.Ports {
			for _, port := range portsWrap.Ports {
				if strings.TrimSpace(port.State.State) != "" && !strings.EqualFold(port.State.State, "open") {
					continue
				}
				if port.PortID <= 0 || hostLabel == "" {
					stats.Skipped++
					continue
				}
				stats.Parsed++
				protocol := strings.ToLower(strings.TrimSpace(port.Protocol))
				if protocol == "" {
					protocol = "tcp"
				}
				versionParts := []string{}
				for _, part := range []string{port.Service.Product, port.Service.Version, port.Service.ExtraInfo} {
					if strings.TrimSpace(part) != "" {
						versionParts = append(versionParts, strings.TrimSpace(part))
					}
				}
				version := strings.Join(versionParts, " ")
				var scriptOutputs []string
				for _, script := range port.Scripts {
					if strings.TrimSpace(script.Output) != "" {
						scriptOutputs = append(scriptOutputs, strings.TrimSpace(script.Output))
					}
				}
				banner := strings.Join(scriptOutputs, "; ")
				tlsJSON := ""
				if strings.EqualFold(port.Service.Tunnel, "ssl") || strings.EqualFold(port.Service.Name, "https") || port.PortID == 443 {
					tlsJSON = `{"tunnel":"ssl"}`
				}
				value := net.JoinHostPort(hostLabel, strconv.Itoa(port.PortID))
				url := ""
				if port.PortID == 443 || strings.EqualFold(port.Service.Name, "https") || strings.EqualFold(port.Service.Tunnel, "ssl") {
					url = "https://" + value
				} else if strings.EqualFold(port.Service.Name, "http") || port.PortID == 80 {
					url = "http://" + value
				}
				var tech []string
				if strings.TrimSpace(port.Service.Name) != "" {
					tech = append(tech, strings.TrimSpace(port.Service.Name))
				}
				if strings.TrimSpace(port.Service.Product) != "" {
					tech = append(tech, strings.TrimSpace(port.Service.Product))
				}
				title := strings.TrimSpace(strings.Join(versionParts, " "))
				if title == "" {
					title = strings.TrimSpace(port.Service.Name)
				}
				rootDomain := ""
				if hostname != "" {
					parts := strings.Split(hostname, ".")
					if len(parts) >= 2 {
						rootDomain = strings.Join(parts[len(parts)-2:], ".")
					}
				}
				upsertReconAsset(ctx, t.store, stats, platform.Asset{
					TaskID:     taskID,
					Type:       platform.AssetService,
					Value:      value,
					RootDomain: rootDomain,
					IP:         ip,
					Port:       port.PortID,
					Protocol:   protocol,
					Service:    strings.TrimSpace(port.Service.Name),
					Version:    version,
					Banner:     banner,
					TLSJSON:    tlsJSON,
					URL:        url,
					Title:      title,
					Tech:       tech,
					Source:     "sync_recon:nmap_xml",
				})
			}
		}
	}
}

func hostOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := neturlParse(raw); err == nil && u != "" {
			return u
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(h, "[]")
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	return strings.Trim(raw, "[]")
}

// neturlParse mirrors net/url.Parse for host extraction while keeping imports tidy.
func neturlParse(raw string) (string, error) {
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return "", fmt.Errorf("not a url")
	}
	rest := raw[idx+3:]
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		rest = rest[:slash]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if h, _, err := net.SplitHostPort(rest); err == nil {
		return strings.Trim(h, "[]"), nil
	}
	return strings.Trim(rest, "[]"), nil
}

// ---------------------------------------------------------------------------
// record_graph_edge / attack_paths

type recordGraphEdgeTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
}

func (t *recordGraphEdgeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Src        string  `json:"src"`
		Dst        string  `json:"dst"`
		Rel        string  `json:"rel"`
		EvidenceID string  `json:"evidence_id"`
		AttemptID  string  `json:"attempt_id"`
		Confidence float64 `json:"confidence"`
		Verified   bool    `json:"verified"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Src) == "" || strings.TrimSpace(in.Dst) == "" || strings.TrimSpace(in.Rel) == "" {
		return nil, fmt.Errorf("src, dst, and rel are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if evID := strings.TrimSpace(in.EvidenceID); evID != "" {
		var count int
		if qerr := t.store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id = ? AND task_id = ?`, evID, taskID).Scan(&count); qerr != nil {
			return nil, qerr
		}
		if count == 0 {
			return nil, fmt.Errorf("evidence %s does not exist in current task", evID)
		}
	}
	if attID := strings.TrimSpace(in.AttemptID); attID != "" {
		exists, qerr := t.store.AttemptExists(ctx, taskID, attID)
		if qerr != nil {
			return nil, qerr
		}
		if !exists {
			return nil, fmt.Errorf("attempt %s does not exist in current task", attID)
		}
	}
	edge, err := t.store.RecordAttackEdge(ctx, platform.AttackEdge{
		TaskID:     taskID,
		Src:        strings.TrimSpace(in.Src),
		Dst:        strings.TrimSpace(in.Dst),
		Rel:        strings.ToLower(strings.TrimSpace(in.Rel)),
		EvidenceID: strings.TrimSpace(in.EvidenceID),
		AttemptID:  strings.TrimSpace(in.AttemptID),
		Confidence: in.Confidence,
		Verified:   in.Verified,
	})
	if err != nil {
		return nil, err
	}
	edgeID := edge.ID
	if edges, lerr := t.store.ListAttackEdges(ctx, taskID); lerr == nil {
		for _, item := range edges {
			if item.Src == edge.Src && item.Dst == edge.Dst && item.Rel == edge.Rel {
				edgeID = item.ID
				edge = item
				break
			}
		}
	}
	out := fmt.Sprintf("Attack edge recorded: edge_id=%d id=%d src=%q dst=%q rel=%s verified=%v confidence=%.2f evidence_id=%s attempt_id=%s",
		edgeID, edgeID, edge.Src, edge.Dst, edge.Rel, edge.Verified, edge.Confidence, edge.EvidenceID, edge.AttemptID)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type attackPathsTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
}

func (t *attackPathsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		StartNode  string `json:"start_node"`
		TargetNode string `json:"target_node"`
		Start      string `json:"start"`
		Target     string `json:"target"`
		MaxDepth   int    `json:"max_depth"`
		MaxPaths   int    `json:"max_paths"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	start := strings.TrimSpace(in.StartNode)
	if start == "" {
		start = strings.TrimSpace(in.Start)
	}
	target := strings.TrimSpace(in.TargetNode)
	if target == "" {
		target = strings.TrimSpace(in.Target)
	}
	paths, err := t.store.QueryAttackPaths(ctx, taskID, start, target, in.MaxDepth, in.MaxPaths)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return &types.ToolResult{Output: "No attack paths found for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d attack path(s) (model-summarized; evidence grade follows the evidence ledger, not the narrative):\n", len(paths))
	for i, path := range paths {
		fmt.Fprintf(&b, "Path %d: evidence_grade=%s fully_verified=%v min_confidence=%.2f hops=%d\n",
			i+1, path.EvidenceGrade, path.FullyVerified, path.MinConfidence, len(path.Hops))
		if strings.TrimSpace(path.UnverifiedGap) != "" {
			fmt.Fprintf(&b, "  gap: %s\n", path.UnverifiedGap)
		}
		for _, hop := range path.Hops {
			fmt.Fprintf(&b, "  - %s -[%s]-> %s | verified=%v confidence=%.2f evidence=%s attempt=%s\n",
				hop.Src, hop.Rel, hop.Dst, hop.Verified, hop.Confidence,
				firstNonEmptyToolString(hop.EvidenceID, "-"), firstNonEmptyToolString(hop.AttemptID, "-"))
		}
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func firstNonEmptyToolString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// memory_note

type memoryNoteTool struct {
	*BaseTool
	store        *platform.Store
	activeTaskID func() string
}

func (t *memoryNoteTool) isListAction(input json.RawMessage) bool {
	var in struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(input, &in)
	act := strings.ToLower(strings.TrimSpace(in.Action))
	return act == "list" || act == "list_cleanup"
}

func (t *memoryNoteTool) IsReadOnly(input json.RawMessage) bool {
	return t.isListAction(input)
}

func (t *memoryNoteTool) IsConcurrencySafe(input json.RawMessage) bool {
	return t.isListAction(input)
}

func normalizeCleanupKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "account", "file", "process", "session", "listener", "config_change", "record":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "file"
	}
}

func normalizeCleanupStatus(raw, fallback string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return fallback, nil
	}
	switch s {
	case "open", "approved", "cleaned", "failed", "skipped":
		return s, nil
	default:
		return "", fmt.Errorf("invalid cleanup status %q (want open|approved|cleaned|failed|skipped)", raw)
	}
}

func validateCleanupEvidenceRef(ctx context.Context, store *platform.Store, taskID, rawRef string) (string, error) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return "", nil
	}
	var evCount, trfCount int
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id = ? AND task_id = ?`, ref, taskID).Scan(&evCount); err != nil {
		return "", err
	}
	if evCount > 0 {
		return ref, nil
	}
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic WHERE id = ? AND task_id = ?`, ref, taskID).Scan(&trfCount); err != nil {
		return "", err
	}
	if trfCount > 0 {
		return ref, nil
	}
	return "", fmt.Errorf("evidence_id %q does not match any evidence or traffic capture in task %s", ref, taskID)
}

func (t *memoryNoteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Action      string   `json:"action"`
		Kind        string   `json:"kind"`
		Text        string   `json:"text"`
		Refs        []string `json:"refs"`
		Importance  int      `json:"importance"`
		TTLHours    float64  `json:"ttl_hours"`
		Limit       int      `json:"limit"`
		CleanupID   string   `json:"cleanup_id"`
		CleanupKind string   `json:"cleanup_kind"`
		Target      string   `json:"target"`
		Detail      string   `json:"detail"`
		CleanupCmd  string   `json:"cleanup_cmd"`
		Status      string   `json:"status"`
		EvidenceID  string   `json:"evidence_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := worldV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if strings.TrimSpace(in.Text) != "" {
			action = "save"
		} else {
			action = "list"
		}
	}
	switch action {
	case "save":
		if strings.TrimSpace(in.Text) == "" {
			return nil, fmt.Errorf("text is required for memory_note save")
		}
		note := platform.MemoryNote{
			TaskID:     taskID,
			Kind:       strings.ToLower(strings.TrimSpace(in.Kind)),
			Text:       strings.TrimSpace(in.Text),
			Refs:       append([]string(nil), in.Refs...),
			Importance: in.Importance,
		}
		if in.TTLHours > 0 {
			note.ExpiresAt = time.Now().UTC().Add(time.Duration(in.TTLHours * float64(time.Hour)))
		}
		saved, err := t.store.SaveMemoryNote(ctx, note)
		if err != nil {
			return nil, err
		}
		expires := "-"
		if !saved.ExpiresAt.IsZero() {
			expires = saved.ExpiresAt.Format(time.RFC3339)
		}
		out := fmt.Sprintf("Memory note saved: memory_id=%s id=%s kind=%s importance=%d expires_at=%s", saved.ID, saved.ID, saved.Kind, saved.Importance, expires)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "list":
		limit := in.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > 100 {
			limit = 100
		}
		notes, err := t.store.ListActiveMemoryNotes(ctx, taskID, in.Kind, time.Now().UTC(), limit)
		if err != nil {
			return nil, err
		}
		if len(notes) == 0 {
			return &types.ToolResult{Output: "No active memory notes for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
		sort.SliceStable(notes, func(i, j int) bool {
			if notes[i].Importance != notes[j].Importance {
				return notes[i].Importance > notes[j].Importance
			}
			return notes[i].CreatedAt.After(notes[j].CreatedAt)
		})
		var b strings.Builder
		fmt.Fprintf(&b, "%d active memory note(s) (historical hints, not verification evidence):\n", len(notes))
		for _, note := range notes {
			refs := "-"
			if len(note.Refs) > 0 {
				refs = strings.Join(note.Refs, ",")
			}
			fmt.Fprintf(&b, "- [%s] id=%s importance=%d refs=%s text=%q\n", note.Kind, note.ID, note.Importance, refs, note.Text)
		}
		return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "record_cleanup":
		if strings.TrimSpace(in.CleanupID) != "" {
			return nil, fmt.Errorf("cleanup_id cannot be supplied to record_cleanup; use update_cleanup to modify an existing cln_... item")
		}
		target := strings.TrimSpace(in.Target)
		if target == "" {
			target = strings.TrimSpace(in.Text)
		}
		if target == "" {
			return nil, fmt.Errorf("target is required for memory_note record_cleanup")
		}
		kindRaw := strings.TrimSpace(in.CleanupKind)
		if kindRaw == "" {
			kindRaw = strings.TrimSpace(in.Kind)
		}
		status, err := normalizeCleanupStatus(in.Status, "open")
		if err != nil {
			return nil, err
		}
		evID, err := validateCleanupEvidenceRef(ctx, t.store, taskID, in.EvidenceID)
		if err != nil {
			return nil, err
		}
		detail := strings.TrimSpace(in.Detail)
		if detail == "" && strings.TrimSpace(in.Target) != "" {
			detail = strings.TrimSpace(in.Text)
		}
		saved, err := t.store.AddCleanupItem(ctx, platform.CleanupItem{
			TaskID:     taskID,
			Kind:       normalizeCleanupKind(kindRaw),
			Target:     target,
			Detail:     detail,
			CleanupCmd: strings.TrimSpace(in.CleanupCmd),
			Status:     status,
			EvidenceID: evID,
		})
		if err != nil {
			return nil, err
		}
		out := fmt.Sprintf("Cleanup footprint recorded: cleanup_id=%s kind=%s status=%s target=%q", saved.ID, saved.Kind, saved.Status, saved.Target)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "update_cleanup":
		cid := strings.TrimSpace(in.CleanupID)
		if cid == "" {
			return nil, fmt.Errorf("cleanup_id is required for memory_note update_cleanup")
		}
		items, err := t.store.ListCleanupItems(ctx, taskID, "all")
		if err != nil {
			return nil, err
		}
		var found *platform.CleanupItem
		for i := range items {
			if items[i].ID == cid {
				cp := items[i]
				found = &cp
				break
			}
		}
		if found == nil {
			return nil, fmt.Errorf("cleanup item %q not found for task %s", cid, taskID)
		}
		if strings.TrimSpace(in.CleanupKind) != "" {
			found.Kind = normalizeCleanupKind(in.CleanupKind)
		}
		if strings.TrimSpace(in.Target) != "" {
			found.Target = strings.TrimSpace(in.Target)
		}
		if strings.TrimSpace(in.Detail) != "" {
			found.Detail = strings.TrimSpace(in.Detail)
		}
		if strings.TrimSpace(in.CleanupCmd) != "" {
			found.CleanupCmd = strings.TrimSpace(in.CleanupCmd)
		}
		if strings.TrimSpace(in.EvidenceID) != "" {
			evID, err := validateCleanupEvidenceRef(ctx, t.store, taskID, in.EvidenceID)
			if err != nil {
				return nil, err
			}
			found.EvidenceID = evID
		}
		if strings.TrimSpace(in.Status) != "" {
			status, err := normalizeCleanupStatus(in.Status, found.Status)
			if err != nil {
				return nil, err
			}
			found.Status = status
		}
		saved, err := t.store.AddCleanupItem(ctx, *found)
		if err != nil {
			return nil, err
		}
		out := fmt.Sprintf("Cleanup footprint updated: cleanup_id=%s kind=%s status=%s target=%q", saved.ID, saved.Kind, saved.Status, saved.Target)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	case "list_cleanup":
		statusFilter := strings.ToLower(strings.TrimSpace(in.Status))
		if statusFilter == "" {
			statusFilter = "all"
		} else if statusFilter != "all" {
			var err error
			statusFilter, err = normalizeCleanupStatus(statusFilter, "all")
			if err != nil {
				return nil, fmt.Errorf("invalid cleanup status filter %q (want open|approved|cleaned|failed|skipped|all)", in.Status)
			}
		}
		items, err := t.store.ListCleanupItems(ctx, taskID, statusFilter)
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return &types.ToolResult{Output: "No target cleanup footprints recorded for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d target cleanup footprint(s):\n", len(items))
		for _, item := range items {
			fmt.Fprintf(&b, "- [%s] id=%s kind=%s target=%q", item.Status, item.ID, item.Kind, item.Target)
			if item.Detail != "" {
				fmt.Fprintf(&b, " detail=%q", item.Detail)
			}
			if item.CleanupCmd != "" {
				fmt.Fprintf(&b, " cleanup_cmd=%q", item.CleanupCmd)
			}
			b.WriteString("\n")
		}
		return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil

	default:
		return nil, fmt.Errorf("unsupported action %q (want save|list|record_cleanup|list_cleanup|update_cleanup)", in.Action)
	}
}
