package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// Platform tools let the agent write its results into the engagement workspace
// (assets, findings, facts) instead of only returning prose. They are bound to
// the chat session; the task is resolved through the session unless the caller
// passes an explicit task_id.

const (
	toolReportFinding  = "report_finding"
	toolInsertAssets   = "insert_assets"
	toolListFindings   = "list_findings"
	toolListAssets     = "list_assets"
	toolRecordFact     = "record_fact"
	toolGoalMet        = "goal_met"
	toolRecordRetest   = "record_retest"
	toolUntestedAssets = "list_untested_assets"
)

type platformToolset struct {
	service     *platform.Service
	sessionID   string
	boundTaskID string
	fleet       fleet.FleetExecutor
	pinnedNode  string
	pinnedVia   string
}

func (p *platformToolset) resolveTask(inputTaskID string) (string, error) {
	if taskID := strings.TrimSpace(inputTaskID); taskID != "" {
		return taskID, nil
	}
	if taskID := strings.TrimSpace(p.boundTaskID); taskID != "" {
		return taskID, nil
	}
	if p.service == nil {
		return "", fmt.Errorf("workspace is not available")
	}
	if strings.TrimSpace(p.sessionID) == "" {
		return "", fmt.Errorf("no task context: start a task or pass task_id")
	}
	task, err := p.service.Store().TaskForSession(context.Background(), p.sessionID)
	if err != nil {
		return "", fmt.Errorf("this session is not bound to a task; start a task first or pass task_id")
	}
	return task.ID, nil
}

// NewPlatformTools builds the workspace tools for one agent session.
func NewPlatformTools(service *platform.Service, sessionID string) []types.Tool {
	return NewPlatformToolsForTask(service, sessionID, "")
}

// NewPlatformToolsForTask binds workspace tools directly to a specific taskID
// so parallel workers never race on the single tasks.session_id column.
func NewPlatformToolsForTask(service *platform.Service, sessionID, boundTaskID string) []types.Tool {
	return NewPlatformToolsForFleet(service, sessionID, boundTaskID, nil, "", "")
}

// NewPlatformToolsForFleet binds workspace tools to a task plus optional fleet
// executor and session-pinned node/relay provenance.
func NewPlatformToolsForFleet(service *platform.Service, sessionID, boundTaskID string, fleetExec fleet.FleetExecutor, pinnedNode, pinnedVia string) []types.Tool {
	if service == nil {
		return nil
	}
	set := &platformToolset{
		service:     service,
		sessionID:   sessionID,
		boundTaskID: strings.TrimSpace(boundTaskID),
		fleet:       fleetExec,
		pinnedNode:  strings.TrimSpace(pinnedNode),
		pinnedVia:   strings.TrimSpace(pinnedVia),
	}
	return []types.Tool{
		&reportFindingTool{BaseTool: newPlatformBase(toolReportFinding,
			"Record a security finding in the engagement workspace. Call this for every meaningful issue you verify or suspect; include reproduction steps and remediation. Returns the finding id.", reportFindingSchema()), set: set},
		&insertAssetsTool{BaseTool: newPlatformBase(toolInsertAssets,
			"Insert or refresh assets (domains, IPs, URLs, services) discovered during the assessment. Deduplicated by (task,type,value).", insertAssetsSchema()), set: set},
		&listFindingsTool{BaseTool: newReadOnlyPlatformBase(toolListFindings,
			"List findings already recorded for the current task, optionally filtered by severity or status.", listSchema([]string{"severity", "status", "query"})), set: set},
		&listAssetsTool{BaseTool: newReadOnlyPlatformBase(toolListAssets,
			"List assets already recorded for the current task, optionally filtered by a search query.", listSchema([]string{"query"})), set: set},
		&recordFactTool{BaseTool: newPlatformBase(toolRecordFact,
			"Record a verified fact or observation in the task's exploration graph (for example an exposed service or a confirmed credential policy).", recordFactSchema()), set: set},
		newHTTPRequestTool(set),
		&untestedAssetsTool{BaseTool: newReadOnlyPlatformBase(toolUntestedAssets,
			"List task assets with no recorded traffic or findings yet. Use it to pick the next highest-value target instead of re-testing covered assets.", untestedAssetsSchema()), set: set},
		newAddTaskScopeTool(set),
		&recordRetestTool{BaseTool: newPlatformBase(toolRecordRetest,
			"Record a retest result for a finding (still_vulnerable|fixed|inconclusive). Updates the finding status and keeps the verification history.", recordRetestSchema()), set: set},
		&goalMetTool{BaseTool: newPlatformBase(toolGoalMet,
			"Mark the current task complete. Call this only when the engagement goal is achieved or no further high-value checks remain; include a short conclusion. Stops unattended continuation.", goalMetSchema()), set: set},
	}
}

func newPlatformBase(name, description string, schema map[string]any) *BaseTool {
	tool := NewBaseTool(name, description)
	tool.inputSchema = convertSchema(schema)
	tool.isReadOnly = false
	return tool
}

// newReadOnlyPlatformBase marks workspace read tools as read-only and safe to
// fan out in parallel alongside other read-only tools.
func newReadOnlyPlatformBase(name, description string, schema map[string]any) *BaseTool {
	tool := newPlatformBase(name, description, schema)
	tool.isReadOnly = true
	tool.isConcurrencySafe = true
	return tool
}

func listSchema(fields []string) map[string]any {
	props := map[string]any{}
	for _, field := range fields {
		props[field] = map[string]any{"type": "string"}
	}
	props["limit"] = map[string]any{"type": "integer", "description": "max rows (default 20, max 50)"}
	return map[string]any{"type": "object", "properties": props}
}

func reportFindingSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":        map[string]any{"type": "string", "description": "short finding title"},
			"severity":     map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
			"target":       map[string]any{"type": "string", "description": "host or asset the finding applies to"},
			"url":          map[string]any{"type": "string"},
			"category":     map[string]any{"type": "string", "description": "e.g. XSS, SQLi, access control, misconfiguration"},
			"confidence":   map[string]any{"type": "number", "description": "0..1"},
			"description":  map[string]any{"type": "string"},
			"impact":       map[string]any{"type": "string"},
			"reproduction": map[string]any{"type": "string"},
			"remediation":  map[string]any{"type": "string"},
			"request":      map[string]any{"type": "string", "description": "raw HTTP request or command"},
			"response":     map[string]any{"type": "string", "description": "relevant response snippet"},
			"cve":          map[string]any{"type": "string"},
			"cvss":         map[string]any{"type": "number"},
			"evidence_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional evidence ids supporting this finding",
			},
			"artifact_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional cold artifact ids to bind as evidence for this finding",
			},
			"node": map[string]any{"type": "string", "description": "optional fleet node provenance where this finding was verified"},
			"via":  map[string]any{"type": "string", "description": "optional relay node provenance used to reach the target"},
		},
		"required": []string{"title", "severity"},
	}
}

func insertAssetsSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"assets": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"type":       map[string]any{"type": "string", "enum": []string{"domain", "ip", "url", "service", "endpoint", "app"}},
						"value":      map[string]any{"type": "string"},
						"url":        map[string]any{"type": "string"},
						"ip":         map[string]any{"type": "string"},
						"port":       map[string]any{"type": "integer"},
						"title":      map[string]any{"type": "string"},
						"statusCode": map[string]any{"type": "integer"},
						"tech":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
					"required": []string{"type", "value"},
				},
			},
			"node": map[string]any{"type": "string", "description": "optional fleet node provenance that discovered these assets"},
			"via":  map[string]any{"type": "string", "description": "optional relay node provenance"},
		},
		"required": []string{"assets"},
	}
}

func untestedAssetsSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"limit": map[string]any{"type": "integer", "description": "max assets to list (default 20)"},
		},
	}
}

func recordRetestSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"finding_id": map[string]any{"type": "string"},
			"result":     map[string]any{"type": "string", "enum": []string{"still_vulnerable", "fixed", "inconclusive"}},
			"note":       map[string]any{"type": "string"},
			"traffic_id": map[string]any{"type": "string", "description": "optional traffic record proving the result"},
		},
		"required": []string{"finding_id", "result"},
	}
}

func goalMetSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary": map[string]any{"type": "string", "description": "what was verified, what remains, and the overall conclusion"},
		},
		"required": []string{"summary"},
	}
}

func recordFactSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":  map[string]any{"type": "string"},
			"detail": map[string]any{"type": "string"},
		},
		"required": []string{"title"},
	}
}

// ---------------------------------------------------------------------------

type reportFindingTool struct {
	*BaseTool
	set *platformToolset
}

func (t *reportFindingTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID       string   `json:"task_id"`
		Title        string   `json:"title"`
		Severity     string   `json:"severity"`
		Target       string   `json:"target"`
		URL          string   `json:"url"`
		Category     string   `json:"category"`
		Confidence   float64  `json:"confidence"`
		Description  string   `json:"description"`
		Impact       string   `json:"impact"`
		Reproduction string   `json:"reproduction"`
		Remediation  string   `json:"remediation"`
		Request      string   `json:"request"`
		Response     string   `json:"response"`
		CVE          string   `json:"cve"`
		CVSS         float64  `json:"cvss"`
		EvidenceIDs  []string `json:"evidence_ids"`
		ArtifactIDs  []string `json:"artifact_ids"`
		Node         string   `json:"node,omitempty"`
		Via          string   `json:"via,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	graph := t.set.service.Store()
	knownEvidence := map[string]bool{}
	if existingEv, lerr := graph.ListEvidence(ctx, taskID, "", 1000); lerr == nil {
		for _, item := range existingEv {
			knownEvidence[item.ID] = true
		}
	}
	var resolvedEvidenceIDs []string
	var skippedRefs []string
	artCandidates := append([]string(nil), input.ArtifactIDs...)
	for _, rawID := range uniqueStrings(nil, input.EvidenceIDs...) {
		switch {
		case strings.HasPrefix(rawID, "art_"):
			artCandidates = append(artCandidates, rawID)
		case strings.HasPrefix(rawID, "trf_"):
			if tr, terr := graph.GetTraffic(ctx, rawID); terr == nil && tr.TaskID == taskID {
				claim := firstNonEmptyString(input.Impact, input.Title)
				ev := platform.BuildTrafficEvidence(tr, platform.EvidenceCategoryFindingProof, "", claim, "")
				if ev.RuntimeID == "" {
					ev.RuntimeID, ev.ViaRuntimeID = canonicalProvenance(ctx, graph, input.Node, input.Via, t.set.pinnedNode, t.set.pinnedVia)
				}
				if id, ok := dedupeEvidenceID(ctx, graph, taskID, ev); ok {
					resolvedEvidenceIDs = uniqueStrings(resolvedEvidenceIDs, id)
					continue
				}
				if added, eerr := graph.AddEvidence(ctx, ev); eerr == nil {
					resolvedEvidenceIDs = uniqueStrings(resolvedEvidenceIDs, added.ID)
					continue
				}
			}
			skippedRefs = append(skippedRefs, rawID)
		default:
			if knownEvidence[rawID] {
				resolvedEvidenceIDs = uniqueStrings(resolvedEvidenceIDs, rawID)
			} else {
				skippedRefs = append(skippedRefs, rawID)
			}
		}
	}
	if len(artCandidates) > 0 {
		artEvidenceIDs, aerr := ensureEvidenceForArtifacts(ctx, graph, taskID, uniqueStrings(nil, artCandidates...), "Finding: "+input.Title, input.Target)
		if aerr != nil {
			return nil, aerr
		}
		resolvedEvidenceIDs = uniqueStrings(resolvedEvidenceIDs, artEvidenceIDs...)
	}
	rtNode, rtVia := canonicalProvenance(ctx, graph, input.Node, input.Via, t.set.pinnedNode, t.set.pinnedVia)
	target := strings.TrimSpace(input.Target)
	if target == "" && strings.TrimSpace(input.URL) != "" {
		if u, uerr := url.Parse(strings.TrimSpace(input.URL)); uerr == nil && u.Host != "" {
			target = u.Host
		} else {
			target = strings.TrimSpace(input.URL)
		}
	}
	finding, err := graph.CreateFinding(ctx, platform.Finding{
		TaskID: taskID, Title: input.Title, Severity: input.Severity, Target: target,
		URL: input.URL, Category: input.Category, Confidence: input.Confidence,
		Description: input.Description, Impact: input.Impact, Reproduction: input.Reproduction,
		Remediation: input.Remediation, Request: input.Request, Response: input.Response,
		CVE: input.CVE, CVSS: input.CVSS, Source: "agent", Tool: target,
		RuntimeID: rtNode, ViaRuntimeID: rtVia,
	})
	if err != nil {
		return nil, err
	}
	for _, evidenceID := range resolvedEvidenceIDs {
		if err := graph.LinkEvidence(ctx, platform.EvidenceLink{
			EvidenceID: evidenceID,
			TargetKind: "finding",
			TargetID:   finding.ID,
			Relation:   "supports",
			CreatedBy:  "agent",
		}); err != nil {
			return nil, err
		}
	}
	// Auto-materialize a finding_proof card when no evidence was resolved but the
	// finding carries inline PoC/HTTP data.
	if len(resolvedEvidenceIDs) == 0 && (strings.TrimSpace(input.Request) != "" || strings.TrimSpace(input.Response) != "" || strings.TrimSpace(input.Reproduction) != "") {
		claim := firstNonEmptyString(input.Impact, input.Title)
		kind := platform.EvidenceNote
		content := strings.TrimSpace(input.Request)
		if content == "" {
			content = strings.TrimSpace(input.Response)
		}
		if content == "" {
			content = strings.TrimSpace(input.Reproduction)
		}
		var meta *platform.EvidenceMeta
		if strings.TrimSpace(input.Request) != "" || strings.TrimSpace(input.Response) != "" {
			kind = platform.EvidenceHTTP
			meta = &platform.EvidenceMeta{HTTP: &platform.EvidenceHTTPMeta{
				URL:          strings.TrimSpace(input.URL),
				RequestBody:  strings.TrimSpace(input.Request),
				ResponseBody: strings.TrimSpace(input.Response),
				Highlight:    strings.TrimSpace(input.Response),
			}}
		} else if strings.TrimSpace(input.Reproduction) != "" {
			kind = platform.EvidenceCommand
			meta = &platform.EvidenceMeta{Command: &platform.EvidenceCommandMeta{
				Command:   strings.TrimSpace(input.Reproduction),
				Output:    strings.TrimSpace(input.Response),
				Highlight: strings.TrimSpace(input.Response),
			}}
		}
		if ev, eerr := graph.AddEvidence(ctx, platform.Evidence{
			TaskID: taskID, Kind: kind, Category: platform.EvidenceCategoryFindingProof,
			Title: input.Title, Claim: claim, ReproCmd: strings.TrimSpace(input.Reproduction),
			Content: content, Meta: meta, SourceTool: "report_finding",
			FindingID: finding.ID, RuntimeID: rtNode, ViaRuntimeID: rtVia, Trust: platform.TrustTarget,
		}); eerr == nil {
			_ = graph.LinkEvidence(ctx, platform.EvidenceLink{EvidenceID: ev.ID, TargetKind: "finding", TargetID: finding.ID, Relation: "supports", CreatedBy: "agent"})
		}
	}
	if nodes, gerr := graph.GetGraph(ctx, taskID); gerr == nil {
		node, nerr := graph.UpsertGraphNode(ctx, platform.GraphNode{
			TaskID: taskID, Kind: platform.NodeFinding, Title: finding.Title, Status: finding.Status,
			RuntimeID: rtNode, ViaRuntimeID: rtVia,
			Payload: map[string]any{"findingId": finding.ID, "severity": finding.Severity},
		})
		if nerr == nil {
			for _, candidate := range nodes.Nodes {
				if candidate.Kind == platform.NodeGoal {
					_ = graph.AddGraphEdge(ctx, platform.GraphEdge{TaskID: taskID, Src: candidate.ID, Dst: node.ID, Rel: platform.EdgeYields})
					break
				}
			}
		}
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityFinding, Title: "Agent 记录发现：" + finding.Title,
		Detail: finding.Target, Payload: map[string]any{"findingId": finding.ID, "severity": finding.Severity},
	})
	t.set.service.NotifyFinding(ctx, finding)
	output := fmt.Sprintf("Finding recorded: %s (%s, id=%s)", finding.Title, finding.Severity, finding.ID)
	if len(skippedRefs) > 0 {
		output += fmt.Sprintf(" [ignored non-evidence refs: %s]", strings.Join(skippedRefs, ", "))
	}
	if similar, serr := t.set.service.Store().FindSimilarFindings(ctx, finding.ID, 5); serr == nil && len(similar) > 0 {
		output += "\nPossible duplicates (ask the operator to merge if confirmed):"
		for _, item := range similar {
			output += fmt.Sprintf("\n- %s [%s] %s", item.ID, item.Severity, item.Title)
		}
	}
	return &types.ToolResult{Output: output, ToolUseID: toolCtx.ToolUseId}, nil
}

type insertAssetsTool struct {
	*BaseTool
	set *platformToolset
}

func (t *insertAssetsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
		Node   string `json:"node,omitempty"`
		Via    string `json:"via,omitempty"`
		Assets []struct {
			Type       string   `json:"type"`
			Value      string   `json:"value"`
			URL        string   `json:"url"`
			IP         string   `json:"ip"`
			Port       int      `json:"port"`
			Title      string   `json:"title"`
			StatusCode int      `json:"statusCode"`
			Tech       []string `json:"tech"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	inserted := 0
	var lines []string
	rtNode, rtVia := canonicalProvenance(ctx, t.set.service.Store(), input.Node, input.Via, t.set.pinnedNode, t.set.pinnedVia)
	for _, item := range input.Assets {
		asset, uerr := t.set.service.Store().UpsertAsset(ctx, platform.Asset{
			TaskID: taskID, Type: item.Type, Value: item.Value, URL: item.URL, IP: item.IP,
			Port: item.Port, Title: item.Title, StatusCode: item.StatusCode, Tech: item.Tech,
			Source: "agent", RuntimeID: rtNode, ViaRuntimeID: rtVia,
		})
		if uerr != nil {
			lines = append(lines, fmt.Sprintf("failed %s: %v", item.Value, uerr))
			continue
		}
		inserted++
		lines = append(lines, fmt.Sprintf("%s %s (id=%s)", asset.Type, asset.Value, asset.ID))
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityAsset, Title: fmt.Sprintf("Agent 记录 %d 个资产", inserted),
	})
	return &types.ToolResult{
		Output:    fmt.Sprintf("Upserted %d asset(s):\n%s", inserted, strings.Join(lines, "\n")),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

type listFindingsTool struct {
	*BaseTool
	set *platformToolset
}

func (t *listFindingsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID   string `json:"task_id"`
		Severity string `json:"severity"`
		Status   string `json:"status"`
		Query    string `json:"query"`
		Limit    int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &input)
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	findings, err := t.set.service.Store().ListFindings(ctx, platform.FindingFilter{
		TaskID: taskID, Severity: input.Severity, Status: input.Status, Query: input.Query, Limit: input.Limit,
	})
	if err != nil {
		return nil, err
	}
	if len(findings) == 0 {
		return &types.ToolResult{Output: "No findings recorded for this task yet.", ToolUseID: toolCtx.ToolUseId}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d finding(s):\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "- [%s] %s | %s | %s | id=%s\n", f.Severity, f.Title, f.Status, f.Target, f.ID)
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolCtx.ToolUseId}, nil
}

type listAssetsTool struct {
	*BaseTool
	set *platformToolset
}

func (t *listAssetsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
		Query  string `json:"query"`
		Limit  int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &input)
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	assets, err := t.set.service.Store().ListAssets(ctx, taskID, input.Query, input.Limit)
	if err != nil {
		return nil, err
	}
	if len(assets) == 0 {
		return &types.ToolResult{Output: "No assets recorded for this task yet.", ToolUseID: toolCtx.ToolUseId}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d asset(s):\n", len(assets))
	for _, a := range assets {
		value := a.Value
		if a.URL != "" {
			value = a.URL
		}
		fmt.Fprintf(&b, "- [%s] %s | %s | %d\n", a.Type, value, a.Title, a.StatusCode)
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolCtx.ToolUseId}, nil
}

type recordFactTool struct {
	*BaseTool
	set *platformToolset
}

func (t *recordFactTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(input.Title) == "" {
		return nil, fmt.Errorf("title is required")
	}
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	node, err := t.set.service.Store().UpsertGraphNode(ctx, platform.GraphNode{
		TaskID: taskID, Kind: platform.NodeFact, Title: input.Title,
		Payload: map[string]any{"detail": input.Detail},
	})
	if err != nil {
		return nil, err
	}
	if graph, gerr := t.set.service.Store().GetGraph(ctx, taskID); gerr == nil {
		for _, candidate := range graph.Nodes {
			if candidate.Kind == platform.NodeGoal {
				_ = t.set.service.Store().AddGraphEdge(ctx, platform.GraphEdge{TaskID: taskID, Src: candidate.ID, Dst: node.ID, Rel: platform.EdgeDerivedFrom})
				break
			}
		}
	}
	return &types.ToolResult{Output: fmt.Sprintf("Fact recorded: %s (id=%s)", input.Title, node.ID), ToolUseID: toolCtx.ToolUseId}, nil
}

type goalMetTool struct {
	*BaseTool
	set *platformToolset
}

func (t *goalMetTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID  string `json:"task_id"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	verdict, gerr := t.set.service.Store().EvaluateGoalGate(ctx, taskID)
	if gerr == nil && verdict.TotalRequired > 0 && !verdict.Allowed {
		var reasons []string
		if len(verdict.Blockers) > 0 {
			reasons = append(reasons, "blockers: "+strings.Join(verdict.Blockers, "; "))
		}
		if len(verdict.Remaining) > 0 {
			var unmet []string
			for _, c := range verdict.Remaining {
				unmet = append(unmet, fmt.Sprintf("[%s] %s: %s", c.Status, c.ID, c.Statement))
			}
			reasons = append(reasons, "unmet criteria: "+strings.Join(unmet, "; "))
		}
		reasons = append(reasons, "Action: link supporting evidence via record_evidence, then manage_criteria(action=\"upsert_criterion\", status=\"verified\", evidence_ids=[...]); or report partial/blocked status to the operator instead of calling goal_met")
		return nil, fmt.Errorf("goal_met blocked by unverified criteria (%d/%d required verified; recommended=%s): %s",
			verdict.VerifiedRequired, verdict.TotalRequired, verdict.RecommendedStatus, strings.Join(reasons, "; "))
	}
	if _, err := t.set.service.Store().SetTaskStatus(ctx, taskID, platform.TaskDone); err != nil {
		return nil, err
	}
	_ = t.set.service.Store().SetTaskAutoRun(ctx, taskID, false)
	summary := strings.TrimSpace(input.Summary)
	if summary == "" {
		summary = "agent reported the engagement goal as met"
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityTask, Title: "目标达成，任务结束",
		Detail: summary, Payload: map[string]any{"source": "goal_met"},
	})
	t.set.service.NotifyTaskDone(ctx, taskID, summary)
	return &types.ToolResult{
		Output:    "Task marked done. Unattended continuation stopped.",
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

type recordRetestTool struct {
	*BaseTool
	set *platformToolset
}

func (t *recordRetestTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		FindingID string `json:"finding_id"`
		Result    string `json:"result"`
		Note      string `json:"note"`
		TrafficID string `json:"traffic_id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(input.FindingID) == "" {
		return nil, fmt.Errorf("finding_id is required")
	}
	taskID, err := t.set.resolveTask("")
	if err != nil {
		return nil, err
	}
	finding, err := t.set.service.Store().GetFinding(ctx, input.FindingID)
	if err != nil {
		return nil, err
	}
	if finding.TaskID != taskID {
		return nil, fmt.Errorf("finding %s does not belong to the current task", finding.ID)
	}
	record, updated, err := t.set.service.Store().AddRetest(ctx, finding.ID, input.Result, input.Note, input.TrafficID)
	if err != nil {
		return nil, err
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityFinding, Title: "Agent 复测：" + updated.Title,
		Detail:  record.Status + " " + record.Note,
		Payload: map[string]any{"findingId": updated.ID, "retestId": record.ID, "result": record.Status},
	})
	return &types.ToolResult{
		Output: fmt.Sprintf("Retest recorded for %s: %s -> finding status %s (retests=%d)",
			updated.Title, record.Status, updated.Status, updated.RetestCount),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

type untestedAssetsTool struct {
	*BaseTool
	set *platformToolset
}

func (t *untestedAssetsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
		Limit  int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &input)
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	coverage, err := t.set.service.Store().TaskCoverage(ctx, taskID)
	if err != nil {
		return nil, err
	}
	limit := input.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Coverage: %d/%d assets touched (%.0f%%), %d untested.\n",
		coverage.Tested, coverage.Total, coverage.Ratio*100, coverage.Untested)
	if coverage.Untested == 0 {
		b.WriteString("Every recorded asset already has traffic or a finding.")
		return &types.ToolResult{Output: b.String(), ToolUseID: toolCtx.ToolUseId}, nil
	}
	b.WriteString("Untested assets:\n")
	shown := 0
	for _, asset := range coverage.UntestedAssets {
		if shown >= limit {
			break
		}
		value := asset.URL
		if value == "" {
			value = asset.Value
		}
		source := asset.Source
		if source == "" {
			source = "-"
		}
		fmt.Fprintf(&b, "- [%s] %s (%s, source=%s)\n", asset.Type, value, asset.Title, source)
		shown++
	}
	if coverage.Untested > shown {
		fmt.Fprintf(&b, "... %d more\n", coverage.Untested-shown)
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolCtx.ToolUseId}, nil
}
