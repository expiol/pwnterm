package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

// Platform tools let the agent write its results into the engagement workspace
// (assets, findings, facts) instead of only returning prose. They are bound to
// the chat session; the task is resolved through the session unless the caller
// passes an explicit task_id.

const (
	toolReportFinding      = "report_finding"
	toolInsertAssets       = "insert_assets"
	toolListFindings       = "list_findings"
	toolMergeFindings      = "merge_findings"
	toolListAssets         = "list_assets"
	toolRecordFact         = "record_fact"
	toolGoalMet            = "goal_met"
	toolRecordRetest       = "record_retest"
	toolUntestedAssets     = "list_untested_assets"
	toolSearchWorkerTraces = platform.WorkerTraceSearchToolName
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
			"Record a finding in the engagement workspace as an unverified candidate by default. Inline request/response/reproduction are untrusted narrative fields and never become evidence. Only real evidence referenced via evidence_ids/artifact_ids (evd_/trf_/art_) can support the finding; real evidence alone still yields a candidate, and only evidence verified by a deterministic_rule oracle or operator promotes it to verified. claim_type/quote/control_request/control_evidence_ids drive evidence sufficiency: a provided quote must appear verbatim in bound evidence, and high/critical authz/authn claims require a quote plus bound control evidence. Returns the finding id and verification/proof level.", reportFindingSchema()), set: set},
		&insertAssetsTool{BaseTool: newPlatformBase(toolInsertAssets,
			"Insert or refresh assets (domains, IPs, URLs, services) discovered during the assessment. Deduplicated by (task,type,value).", insertAssetsSchema()), set: set},
		&listFindingsTool{BaseTool: newReadOnlyPlatformBase(toolListFindings,
			"List findings already recorded for the current task, optionally filtered by severity or status.", listSchema([]string{"severity", "status", "query"})), set: set},
		&mergeFindingsTool{BaseTool: newPlatformBase(toolMergeFindings,
			"Merge duplicate findings on the current task into one primary finding. Marks duplicate findings status=duplicate with merged_into=primary, moves legacy evidence and modern evidence_links to the primary, and records an audit topology event. Use only when you confirmed the findings share the same root cause/endpoint; prefer the older or confirmed finding as primary. Cross-task merges, fixed/false_positive mergers, and merging a confirmed finding into a candidate primary are rejected. The duplicate rows are retained for audit; merging is not a delete.", mergeFindingsSchema()), set: set},
		&listAssetsTool{BaseTool: newReadOnlyPlatformBase(toolListAssets,
			"List assets already recorded for the current task, optionally filtered by a search query.", listSchema([]string{"query"})), set: set},
		newSearchWorkerTracesTool(set),
		&recordFactTool{BaseTool: newPlatformBase(toolRecordFact,
			"Record a verified fact or observation in the task's exploration graph (for example an exposed service or a confirmed credential policy).", recordFactSchema()), set: set},
		newHTTPRequestTool(set),
		&untestedAssetsTool{BaseTool: newReadOnlyPlatformBase(toolUntestedAssets,
			"List task assets with no recorded traffic or findings yet. Use it to pick the next highest-value target instead of re-testing covered assets. When OpenAPI endpoint assets exist it also reports endpoint×role coverage (documented method+path template × registered roles+unauth): tested/untested/blocked/excluded cells so you can see which role still needs a request.", untestedAssetsSchema()), set: set},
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

func mergeFindingsSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"primary_finding_id": map[string]any{"type": "string", "description": "canonical finding to keep (prefer the older or already confirmed finding)"},
			"duplicate_finding_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "one or more same-task duplicate finding IDs to merge into the primary",
			},
		},
		"required":             []string{"primary_finding_id", "duplicate_finding_ids"},
		"additionalProperties": false,
	}
}

func reportFindingSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title":           map[string]any{"type": "string", "description": "short finding title"},
			"severity":        map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
			"target":          map[string]any{"type": "string", "description": "host or asset the finding applies to"},
			"url":             map[string]any{"type": "string"},
			"category":        map[string]any{"type": "string", "description": "e.g. XSS, SQLi, access control, misconfiguration"},
			"confidence":      map[string]any{"type": "number", "description": "0..1"},
			"description":     map[string]any{"type": "string"},
			"impact":          map[string]any{"type": "string"},
			"reproduction":    map[string]any{"type": "string", "description": "untrusted finding narrative; not evidence and never promoted to trusted evidence"},
			"remediation":     map[string]any{"type": "string"},
			"request":         map[string]any{"type": "string", "description": "untrusted finding narrative (not evidence): raw HTTP request or command"},
			"response":        map[string]any{"type": "string", "description": "untrusted finding narrative (not evidence): relevant response snippet"},
			"cve":             map[string]any{"type": "string"},
			"cvss":            map[string]any{"type": "number"},
			"cvss_vector":     map[string]any{"type": "string", "description": "optional 8-metric CVSS v3.1 Base vector (e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N); deterministically computes cvss score and aligns severity"},
			"counterevidence": map[string]any{"type": "string", "description": "optional negative controls or benign explanations tested and ruled out"},
			"assumptions":     map[string]any{"type": "string", "description": "optional environmental or authorization assumptions this claim depends on"},
			"claim_type": map[string]any{
				"type":        "string",
				"enum":        []string{"authz", "authn", "injection", "file_read", "rce", "ssrf", "info_disclosure", "misconfig", "other"},
				"description": "Claim class for evidence sufficiency. authz/authn high/critical findings require a verbatim quote and bound control evidence (e.g. baseline/other-role request); BOLA/IDOR/BFLA map to authz.",
			},
			"quote": map[string]any{
				"type":        "string",
				"description": "Optional verbatim excerpt from the bound evidence that proves the claim. When provided it must appear in a bound traffic/artifact/evidence body (decoded); a mismatch is rejected.",
			},
			"control_request": map[string]any{
				"type":        "string",
				"description": "Optional description of the control/baseline request (for example unauthenticated/other-role request or negative control). Required for authz/authn claims when no control_evidence_ids are bound.",
			},
			"control_evidence_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional task-owned evidence/traffic/artifact IDs for the control request. For high/critical authz/authn claims at least one real TrustTarget control evidence is required for verification; control evidence is not treated as supporting evidence.",
			},
			"evidence_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional real evidence ids supporting this finding: existing evd_ ids or trf_ traffic ids from this task (trf_ becomes real evidence). Real evidence alone = unverified candidate; only deterministic_rule/operator verification yields verified.",
			},
			"artifact_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional real artifact ids (art_/existing artifact id) to bind as evidence for this finding; still a candidate until trusted verification",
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
			"title":            map[string]any{"type": "string"},
			"detail":           map[string]any{"type": "string"},
			"evidence_ref":     map[string]any{"type": "string", "description": "Optional task-owned trf_*, art_*, or evd_* reference anchoring this fact as verified_fact (without a real reference it is stored as unverified_claim)."},
			"observed_literal": map[string]any{"type": "string", "description": "Optional exact substring that must appear inside evidence_ref's captured payload; rejects fabricated claims when absent."},
		},
		"required": []string{"title"},
	}
}

// ---------------------------------------------------------------------------

type reportFindingTool struct {
	*BaseTool
	set *platformToolset
}

// flexFloat64 accepts either a JSON number or a numeric JSON string. Models
// sometimes emit scores such as "cvss":"5.3" even when the schema says number;
// rejecting that wastes a turn without improving validation, because the value
// is still parsed and range-checked by the same downstream code.
type flexFloat64 float64

func (f *flexFloat64) UnmarshalJSON(raw []byte) error {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		*f = 0
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		text = strings.TrimSpace(s)
		if text == "" {
			*f = 0
			return nil
		}
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return fmt.Errorf("expected number, got %s", string(raw))
	}
	*f = flexFloat64(v)
	return nil
}

func (t *reportFindingTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID             string          `json:"task_id"`
		Title              string          `json:"title"`
		Severity           string          `json:"severity"`
		Target             string          `json:"target"`
		URL                string          `json:"url"`
		Category           string          `json:"category"`
		Confidence         flexFloat64     `json:"confidence"`
		Description        string          `json:"description"`
		Impact             string          `json:"impact"`
		Reproduction       string          `json:"reproduction"`
		Remediation        string          `json:"remediation"`
		Request            string          `json:"request"`
		Response           string          `json:"response"`
		CVE                string          `json:"cve"`
		CVSS               flexFloat64     `json:"cvss"`
		CVSSVector         string          `json:"cvss_vector"`
		Counterevidence    json.RawMessage `json:"counterevidence"`
		Assumptions        json.RawMessage `json:"assumptions"`
		ClaimType          string          `json:"claim_type"`
		Quote              string          `json:"quote"`
		ControlRequest     string          `json:"control_request"`
		ControlEvidenceIDs []string        `json:"control_evidence_ids"`
		EvidenceIDs        []string        `json:"evidence_ids"`
		ArtifactIDs        []string        `json:"artifact_ids"`
		Node               string          `json:"node,omitempty"`
		Via                string          `json:"via,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if vec := strings.TrimSpace(input.CVSSVector); vec != "" {
		computedScore, computedSev, normVec, verr := verify.ParseCVSS31(vec)
		if verr != nil {
			return nil, fmt.Errorf("invalid cvss_vector: %w", verr)
		}
		input.CVSS = flexFloat64(computedScore)
		input.Severity = computedSev
		if strings.TrimSpace(input.Description) == "" {
			input.Description = "CVSS Vector: " + normVec
		} else if !strings.Contains(input.Description, normVec) {
			input.Description = strings.TrimSpace(input.Description) + "\n\nCVSS Vector: " + normVec
		}
	}
	counterText, cerr := decodeFlexibleNotesField(input.Counterevidence)
	if cerr != nil {
		return nil, fmt.Errorf("invalid counterevidence: %w", cerr)
	}
	assumptionsText, aerr2 := decodeFlexibleNotesField(input.Assumptions)
	if aerr2 != nil {
		return nil, fmt.Errorf("invalid assumptions: %w", aerr2)
	}
	claimType := ""
	if strings.TrimSpace(input.ClaimType) != "" {
		normalized, claimOK := platform.NormalizeClaimType(input.ClaimType)
		if !claimOK {
			return nil, fmt.Errorf("invalid claim_type %q", input.ClaimType)
		}
		claimType = normalized
	}
	taskID, err := t.set.resolveTask(input.TaskID)
	if err != nil {
		return nil, err
	}
	graph := t.set.service.Store()
	knownEvidence := map[string]bool{}
	evidenceTrust := map[string]string{}
	if existingEv, lerr := graph.ListEvidence(ctx, taskID, "", 1000); lerr == nil {
		for _, item := range existingEv {
			knownEvidence[item.ID] = true
			evidenceTrust[item.ID] = item.Trust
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
	var controlEvidenceIDs, skippedControl []string
	var controlArtCandidates []string
	for _, rawID := range uniqueStrings(nil, input.ControlEvidenceIDs...) {
		switch {
		case strings.HasPrefix(rawID, "art_"):
			controlArtCandidates = append(controlArtCandidates, rawID)
		case strings.HasPrefix(rawID, "trf_"):
			if tr, terr := graph.GetTraffic(ctx, rawID); terr == nil && tr.TaskID == taskID {
				ev := platform.BuildTrafficEvidence(tr, platform.EvidenceCategoryControlVerified, "", "Control request for: "+input.Title, "")
				if ev.RuntimeID == "" {
					ev.RuntimeID, ev.ViaRuntimeID = rtNode, rtVia
				}
				if id, ok := dedupeEvidenceID(ctx, graph, taskID, ev); ok {
					controlEvidenceIDs = uniqueStrings(controlEvidenceIDs, id)
					continue
				}
				if added, eerr := graph.AddEvidence(ctx, ev); eerr == nil {
					controlEvidenceIDs = uniqueStrings(controlEvidenceIDs, added.ID)
					continue
				}
			}
			skippedControl = append(skippedControl, rawID)
		default:
			if knownEvidence[rawID] {
				controlEvidenceIDs = uniqueStrings(controlEvidenceIDs, rawID)
			} else {
				skippedControl = append(skippedControl, rawID)
			}
		}
	}
	if len(controlArtCandidates) > 0 {
		controlArtEvidenceIDs, aerr := ensureEvidenceForArtifacts(ctx, graph, taskID, uniqueStrings(nil, controlArtCandidates...), "Control for: "+input.Title, target)
		if aerr != nil {
			return nil, aerr
		}
		controlEvidenceIDs = uniqueStrings(controlEvidenceIDs, controlArtEvidenceIDs...)
	}
	if len(skippedControl) > 0 {
		skippedRefs = append(skippedRefs, skippedControl...)
	}
	if quote := strings.TrimSpace(input.Quote); quote != "" {
		matched := false
		for _, id := range resolvedEvidenceIDs {
			if _, _, _, qerr := graph.VerifyFactProvenance(ctx, taskID, id, quote); qerr == nil {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("quote not found verbatim in bound supporting evidence; bind the real traffic/artifact or correct the quote")
		}
	}
	finding, err := graph.CreateFinding(ctx, platform.Finding{
		TaskID: taskID, Title: input.Title, Severity: input.Severity, Target: target,
		URL: input.URL, Category: input.Category, Confidence: float64(input.Confidence),
		Description: input.Description, Impact: input.Impact, Reproduction: input.Reproduction,
		Remediation: input.Remediation, Request: input.Request, Response: input.Response,
		CVE: input.CVE, CVSS: float64(input.CVSS), Source: "agent", Tool: target,
		Counterevidence: counterText, Assumptions: assumptionsText,
		ClaimType: claimType, Quote: strings.TrimSpace(input.Quote),
		ControlRequest: strings.TrimSpace(input.ControlRequest), ControlEvidenceIDs: controlEvidenceIDs,
		RuntimeID: rtNode, ViaRuntimeID: rtVia,
		// P0-0: a new finding starts as an unverified candidate. Inline
		// model-authored text never mints server-trusted evidence; the status is
		// promoted to confirmed only when the linked real evidence carries a
		// trusted deterministic_rule/operator verification (checked below).
		Status: platform.FindingCandidate,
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
	// P0-0: deliberately NO auto-materialization of inline PoC/HTTP text into
	// TrustTarget evidence. Inline request/response/reproduction stay on the
	// finding as untrusted narrative fields; only explicit evd_/trf_/art_ refs
	// resolved above (real same-task evidence) may support the finding.

	truth, terr := graph.EvaluateFindingVerification(ctx, finding)
	if terr != nil {
		truth = platform.FindingVerification{
			FindingID: finding.ID, Level: platform.VerificationCandidate,
			Reason: "verification evaluation failed: " + terr.Error(),
		}
	}
	if truth.Verified {
		finding.Status = platform.FindingConfirmed
		updated, uerr := graph.UpdateFinding(ctx, finding)
		if uerr != nil {
			return nil, fmt.Errorf("finding %s is verified but status promotion failed: %w", finding.ID, uerr)
		}
		finding = updated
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
	activityTitle := "Agent 记录候选发现（未验证）：" + finding.Title
	if truth.Verified {
		activityTitle = "Agent 记录已验证发现：" + finding.Title
	}
	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityFinding, Title: activityTitle,
		Detail: finding.Target, Payload: map[string]any{
			"findingId": finding.ID, "severity": finding.Severity, "verification": truth.Level,
			"proof_level": truth.ProofLevel, "quote_verified": truth.QuoteVerified, "control_verified": truth.ControlVerified,
		},
	})
	t.set.service.NotifyFinding(ctx, finding)
	var output string
	if truth.Verified {
		output = fmt.Sprintf("Verified finding recorded: %s (%s, id=%s, status=%s, verification=verified, proofLevel=%s, evidence=%s, verifiedBy=%s)",
			finding.Title, finding.Severity, finding.ID, finding.Status,
			truth.ProofLevel, strings.Join(truth.VerifiedEvidenceIDs, ","), strings.Join(truth.VerifiedBy, ","))
	} else {
		output = fmt.Sprintf("Candidate finding recorded (UNVERIFIED — not a confirmed finding): %s (%s, id=%s, status=%s, verification=candidate). Reason: %s.",
			finding.Title, finding.Severity, finding.ID, finding.Status, truth.Reason)
		if len(resolvedEvidenceIDs) > 0 {
			output += fmt.Sprintf(" Linked real evidence (not trusted-verified): %s.", strings.Join(resolvedEvidenceIDs, ", "))
		} else {
			output += " No real evidence was linked; inline request/response/reproduction are stored only as untrusted finding fields."
		}
		output += " It appears only in the report appendix until supporting evidence is verified by a deterministic_rule oracle or operator via evidence_verifications."
	}
	if len(skippedRefs) > 0 {
		output += fmt.Sprintf(" [ignored non-evidence refs: %s]", strings.Join(skippedRefs, ", "))
	}
	hasRealEvidence := false
	for _, id := range truth.SupportingEvidenceIDs {
		trust, ok := evidenceTrust[id]
		if !ok {
			if ev, gerr := graph.GetEvidence(ctx, id); gerr == nil {
				trust = ev.Trust
			}
		}
		if trust == platform.TrustTarget {
			hasRealEvidence = true
			break
		}
	}
	if !truth.Verified {
		// Keep the verification authority unchanged: these hints only tell the
		// model which real evidence or oracle call can advance the candidate.
		// Nothing here binds evidence or promotes the finding.
		if len(truth.VerifiedEvidenceIDs) == 0 {
			if missing := missingAuthzSufficiency(finding, truth); len(missing) > 0 {
				output += " Missing for verification: " + strings.Join(missing, "; ") + "."
			}
		}
		if hasRealEvidence {
			output += candidateOracleNextStep(finding)
		} else {
			output += " Next step: bind a real exchange first with record_evidence traffic_id=trf_... (or capture one with raw_http_request), then verify with run_oracle or operator verification; inline request/response/reproduction narrative is not evidence and never promotes a candidate."
			if target != "" {
				// Surface existing same-task traffic without linking it automatically.
				// The model can bind a real exchange explicitly with record_evidence,
				// which is the same trust path used after a separate traffic_search.
				hintHost := target
				if u, uerr := url.Parse(target); uerr == nil && u.Host != "" {
					hintHost = u.Host
				}
				if rows, terr := graph.ListTraffic(ctx, platform.TrafficFilter{TaskID: taskID, Host: hintHost, Limit: 50}); terr == nil && len(rows) > 0 {
					rows = rankTrafficHints(rows, finding.URL, 5)
					output += "\nRecorded traffic that may support this finding (bind explicitly with record_evidence traffic_id=trf_...):"
					for _, tr := range rows {
						output += fmt.Sprintf("\n- %s %s %s -> %d", tr.ID, tr.Method, tr.URL, tr.StatusCode)
					}
				}
			}
		}
	}
	if similar, serr := t.set.service.Store().FindSimilarFindings(ctx, finding.ID, 5); serr == nil && len(similar) > 0 {
		output += "\nPossible duplicate findings (same target/url/title). If you confirmed they share the same root cause, consolidate them now instead of leaving parallel rows:"
		for _, item := range similar {
			output += fmt.Sprintf("\n- %s [%s] %s", item.ID, item.Severity, item.Title)
		}
		output += fmt.Sprintf("\nIf confirmed, load it with ToolSearch(\"merge_findings\") if needed, then call merge_findings(primary_finding_id=<older_or_confirmed_id>, duplicate_finding_ids=[... including %s if it is the duplicate]).", finding.ID)
	}
	return &types.ToolResult{Output: output, ToolUseID: toolCtx.ToolUseId}, nil
}

func isMergeableFindingStatus(status string) bool {
	switch strings.TrimSpace(status) {
	case platform.FindingCandidate, platform.FindingOpen, platform.FindingConfirmed, platform.FindingRetest:
		return true
	default:
		return false
	}
}

type mergeFindingsTool struct {
	*BaseTool
	set *platformToolset
}

func (t *mergeFindingsTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var input struct {
		PrimaryFindingID    string   `json:"primary_finding_id"`
		DuplicateFindingIDs []string `json:"duplicate_finding_ids"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	taskID, err := t.set.resolveTask("")
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()
	primaryID := strings.TrimSpace(input.PrimaryFindingID)
	if primaryID == "" {
		return nil, fmt.Errorf("primary_finding_id is required")
	}
	primary, err := store.GetFinding(ctx, primaryID)
	if err != nil {
		return nil, fmt.Errorf("load primary finding %s: %w", primaryID, err)
	}
	if primary.TaskID != taskID {
		return nil, fmt.Errorf("primary finding %s belongs to task %s, not the active task %s", primaryID, primary.TaskID, taskID)
	}
	if !isMergeableFindingStatus(primary.Status) {
		return nil, fmt.Errorf("primary finding %s has status %q; only candidate/open/confirmed/retest findings can be merge targets", primaryID, primary.Status)
	}
	seen := map[string]bool{primaryID: true}
	var duplicateIDs, skipped []string
	for _, raw := range input.DuplicateFindingIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		finding, gerr := store.GetFinding(ctx, id)
		if gerr != nil {
			return nil, fmt.Errorf("load duplicate finding %s: %w", id, gerr)
		}
		if finding.TaskID != taskID {
			return nil, fmt.Errorf("duplicate finding %s belongs to task %s, not the active task %s", id, finding.TaskID, taskID)
		}
		if finding.Status == platform.FindingDuplicate {
			skipped = append(skipped, id+" (already duplicate)")
			continue
		}
		if !isMergeableFindingStatus(finding.Status) {
			return nil, fmt.Errorf("duplicate finding %s has status %q; only candidate/open/confirmed/retest findings can be merged", id, finding.Status)
		}
		if finding.Status == platform.FindingConfirmed && primary.Status == platform.FindingCandidate {
			return nil, fmt.Errorf("refusing to merge confirmed finding %s into candidate primary %s; choose the confirmed finding as primary", id, primaryID)
		}
		duplicateIDs = append(duplicateIDs, id)
	}
	if len(duplicateIDs) == 0 {
		msg := "No merge performed: no mergeable duplicate finding IDs were supplied"
		if len(skipped) > 0 {
			msg += " (skipped: " + strings.Join(skipped, ", ") + ")"
		}
		msg += "."
		return &types.ToolResult{Output: msg, ToolUseID: toolUseID(toolCtx)}, nil
	}
	updated, merged, err := store.MergeFindings(ctx, primaryID, duplicateIDs)
	if err != nil {
		return nil, fmt.Errorf("merge findings: %w", err)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Merged %d duplicate finding(s) into %s (%s, status=%s, severity=%s).", merged, primaryID, updated.Title, updated.Status, updated.Severity)
	if merged > 0 {
		out.WriteString(" Duplicate rows now have status=duplicate and merged_into=" + primaryID + "; their evidence (legacy finding_id and evidence_links) moved to the primary.")
	} else {
		out.WriteString(" No rows changed (they may already be merged).")
	}
	if len(skipped) > 0 {
		out.WriteString(" Skipped: " + strings.Join(skipped, ", ") + ".")
	}
	return &types.ToolResult{Output: out.String(), ToolUseID: toolUseID(toolCtx)}, nil
}

// candidateOracleNextStep tells the model how to advance a candidate that
// already has real evidence bound. It names the finding id and recorded URL so
// the oracle call targets the same endpoint; it never mutates the finding.
func candidateOracleNextStep(finding platform.Finding) string {
	step := fmt.Sprintf(" Next step: verify this candidate with a deterministic oracle on the same finding endpoint via run_oracle (finding_id=%s", finding.ID)
	if findingURL := strings.TrimSpace(finding.URL); findingURL != "" {
		step += fmt.Sprintf(", url=%s", findingURL)
	} else {
		step += "; record the finding url first because run_oracle requires a url matching finding.URL"
	}
	redirectContext := strings.ToLower(strings.Join([]string{finding.Title, finding.Category, finding.Description}, " "))
	if strings.Contains(redirectContext, "redirect") || strings.Contains(redirectContext, "url reflection") ||
		strings.Contains(redirectContext, "url injection") || strings.Contains(redirectContext, "refresh_info") ||
		strings.Contains(redirectContext, "navigation sink") {
		step += `; for an open-redirect/URL-reflection candidate, oracle="open-redirect" verifies the attacker-controlled marker in a Location/Refresh header, meta refresh, or HTML/JS/JSON navigation sink (for example refresh_info.url); pass the crafted attack URL as url, a benign same-endpoint URL as control_url (or omit it to strip query/fragment), and the attacker-controlled target string as marker (the marker URL is never dialed or followed)`
	}
	step += "). Candidate findings never enter confirmed from evidence alone; only deterministic_rule/operator verification via evidence_verifications promotes them."
	return step
}

// missingAuthzSufficiency reuses the verification truth and the finding's own
// sufficiency fields to list what is still missing for a high/critical
// authz/authn claim. It is only consulted while no supporting evidence is
// trusted-verified, where truth.Reason cannot yet report these gaps.
func missingAuthzSufficiency(finding platform.Finding, truth platform.FindingVerification) []string {
	if !platform.IsAuthzClaim(finding.ClaimType) {
		return nil
	}
	if finding.Severity != platform.SeverityHigh && finding.Severity != platform.SeverityCritical {
		return nil
	}
	oracleVerified := false
	for _, by := range truth.VerifiedBy {
		if by == platform.VerifierDeterministicRule {
			oracleVerified = true
			break
		}
	}
	var missing []string
	if platform.FindingRequiresQuote(finding) && strings.TrimSpace(finding.Quote) == "" && !oracleVerified {
		missing = append(missing, "a verbatim quote from bound evidence (quote=...)")
	}
	if platform.FindingRequiresControlEvidence(finding) && !truth.ControlVerified {
		missing = append(missing, "bound control evidence (control_evidence_ids=trf_... or evd_...)")
	} else if !truth.ControlVerified && strings.TrimSpace(finding.ControlRequest) == "" {
		missing = append(missing, "a control_request description or bound control evidence")
	}
	return missing
}

// rankTrafficHints puts exchanges most likely to prove the finding first:
// exact URL, then the same path, then any 2xx/3xx, then everything else.
// The original order (newest first) is preserved inside each rank.
func rankTrafficHints(rows []platform.Traffic, findingURL string, limit int) []platform.Traffic {
	wantURL := strings.TrimSpace(findingURL)
	wantPath := ""
	if wantURL != "" {
		if u, err := url.Parse(wantURL); err == nil {
			wantPath = u.RawPath
			if wantPath == "" {
				wantPath = u.Path
			}
		}
	}
	rank := func(tr platform.Traffic) int {
		if wantURL != "" && strings.EqualFold(strings.TrimSpace(tr.URL), wantURL) {
			return 0
		}
		if wantPath != "" && tr.Path == wantPath {
			return 1
		}
		if tr.StatusCode >= 200 && tr.StatusCode < 400 {
			return 2
		}
		return 3
	}
	sort.SliceStable(rows, func(i, j int) bool { return rank(rows[i]) < rank(rows[j]) })
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func decodeFlexibleNotesField(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s), nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		var clean []string
		for _, item := range list {
			if v := strings.TrimSpace(item); v != "" {
				clean = append(clean, v)
			}
		}
		if len(clean) == 0 {
			return "", nil
		}
		if len(clean) == 1 {
			return clean[0], nil
		}
		return "- " + strings.Join(clean, "\n- "), nil
	}
	return "", fmt.Errorf("expected string or array of strings")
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
	fmt.Fprintf(&b, "%d finding(s) (verification is evidence-derived; candidate = unverified, not a confirmed finding):\n", len(findings))
	for _, f := range findings {
		verification := platform.VerificationCandidate
		reason := ""
		proofLevel := platform.ProofLevelNone
		if truth, terr := t.set.service.Store().EvaluateFindingVerification(ctx, f); terr == nil {
			verification = truth.Level
			reason = truth.Reason
			proofLevel = truth.ProofLevel
		}
		fmt.Fprintf(&b, "- [%s] %s | %s | verification=%s | proof=%s | %s | id=%s\n", f.Severity, f.Title, f.Status, verification, proofLevel, f.Target, f.ID)
		if verification != platform.VerificationVerified && strings.TrimSpace(reason) != "" {
			fmt.Fprintf(&b, "  gap: %s\n", reason)
		}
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
		TaskID          string `json:"task_id"`
		Title           string `json:"title"`
		Detail          string `json:"detail"`
		EvidenceRef     string `json:"evidence_ref"`
		TrafficID       string `json:"traffic_id"`
		ArtifactID      string `json:"artifact_id"`
		EvidenceID      string `json:"evidence_id"`
		ObservedLiteral string `json:"observed_literal"`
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
	ref := firstNonEmptyString(input.EvidenceRef, input.TrafficID, input.ArtifactID, input.EvidenceID)
	trustTier, canonicalRef, sumHex, perr := t.set.service.Store().VerifyFactProvenance(ctx, taskID, ref, input.ObservedLiteral)
	if perr != nil {
		return nil, fmt.Errorf("fact provenance verification failed: %w", perr)
	}
	payload := map[string]any{
		"detail":     input.Detail,
		"trust_tier": trustTier,
	}
	if canonicalRef != "" {
		payload["evidence_ref"] = canonicalRef
		payload["content_sha256"] = sumHex
	}
	node, err := t.set.service.Store().UpsertGraphNode(ctx, platform.GraphNode{
		TaskID:  taskID,
		Kind:    platform.NodeFact,
		Title:   input.Title,
		Status:  trustTier,
		Payload: payload,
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
	return &types.ToolResult{
		Output:    fmt.Sprintf("Fact recorded: %s (id=%s, trust=%s)", input.Title, node.ID, trustTier),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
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
	// The gate is authoritative even with zero acceptance criteria: closing a
	// task without criteria still requires trusted-verified evidence. Never
	// treat "no criteria" as an automatic pass.
	if gerr == nil && !verdict.Allowed {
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
		if verdict.TotalRequired == 0 {
			reasons = append(reasons, "Action: record real supporting evidence via record_evidence and have it trusted-verified (deterministic_rule oracle or operator), or define acceptance criteria via manage_criteria(action=\"set_objective\", criteria=[...]); or report partial/blocked status to the operator instead of calling goal_met")
		} else {
			reasons = append(reasons, "Action: link supporting evidence via record_evidence, then manage_criteria(action=\"upsert_criterion\", status=\"verified\", evidence_ids=[...]); or report partial/blocked status to the operator instead of calling goal_met")
		}
		label := "goal_met blocked by unverified criteria"
		if verdict.TotalRequired == 0 {
			label = "goal_met blocked by goal gate: no acceptance criteria or trusted-verified supporting evidence"
		}
		return nil, fmt.Errorf("%s (%d/%d required verified; recommended=%s): %s",
			label,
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
	verification := platform.VerificationCandidate
	if truth, terr := t.set.service.Store().EvaluateFindingVerification(ctx, updated); terr == nil {
		verification = truth.Level
	}
	return &types.ToolResult{
		Output: fmt.Sprintf("Retest recorded for %s: %s -> finding status %s (retests=%d, verification=%s; retest results are not deterministic/operator evidence verification)",
			updated.Title, record.Status, updated.Status, updated.RetestCount, verification),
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
		b.WriteString("Every recorded asset already has traffic or a finding.\n")
	} else {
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
	}

	// Endpoint × role coverage is driven by imported OpenAPI endpoint assets;
	// when none exist the host-level asset section above is the whole report.
	endpointCoverage, eerr := t.set.service.Store().EndpointRoleCoverage(ctx, taskID)
	if eerr == nil && endpointCoverage.Total > 0 {
		fmt.Fprintf(&b, "\nEndpoint×role coverage: %d/%d authorized cells tested (%.0f%%), %d untested, %d blocked, %d excluded; roles=%s.\n",
			endpointCoverage.Tested, endpointCoverage.Authorized, endpointCoverage.Ratio*100,
			endpointCoverage.Untested, endpointCoverage.Blocked, endpointCoverage.Excluded,
			strings.Join(endpointCoverage.Roles, ","))
		if endpointCoverage.Untested+endpointCoverage.Blocked+endpointCoverage.Excluded > 0 {
			b.WriteString("Endpoint×role cells not tested:\n")
			shown := 0
			addCell := func(cell platform.EndpointRoleCell, suffix string) bool {
				if shown >= limit {
					return false
				}
				fmt.Fprintf(&b, "- %s [role=%s]%s\n", cell.Endpoint, cell.Role, suffix)
				shown++
				return true
			}
			for _, cell := range endpointCoverage.UntestedCells {
				addCell(cell, "")
			}
			for _, cell := range endpointCoverage.BlockedCells {
				if cell.Reason != "" {
					addCell(cell, " — blocked: "+cell.Reason)
				} else {
					addCell(cell, " — blocked")
				}
			}
			for _, cell := range endpointCoverage.ExcludedCells {
				addCell(cell, " — excluded")
			}
			total := endpointCoverage.Untested + endpointCoverage.Blocked + endpointCoverage.Excluded
			if total > shown {
				fmt.Fprintf(&b, "... %d more\n", total-shown)
			}
		}
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolCtx.ToolUseId}, nil
}
