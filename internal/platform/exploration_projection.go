package platform

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// ExplorationProjectionSchemaVersion identifies the read-only exploration
// projection derived from existing PwnTerm task data. Bump it only when the
// node/edge/anchor shape changes.
const ExplorationProjectionSchemaVersion = "pwnterm.exploration-projection/1"

// ExplorationProjection is a read-only, deterministically ordered view of one
// task's exploration lineage. It is derived on demand from the existing
// hypotheses / findings / evidence / evidence_links / assets / graph tables;
// it is never persisted and never feeds back into verification or coverage
// authority. No timestamp is embedded so repeated builds of the same state are
// byte-identical.
type ExplorationProjection struct {
	SchemaVersion string              `json:"schemaVersion"`
	TaskID        string              `json:"taskId"`
	IssueKey      string              `json:"issueKey,omitempty"`
	Nodes         []ExplorationNode   `json:"nodes"`
	Edges         []ExplorationEdge   `json:"edges"`
	Anchors       []ExplorationAnchor `json:"anchors"`
}

// ExplorationNode is one typed exploration node. Kind is one of the existing
// NodeGoal / NodeIntent / NodeFact / NodeFinding / NodeHint constants.
// Status is copied verbatim from the source record (hypothesis status, evidence
// verification status, finding status, task status, or graph node status); the
// projection never promotes, recomputes, or reinterprets it.
type ExplorationNode struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"` // goal | intent | fact | finding | hint
	Title        string         `json:"title"`
	Status       string         `json:"status,omitempty"`
	AssetRefs    []string       `json:"assetRefs,omitempty"`
	EvidenceRefs []string       `json:"evidenceRefs,omitempty"`
	Payload      map[string]any `json:"payload,omitempty"`
}

// ExplorationEdge is one typed lineage edge. Relation is one of the existing
// EdgeSpawns / EdgeDerivedFrom / EdgeYields / EdgeProves constants. Payload is
// optional provenance: evidence_links-derived edges carry "linkRelations" (the
// original supports/contradicts/reproduces value) so the typed relation never
// hides a contradicting link.
type ExplorationEdge struct {
	Src      string         `json:"src"`
	Dst      string         `json:"dst"`
	Relation string         `json:"relation"` // spawns | derived_from | yields | proves
	Payload  map[string]any `json:"payload,omitempty"`
}

// ExplorationAnchor binds an exploration node to a canonical task asset. It is
// the only join used to answer "which intents touched this asset, and what did
// they yield".
type ExplorationAnchor struct {
	NodeID    string `json:"nodeId"`
	AssetID   string `json:"assetId"`
	AssetType string `json:"assetType"`
}

// Node ID prefixes are stable and derived from the source record ID, so the
// projection can be diffed across builds.
const (
	explorationGoalIDPrefix    = "goal:"
	explorationIntentIDPrefix  = "intent:"
	explorationFactIDPrefix    = "fact:"
	explorationFindingIDPrefix = "finding:"
	explorationHintIDPrefix    = "hint:"
)

var explorationKindOrder = map[string]int{
	NodeGoal:    0,
	NodeIntent:  1,
	NodeFact:    2,
	NodeFinding: 3,
	NodeHint:    4,
}

var explorationRelationOrder = map[string]int{
	EdgeSpawns:      0,
	EdgeDerivedFrom: 1,
	EdgeYields:      2,
	EdgeProves:      3,
}

func explorationGoalNodeID(taskID string) string { return explorationGoalIDPrefix + taskID }
func explorationIntentNodeID(id string) string   { return explorationIntentIDPrefix + id }
func explorationFactNodeID(id string) string     { return explorationFactIDPrefix + id }
func explorationFindingNodeID(id string) string  { return explorationFindingIDPrefix + id }
func explorationHintNodeID(id string) string     { return explorationHintIDPrefix + id }
func explorationKindRank(kind string) int {
	return explorationKindOrder[strings.ToLower(strings.TrimSpace(kind))]
}
func explorationRelationRank(relation string) int {
	return explorationRelationOrder[strings.ToLower(strings.TrimSpace(relation))]
}
func explorationKnownRelation(relation string) bool {
	_, ok := explorationRelationOrder[relation]
	return ok
}

// explorationSortedUnique returns a sorted, de-duplicated, trimmed copy of in.
// It never mutates the caller's slice.
func explorationSortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// explorationPayloadString reads the first non-empty string value for any of
// keys from a JSON-decoded graph node payload.
func explorationPayloadString(payload map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := payload[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// explorationAssetMatchesTarget reports whether a task asset represents the
// given target reference (asset id, exact value/url/ip, or the same host).
func explorationAssetMatchesTarget(a Asset, raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(a.ID), raw) {
		return true
	}
	for _, cand := range []string{a.Value, a.URL, a.IP} {
		if strings.TrimSpace(cand) == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(cand), raw) {
			return true
		}
	}
	host := TargetHost(raw)
	if host == "" {
		return false
	}
	for _, cand := range []string{a.Value, a.URL, a.IP} {
		if TargetHost(cand) == host {
			return true
		}
	}
	return false
}

type explorationEdgeKey struct {
	src      string
	dst      string
	relation string
}

type explorationAnchorKey struct {
	nodeID  string
	assetID string
}

// BuildExplorationProjection derives the read-only typed exploration graph for
// taskRef (a canonical tsk_* id, PWN-N issue key, or "" for the latest active /
// most recent task, matching ResolveTask). It performs reads only, never writes
// the database, and never changes verification authority: every node status is
// copied verbatim from its source row.
//
// Mapping (one source of truth, no second write path):
//
//	goal    <- task (title = task.goal, fallback task.name)
//	intent  <- hypothesis
//	fact    <- evidence, plus explicit NodeFact graph nodes that have no backing evidence
//	finding <- finding
//	hint    <- explicit NodeHint graph nodes (none are synthesized)
//
// Edges:
//
//	goal -> root intent            spawns
//	parent intent -> child intent  spawns        (hypothesis.parent_id)
//	intent -> prerequisite intent  derived_from  (hypothesis.depends_on)
//	intent -> finding              yields        (hypothesis.finding_id)
//	goal -> finding                yields        (every finding in the task)
//	intent -> fact                 yields        (evidence_links target=hypothesis, any relation)
//	fact -> finding                proves        (supporting/reproducing evidence links,
//	                                              finding.evidence_ids, evidence.finding_id)
//	fact -> finding                derived_from  (contradicting evidence links only)
//	any resolved graph_edges pair  as recorded   (spawns/derived_from/yields/proves only)
//
// Evidence links are filtered to evidence and targets that belong to this task,
// as are hypothesis parents/dependencies, finding evidence ids, and graph edge
// endpoints. The original evidence_links relation is preserved in the edge
// payload's "linkRelations" field.
//
// Ordering is deterministic: nodes by (kind rank goal<intent<fact<finding<hint,
// id); edges by (relation rank spawns<derived_from<yields<proves, src, dst);
// anchors by (nodeId, assetId, assetType).
func (s *Store) BuildExplorationProjection(ctx context.Context, taskRef string) (ExplorationProjection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	task, err := s.ResolveTask(ctx, taskRef)
	if err != nil {
		return ExplorationProjection{}, err
	}
	taskID := task.ID

	hypotheses, err := s.ListHypotheses(ctx, taskID, "all", 500)
	if err != nil {
		return ExplorationProjection{}, fmt.Errorf("list hypotheses: %w", err)
	}
	findings, err := s.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 500})
	if err != nil {
		return ExplorationProjection{}, fmt.Errorf("list findings: %w", err)
	}
	evidenceList, err := s.ListEvidence(ctx, taskID, "", 500)
	if err != nil {
		return ExplorationProjection{}, fmt.Errorf("list evidence: %w", err)
	}
	assets, err := s.ListAssets(ctx, taskID, "", 500)
	if err != nil {
		return ExplorationProjection{}, fmt.Errorf("list assets: %w", err)
	}
	graph, err := s.GetGraph(ctx, taskID)
	if err != nil {
		return ExplorationProjection{}, fmt.Errorf("get graph: %w", err)
	}

	hypothesisByID := make(map[string]Hypothesis, len(hypotheses))
	for _, h := range hypotheses {
		hypothesisByID[h.ID] = h
	}
	findingByID := make(map[string]Finding, len(findings))
	for _, f := range findings {
		findingByID[f.ID] = f
	}
	evidenceByID := make(map[string]Evidence, len(evidenceList))
	for _, e := range evidenceList {
		evidenceByID[e.ID] = e
	}
	assetsByID := make(map[string]Asset, len(assets))
	for _, a := range assets {
		assetsByID[a.ID] = a
	}

	// sanitizeGraphPayload copies an explicit graph node payload while dropping
	// known reference keys that do not resolve inside this task. The graph node
	// itself belongs to the task, but a stale payload must not leak another
	// task's ids into the projection.
	sanitizeGraphPayload := func(payload map[string]any) map[string]any {
		if len(payload) == 0 {
			return nil
		}
		out := make(map[string]any, len(payload))
		for k, v := range payload {
			ref, isString := v.(string)
			if isString {
				ref = strings.TrimSpace(ref)
				switch k {
				case "evidence_ref", "evidenceRef", "evidenceId", "evidence_id":
					if _, ok := evidenceByID[ref]; !ok {
						continue
					}
				case "findingId", "finding_id":
					if _, ok := findingByID[ref]; !ok {
						continue
					}
				case "asset_id", "assetId":
					if _, ok := assetsByID[ref]; !ok {
						continue
					}
				case "hypothesisId", "hypothesis_id", "parentId", "parent_id":
					if _, ok := hypothesisByID[ref]; !ok {
						continue
					}
				}
			}
			out[k] = v
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}

	// assetIDsForRefs resolves explicit asset ids and target references to
	// assets that belong to this task only. Anything that does not resolve
	// inside the task is dropped (no cross-task anchors).
	assetIDsForRefs := func(refs ...string) []string {
		seen := make(map[string]bool)
		var out []string
		add := func(id string) {
			if seen[id] {
				return
			}
			if _, ok := assetsByID[id]; !ok {
				return
			}
			seen[id] = true
			out = append(out, id)
		}
		for _, raw := range refs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if _, ok := assetsByID[raw]; ok {
				add(raw)
				continue
			}
			for _, a := range assets {
				if explorationAssetMatchesTarget(a, raw) {
					add(a.ID)
				}
			}
		}
		sort.Strings(out)
		return out
	}

	// assetIDsForEvidence links an evidence item to assets that name it
	// explicitly (assets.source_evidence_id) or share its host.
	assetIDsForEvidence := func(e Evidence) []string {
		seen := make(map[string]bool)
		var out []string
		add := func(id string) {
			if seen[id] {
				return
			}
			if _, ok := assetsByID[id]; !ok {
				return
			}
			seen[id] = true
			out = append(out, id)
		}
		for _, id := range assetIDsForRefs(e.Host) {
			add(id)
		}
		for _, a := range assets {
			if strings.TrimSpace(a.SourceEvidenceID) == e.ID {
				add(a.ID)
			}
		}
		sort.Strings(out)
		return out
	}

	nodes := make(map[string]*ExplorationNode)
	addNode := func(n ExplorationNode) *ExplorationNode {
		if n.ID == "" {
			return nil
		}
		if existing, ok := nodes[n.ID]; ok {
			return existing
		}
		cp := n
		nodes[n.ID] = &cp
		return &cp
	}
	addNodeEvidenceRef := func(nodeID, evidenceID string) {
		evidenceID = strings.TrimSpace(evidenceID)
		if evidenceID == "" {
			return
		}
		if _, ok := evidenceByID[evidenceID]; !ok {
			return
		}
		if n, ok := nodes[nodeID]; ok {
			n.EvidenceRefs = append(n.EvidenceRefs, evidenceID)
		}
	}

	edges := make(map[explorationEdgeKey]*ExplorationEdge)
	edgeLinkRelations := make(map[explorationEdgeKey]map[string]bool)
	addEdge := func(src, dst, relation, linkRelation string) {
		src = strings.TrimSpace(src)
		dst = strings.TrimSpace(dst)
		relation = strings.ToLower(strings.TrimSpace(relation))
		if src == "" || dst == "" || src == dst || !explorationKnownRelation(relation) {
			return
		}
		if _, ok := nodes[src]; !ok {
			return
		}
		if _, ok := nodes[dst]; !ok {
			return
		}
		k := explorationEdgeKey{src: src, dst: dst, relation: relation}
		if _, ok := edges[k]; !ok {
			edges[k] = &ExplorationEdge{Src: src, Dst: dst, Relation: relation}
		}
		if linkRelation = strings.ToLower(strings.TrimSpace(linkRelation)); linkRelation != "" {
			if edgeLinkRelations[k] == nil {
				edgeLinkRelations[k] = make(map[string]bool)
			}
			edgeLinkRelations[k][linkRelation] = true
		}
	}

	// --- Goal node (from the task itself) --------------------------------
	goalID := explorationGoalNodeID(taskID)
	scope := append([]string(nil), task.Scope...)
	sort.Strings(scope)
	goalPayload := make(map[string]any)
	if task.Name != "" {
		goalPayload["name"] = task.Name
	}
	if task.IssueKey != "" {
		goalPayload["issueKey"] = task.IssueKey
	}
	if task.BoardStatus != "" {
		goalPayload["boardStatus"] = task.BoardStatus
	}
	if len(scope) > 0 {
		goalPayload["scope"] = scope
	}
	addNode(ExplorationNode{
		ID:      goalID,
		Kind:    NodeGoal,
		Title:   firstNonEmptyStr(task.Goal, task.Name),
		Status:  task.Status,
		Payload: goalPayload,
	})

	// --- Intent nodes (hypotheses) ---------------------------------------
	for _, h := range hypotheses {
		payload := map[string]any{"hypothesisId": h.ID}
		if h.Domain != "" {
			payload["domain"] = h.Domain
		}
		if h.TargetAssetID != "" {
			if _, ok := assetsByID[h.TargetAssetID]; ok {
				payload["targetAssetId"] = h.TargetAssetID
			}
		}
		if h.TargetValue != "" {
			payload["targetValue"] = h.TargetValue
		}
		if h.ParentID != "" {
			if _, ok := hypothesisByID[h.ParentID]; ok {
				payload["parentId"] = h.ParentID
			}
		}
		if deps := explorationFilterKnown(h.DependsOn, hypothesisByID); len(deps) > 0 {
			payload["dependsOn"] = deps
		}
		if h.Priority != 0 {
			payload["priority"] = h.Priority
		}
		if h.RiskLevel != "" {
			payload["riskLevel"] = h.RiskLevel
		}
		if h.Attempts != 0 {
			payload["attempts"] = h.Attempts
		}
		if h.FindingID != "" {
			if _, ok := findingByID[h.FindingID]; ok {
				payload["findingId"] = h.FindingID
			}
		}
		if h.Conclusion != "" {
			payload["conclusion"] = h.Conclusion
		}
		assetRefs := assetIDsForRefs(h.TargetAssetID)
		if len(assetRefs) == 0 {
			assetRefs = assetIDsForRefs(h.TargetValue)
		}
		addNode(ExplorationNode{
			ID:        explorationIntentNodeID(h.ID),
			Kind:      NodeIntent,
			Title:     h.Title,
			Status:    h.Status,
			AssetRefs: assetRefs,
			Payload:   payload,
		})
	}

	// --- Fact nodes (evidence) -------------------------------------------
	for _, e := range evidenceList {
		payload := map[string]any{"evidenceId": e.ID}
		if e.Kind != "" {
			payload["kind"] = e.Kind
		}
		if e.Category != "" {
			payload["category"] = e.Category
		}
		if e.Trust != "" {
			payload["trust"] = e.Trust
		}
		if e.SourceTool != "" {
			payload["sourceTool"] = e.SourceTool
		}
		if e.Host != "" {
			payload["host"] = e.Host
		}
		if fid := strings.TrimSpace(e.FindingID); fid != "" {
			if _, ok := findingByID[fid]; ok {
				payload["findingId"] = fid
			}
		}
		addNode(ExplorationNode{
			ID:           explorationFactNodeID(e.ID),
			Kind:         NodeFact,
			Title:        firstNonEmptyStr(e.Title, e.Claim, e.Kind, e.ID),
			Status:       e.VerificationStatus,
			AssetRefs:    assetIDsForEvidence(e),
			EvidenceRefs: []string{e.ID},
			Payload:      payload,
		})
	}

	// --- Finding nodes ----------------------------------------------------
	for _, f := range findings {
		payload := map[string]any{"findingId": f.ID}
		if f.Severity != "" {
			payload["severity"] = f.Severity
		}
		if f.Confidence != 0 {
			payload["confidence"] = f.Confidence
		}
		if f.Category != "" {
			payload["category"] = f.Category
		}
		if f.CVE != "" {
			payload["cve"] = f.CVE
		}
		if f.AssetID != "" {
			if _, ok := assetsByID[f.AssetID]; ok {
				payload["assetId"] = f.AssetID
			}
		}
		if f.MergedInto != "" {
			if _, ok := findingByID[f.MergedInto]; ok {
				payload["mergedInto"] = f.MergedInto
			}
		}
		assetRefs := assetIDsForRefs(f.AssetID)
		if len(assetRefs) == 0 {
			assetRefs = assetIDsForRefs(f.Target, f.URL)
		}
		addNode(ExplorationNode{
			ID:           explorationFindingNodeID(f.ID),
			Kind:         NodeFinding,
			Title:        f.Title,
			Status:       f.Status,
			AssetRefs:    assetRefs,
			EvidenceRefs: explorationFilterKnown(f.EvidenceIDs, evidenceByID),
			Payload:      payload,
		})
	}

	// --- Explicit graph nodes: map edge endpoints to projection nodes ----
	// graph_edges reference graph_nodes ids. Goal / finding / evidence-backed
	// fact nodes are mapped onto the nodes derived above; a NodeFact without a
	// backing evidence row becomes a fact node in its own right, and NodeHint is
	// the only source of hint nodes (none are synthesized from other tables).
	graphNodeToNode := make(map[string]string, len(graph.Nodes))
	for _, gn := range graph.Nodes {
		switch strings.ToLower(strings.TrimSpace(gn.Kind)) {
		case NodeGoal:
			graphNodeToNode[gn.ID] = goalID
		case NodeFinding:
			fid := explorationPayloadString(gn.Payload, "findingId", "finding_id")
			if _, ok := findingByID[fid]; ok {
				graphNodeToNode[gn.ID] = explorationFindingNodeID(fid)
			}
		case NodeFact:
			eid := explorationPayloadString(gn.Payload, "evidence_ref", "evidenceRef", "evidenceId", "evidence_id")
			if _, ok := evidenceByID[eid]; ok {
				graphNodeToNode[gn.ID] = explorationFactNodeID(eid)
				continue
			}
			nodeID := explorationFactNodeID(gn.ID)
			payload := map[string]any{"graphNodeId": gn.ID}
			if gp := sanitizeGraphPayload(gn.Payload); len(gp) > 0 {
				payload["graphPayload"] = gp
			}
			addNode(ExplorationNode{
				ID:      nodeID,
				Kind:    NodeFact,
				Title:   firstNonEmptyStr(gn.Title, gn.ID),
				Status:  gn.Status,
				Payload: payload,
			})
			graphNodeToNode[gn.ID] = nodeID
		case NodeHint:
			nodeID := explorationHintNodeID(gn.ID)
			payload := map[string]any{"graphNodeId": gn.ID}
			if gp := sanitizeGraphPayload(gn.Payload); len(gp) > 0 {
				payload["graphPayload"] = gp
			}
			assetRefs := assetIDsForRefs(explorationPayloadString(gn.Payload, "asset_id", "assetId"))
			var evidenceRefs []string
			if eid := explorationPayloadString(gn.Payload, "evidence_ref", "evidenceRef", "evidenceId", "evidence_id"); eid != "" {
				if _, ok := evidenceByID[eid]; ok {
					evidenceRefs = []string{eid}
				}
			}
			addNode(ExplorationNode{
				ID:           nodeID,
				Kind:         NodeHint,
				Title:        firstNonEmptyStr(gn.Title, gn.ID),
				Status:       gn.Status,
				AssetRefs:    assetRefs,
				EvidenceRefs: evidenceRefs,
				Payload:      payload,
			})
			graphNodeToNode[gn.ID] = nodeID
		}
	}

	// --- Lineage edges from hypotheses -----------------------------------
	for _, h := range hypotheses {
		intentID := explorationIntentNodeID(h.ID)
		if parentID := strings.TrimSpace(h.ParentID); parentID == "" {
			addEdge(goalID, intentID, EdgeSpawns, "")
		} else if parentID != h.ID {
			if _, ok := hypothesisByID[parentID]; ok {
				addEdge(explorationIntentNodeID(parentID), intentID, EdgeSpawns, "")
			}
		}
		for _, dep := range h.DependsOn {
			dep = strings.TrimSpace(dep)
			if dep == "" || dep == h.ID {
				continue
			}
			if _, ok := hypothesisByID[dep]; !ok {
				continue
			}
			addEdge(intentID, explorationIntentNodeID(dep), EdgeDerivedFrom, "")
		}
		if fid := strings.TrimSpace(h.FindingID); fid != "" {
			if _, ok := findingByID[fid]; ok {
				addEdge(intentID, explorationFindingNodeID(fid), EdgeYields, "")
			}
		}
	}

	// Every finding is a yield of the task goal, matching the existing
	// goal -[yields]-> finding graph edge written by the finding tool.
	for _, f := range findings {
		addEdge(goalID, explorationFindingNodeID(f.ID), EdgeYields, "")
	}

	// --- Evidence links (evidence_links, enriched onto Evidence.Links) ----
	explicitFindingLink := make(map[string]bool) // evidenceID\x00findingID
	for _, e := range evidenceList {
		factID := explorationFactNodeID(e.ID)
		for _, link := range e.Links {
			targetKind := strings.ToLower(strings.TrimSpace(link.TargetKind))
			targetID := strings.TrimSpace(link.TargetID)
			rel := strings.ToLower(strings.TrimSpace(link.Relation))
			if rel == "" {
				rel = EvidenceRelSupports
			}
			switch targetKind {
			case "hypothesis":
				h, ok := hypothesisByID[targetID]
				if !ok {
					continue
				}
				intentID := explorationIntentNodeID(h.ID)
				// A hypothesis's execution yields the fact, whatever the link
				// relation; the original relation is kept in the edge payload.
				addEdge(intentID, factID, EdgeYields, rel)
				addNodeEvidenceRef(intentID, e.ID)
			case "finding":
				f, ok := findingByID[targetID]
				if !ok {
					continue
				}
				findingNodeID := explorationFindingNodeID(f.ID)
				explicitFindingLink[e.ID+"\x00"+f.ID] = true
				addNodeEvidenceRef(findingNodeID, e.ID)
				if rel == EvidenceRelContradicts {
					// Never render contradicting evidence as "proves"; keep the
					// lineage edge and the original relation in the payload.
					addEdge(factID, findingNodeID, EdgeDerivedFrom, rel)
				} else {
					addEdge(factID, findingNodeID, EdgeProves, rel)
				}
			}
		}
	}

	// Fallbacks when the association is stored on the row rather than as an
	// explicit evidence_links row. Explicit links win so a contradicting link
	// can never be duplicated as a proves edge.
	for _, e := range evidenceList {
		fid := strings.TrimSpace(e.FindingID)
		if fid == "" {
			continue
		}
		if _, ok := findingByID[fid]; !ok {
			continue
		}
		if explicitFindingLink[e.ID+"\x00"+fid] {
			continue
		}
		addEdge(explorationFactNodeID(e.ID), explorationFindingNodeID(fid), EdgeProves, "")
		addNodeEvidenceRef(explorationFindingNodeID(fid), e.ID)
	}
	for _, f := range findings {
		for _, eid := range f.EvidenceIDs {
			eid = strings.TrimSpace(eid)
			if eid == "" {
				continue
			}
			if _, ok := evidenceByID[eid]; !ok {
				continue
			}
			if explicitFindingLink[eid+"\x00"+f.ID] {
				continue
			}
			addEdge(explorationFactNodeID(eid), explorationFindingNodeID(f.ID), EdgeProves, "")
			addNodeEvidenceRef(explorationFindingNodeID(f.ID), eid)
		}
	}

	// --- Pass through recorded graph_edges when both ends resolve ---------
	resolveGraphRef := func(ref string) string {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return ""
		}
		if _, ok := nodes[ref]; ok {
			return ref
		}
		if id, ok := graphNodeToNode[ref]; ok {
			return id
		}
		if _, ok := hypothesisByID[ref]; ok {
			return explorationIntentNodeID(ref)
		}
		if _, ok := findingByID[ref]; ok {
			return explorationFindingNodeID(ref)
		}
		if _, ok := evidenceByID[ref]; ok {
			return explorationFactNodeID(ref)
		}
		return ""
	}
	for _, ge := range graph.Edges {
		rel := strings.ToLower(strings.TrimSpace(ge.Rel))
		if !explorationKnownRelation(rel) {
			continue
		}
		src := resolveGraphRef(ge.Src)
		dst := resolveGraphRef(ge.Dst)
		if src == "" || dst == "" || src == dst {
			continue
		}
		addEdge(src, dst, rel, "")
	}

	// --- Normalize refs, derive anchors, and sort deterministically ------
	for _, n := range nodes {
		n.AssetRefs = explorationSortedUnique(n.AssetRefs)
		n.EvidenceRefs = explorationSortedUnique(n.EvidenceRefs)
	}

	anchorsByKey := make(map[explorationAnchorKey]ExplorationAnchor)
	for _, n := range nodes {
		for _, assetID := range n.AssetRefs {
			a, ok := assetsByID[assetID]
			if !ok {
				continue
			}
			k := explorationAnchorKey{nodeID: n.ID, assetID: assetID}
			anchorsByKey[k] = ExplorationAnchor{NodeID: n.ID, AssetID: assetID, AssetType: a.Type}
		}
	}

	nodeList := make([]ExplorationNode, 0, len(nodes))
	for _, n := range nodes {
		nodeList = append(nodeList, *n)
	}
	sort.SliceStable(nodeList, func(i, j int) bool {
		ri, rj := explorationKindRank(nodeList[i].Kind), explorationKindRank(nodeList[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return nodeList[i].ID < nodeList[j].ID
	})

	edgeList := make([]ExplorationEdge, 0, len(edges))
	for k, e := range edges {
		if rels := edgeLinkRelations[k]; len(rels) > 0 {
			linkRelations := make([]string, 0, len(rels))
			for rel := range rels {
				linkRelations = append(linkRelations, rel)
			}
			sort.Strings(linkRelations)
			e.Payload = map[string]any{"linkRelations": linkRelations}
		}
		edgeList = append(edgeList, *e)
	}
	sort.SliceStable(edgeList, func(i, j int) bool {
		ri, rj := explorationRelationRank(edgeList[i].Relation), explorationRelationRank(edgeList[j].Relation)
		if ri != rj {
			return ri < rj
		}
		if edgeList[i].Src != edgeList[j].Src {
			return edgeList[i].Src < edgeList[j].Src
		}
		return edgeList[i].Dst < edgeList[j].Dst
	})

	anchorList := make([]ExplorationAnchor, 0, len(anchorsByKey))
	for _, a := range anchorsByKey {
		anchorList = append(anchorList, a)
	}
	sort.SliceStable(anchorList, func(i, j int) bool {
		if anchorList[i].NodeID != anchorList[j].NodeID {
			return anchorList[i].NodeID < anchorList[j].NodeID
		}
		if anchorList[i].AssetID != anchorList[j].AssetID {
			return anchorList[i].AssetID < anchorList[j].AssetID
		}
		return anchorList[i].AssetType < anchorList[j].AssetType
	})

	return ExplorationProjection{
		SchemaVersion: ExplorationProjectionSchemaVersion,
		TaskID:        task.ID,
		IssueKey:      task.IssueKey,
		Nodes:         nodeList,
		Edges:         edgeList,
		Anchors:       anchorList,
	}, nil
}

// explorationFilterKnown returns a sorted, de-duplicated copy of ids that
// resolve inside the provided same-task lookup. It drops cross-task / dangling
// references.
func explorationFilterKnown[T any](ids []string, lookup map[string]T) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if _, ok := lookup[id]; !ok {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
