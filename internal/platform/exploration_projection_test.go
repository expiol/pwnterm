package platform

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// explorationSeed is a small, fully linked task fixture: task goal, two
// hypotheses (parent/child with a dependency), a verified finding, and two
// evidence items (one linked explicitly, one associated through
// evidence.finding_id), all anchored to one asset.
type explorationSeed struct {
	task     Task
	asset    Asset
	evidence Evidence
	second   Evidence
	finding  Finding
	parent   Hypothesis
	child    Hypothesis
}

func seedExplorationTask(t *testing.T, store *Store, prefix string) explorationSeed {
	t.Helper()
	ctx := context.Background()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  prefix + " projection task",
		Goal:  "Assess " + prefix + ".acme.test order access",
		Scope: []string{prefix + ".acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	ev1, err := store.AddEvidence(ctx, Evidence{
		ID:                 prefix + "_evd_1",
		TaskID:             task.ID,
		Kind:               EvidenceHTTP,
		Title:              "Order 1001 readable cross-tenant",
		Host:               prefix + ".acme.test",
		VerificationStatus: VerificationVerified,
		Content:            "GET /v1/orders/1001 -> 200",
	})
	if err != nil {
		t.Fatalf("add evidence 1: %v", err)
	}

	asset, err := store.UpsertAsset(ctx, Asset{
		TaskID:           task.ID,
		Type:             AssetURL,
		Value:            "https://" + prefix + ".acme.test/v1/orders/1001",
		URL:              "https://" + prefix + ".acme.test/v1/orders/1001",
		RootDomain:       prefix + ".acme.test",
		SourceEvidenceID: ev1.ID,
	})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}

	finding, err := store.CreateFinding(ctx, Finding{
		ID:          prefix + "_fnd_1",
		TaskID:      task.ID,
		AssetID:     asset.ID,
		Title:       "IDOR on order endpoint",
		Severity:    SeverityHigh,
		Status:      FindingConfirmed,
		EvidenceIDs: []string{ev1.ID},
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}

	ev2, err := store.AddEvidence(ctx, Evidence{
		ID:                 prefix + "_evd_2",
		TaskID:             task.ID,
		Kind:               EvidenceNote,
		Title:              "Follow-up note on order endpoint",
		Host:               prefix + ".acme.test",
		FindingID:          finding.ID,
		VerificationStatus: "unverified",
		Content:            "operator note",
	})
	if err != nil {
		t.Fatalf("add evidence 2: %v", err)
	}

	parent, err := store.CreateHypothesis(ctx, Hypothesis{
		ID:            prefix + "_hyp_parent",
		TaskID:        task.ID,
		Title:         "Test order endpoint authorization",
		TargetAssetID: asset.ID,
		FindingID:     finding.ID,
		Priority:      80,
	})
	if err != nil {
		t.Fatalf("create parent hypothesis: %v", err)
	}

	child, err := store.CreateHypothesis(ctx, Hypothesis{
		ID:            prefix + "_hyp_child",
		TaskID:        task.ID,
		ParentID:      parent.ID,
		DependsOn:     []string{parent.ID},
		Title:         "Confirm cross-tenant read with second account",
		TargetAssetID: asset.ID,
		Priority:      60,
	})
	if err != nil {
		t.Fatalf("create child hypothesis: %v", err)
	}

	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: ev1.ID, TargetKind: "finding", TargetID: finding.ID, Relation: EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("link evidence to finding: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: ev1.ID, TargetKind: "hypothesis", TargetID: parent.ID, Relation: EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("link evidence to hypothesis: %v", err)
	}

	return explorationSeed{
		task: task, asset: asset, evidence: ev1, second: ev2,
		finding: finding, parent: parent, child: child,
	}
}

func explorationTestNodeIDs(proj ExplorationProjection) []string {
	out := make([]string, 0, len(proj.Nodes))
	for _, n := range proj.Nodes {
		out = append(out, n.ID)
	}
	return out
}

func explorationTestEdgeKey(src, dst, rel string) string {
	return src + " -[" + rel + "]-> " + dst
}

func explorationTestEdgeKeys(proj ExplorationProjection) []string {
	out := make([]string, 0, len(proj.Edges))
	for _, e := range proj.Edges {
		out = append(out, explorationTestEdgeKey(e.Src, e.Dst, e.Relation))
	}
	return out
}

func explorationTestAnchorKey(nodeID, assetID, assetType string) string {
	return nodeID + "|" + assetID + "|" + assetType
}

func explorationTestAnchorKeys(proj ExplorationProjection) []string {
	out := make([]string, 0, len(proj.Anchors))
	for _, a := range proj.Anchors {
		out = append(out, explorationTestAnchorKey(a.NodeID, a.AssetID, a.AssetType))
	}
	return out
}

func explorationTestNode(t *testing.T, proj ExplorationProjection, id string) ExplorationNode {
	t.Helper()
	for _, n := range proj.Nodes {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("node %q not found; nodes=%v", id, explorationTestNodeIDs(proj))
	return ExplorationNode{}
}

func explorationTestHasNode(proj ExplorationProjection, id string) bool {
	for _, n := range proj.Nodes {
		if n.ID == id {
			return true
		}
	}
	return false
}

func explorationTestFindEdge(proj ExplorationProjection, src, dst, rel string) (ExplorationEdge, bool) {
	for _, e := range proj.Edges {
		if e.Src == src && e.Dst == dst && e.Relation == rel {
			return e, true
		}
	}
	return ExplorationEdge{}, false
}

func explorationTestEdgeCount(proj ExplorationProjection, src, dst, rel string) int {
	count := 0
	for _, e := range proj.Edges {
		if e.Src == src && e.Dst == dst && e.Relation == rel {
			count++
		}
	}
	return count
}

func explorationTestHasAnchor(proj ExplorationProjection, nodeID, assetID string) bool {
	for _, a := range proj.Anchors {
		if a.NodeID == nodeID && a.AssetID == assetID {
			return true
		}
	}
	return false
}

func explorationTestJSON(t *testing.T, proj ExplorationProjection) string {
	t.Helper()
	raw, err := json.Marshal(proj)
	if err != nil {
		t.Fatalf("marshal projection: %v", err)
	}
	return string(raw)
}

func explorationTestTableCount(t *testing.T, store *Store, table string) int {
	t.Helper()
	var n int
	if err := store.ReadDB().QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func explorationTestAssertOrdering(t *testing.T, proj ExplorationProjection) {
	t.Helper()
	for i := 1; i < len(proj.Nodes); i++ {
		prev, cur := proj.Nodes[i-1], proj.Nodes[i]
		pr, cr := explorationKindRank(prev.Kind), explorationKindRank(cur.Kind)
		if pr > cr || (pr == cr && prev.ID >= cur.ID) {
			t.Fatalf("nodes not sorted at %d: %+v before %+v", i, prev, cur)
		}
	}
	for i := 1; i < len(proj.Edges); i++ {
		prev, cur := proj.Edges[i-1], proj.Edges[i]
		pr, cr := explorationRelationRank(prev.Relation), explorationRelationRank(cur.Relation)
		if pr > cr ||
			(pr == cr && prev.Src > cur.Src) ||
			(pr == cr && prev.Src == cur.Src && prev.Dst >= cur.Dst) {
			t.Fatalf("edges not sorted at %d: %+v before %+v", i, prev, cur)
		}
	}
	for i := 1; i < len(proj.Anchors); i++ {
		prev, cur := proj.Anchors[i-1], proj.Anchors[i]
		if prev.NodeID > cur.NodeID ||
			(prev.NodeID == cur.NodeID && prev.AssetID > cur.AssetID) ||
			(prev.NodeID == cur.NodeID && prev.AssetID == cur.AssetID && prev.AssetType >= cur.AssetType) {
			t.Fatalf("anchors not sorted at %d: %+v before %+v", i, prev, cur)
		}
	}
}

func TestBuildExplorationProjectionDerivesTypedGraph(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	seed := seedExplorationTask(t, store, "proj")

	proj, err := store.BuildExplorationProjection(ctx, seed.task.ID)
	if err != nil {
		t.Fatalf("BuildExplorationProjection: %v", err)
	}
	if proj.SchemaVersion != ExplorationProjectionSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", proj.SchemaVersion, ExplorationProjectionSchemaVersion)
	}
	if proj.TaskID != seed.task.ID {
		t.Fatalf("TaskID = %q, want %q", proj.TaskID, seed.task.ID)
	}
	if proj.IssueKey != seed.task.IssueKey {
		t.Fatalf("IssueKey = %q, want %q", proj.IssueKey, seed.task.IssueKey)
	}

	goalID := "goal:" + seed.task.ID
	parentIntent := "intent:" + seed.parent.ID
	childIntent := "intent:" + seed.child.ID
	fact1 := "fact:" + seed.evidence.ID
	fact2 := "fact:" + seed.second.ID
	findingNode := "finding:" + seed.finding.ID

	wantNodes := []string{goalID, childIntent, parentIntent, fact1, fact2, findingNode}
	if got := explorationTestNodeIDs(proj); !reflect.DeepEqual(got, wantNodes) {
		t.Fatalf("node order = %v, want %v", got, wantNodes)
	}

	wantEdges := []string{
		explorationTestEdgeKey(goalID, parentIntent, EdgeSpawns),
		explorationTestEdgeKey(parentIntent, childIntent, EdgeSpawns),
		explorationTestEdgeKey(childIntent, parentIntent, EdgeDerivedFrom),
		explorationTestEdgeKey(goalID, findingNode, EdgeYields),
		explorationTestEdgeKey(parentIntent, fact1, EdgeYields),
		explorationTestEdgeKey(parentIntent, findingNode, EdgeYields),
		explorationTestEdgeKey(fact1, findingNode, EdgeProves),
		explorationTestEdgeKey(fact2, findingNode, EdgeProves),
	}
	if got := explorationTestEdgeKeys(proj); !reflect.DeepEqual(got, wantEdges) {
		t.Fatalf("edge order = %v, want %v", got, wantEdges)
	}

	wantAnchors := []string{
		explorationTestAnchorKey(fact1, seed.asset.ID, AssetURL),
		explorationTestAnchorKey(fact2, seed.asset.ID, AssetURL),
		explorationTestAnchorKey(findingNode, seed.asset.ID, AssetURL),
		explorationTestAnchorKey(childIntent, seed.asset.ID, AssetURL),
		explorationTestAnchorKey(parentIntent, seed.asset.ID, AssetURL),
	}
	if got := explorationTestAnchorKeys(proj); !reflect.DeepEqual(got, wantAnchors) {
		t.Fatalf("anchor order = %v, want %v", got, wantAnchors)
	}

	// Node statuses are copied verbatim from their source records.
	if n := explorationTestNode(t, proj, goalID); n.Kind != NodeGoal || n.Status != seed.task.Status {
		t.Fatalf("goal node = %+v", n)
	}
	if n := explorationTestNode(t, proj, parentIntent); n.Kind != NodeIntent || n.Status != seed.parent.Status {
		t.Fatalf("parent intent node = %+v", n)
	}
	if n := explorationTestNode(t, proj, fact1); n.Kind != NodeFact || n.Status != VerificationVerified {
		t.Fatalf("verified fact node = %+v", n)
	}
	if n := explorationTestNode(t, proj, fact2); n.Kind != NodeFact || n.Status != "unverified" {
		t.Fatalf("unverified fact node = %+v", n)
	}
	if n := explorationTestNode(t, proj, findingNode); n.Kind != NodeFinding || n.Status != FindingConfirmed {
		t.Fatalf("finding node = %+v", n)
	}

	// Ref lists are sorted, de-duplicated, and task-scoped.
	if n := explorationTestNode(t, proj, parentIntent); !reflect.DeepEqual(n.AssetRefs, []string{seed.asset.ID}) || !reflect.DeepEqual(n.EvidenceRefs, []string{seed.evidence.ID}) {
		t.Fatalf("parent intent refs = %+v", n)
	}
	if n := explorationTestNode(t, proj, childIntent); !reflect.DeepEqual(n.AssetRefs, []string{seed.asset.ID}) || len(n.EvidenceRefs) != 0 {
		t.Fatalf("child intent refs = %+v", n)
	}
	if n := explorationTestNode(t, proj, findingNode); !reflect.DeepEqual(n.EvidenceRefs, []string{seed.evidence.ID, seed.second.ID}) {
		t.Fatalf("finding evidence refs = %v, want both evidence items", n.EvidenceRefs)
	}
	if n := explorationTestNode(t, proj, fact1); !reflect.DeepEqual(n.EvidenceRefs, []string{seed.evidence.ID}) {
		t.Fatalf("fact evidence refs = %v", n.EvidenceRefs)
	}

	// Evidence-derived edges keep the original evidence_links relation.
	edge, ok := explorationTestFindEdge(proj, parentIntent, fact1, EdgeYields)
	if !ok {
		t.Fatalf("missing hypothesis yields fact edge")
	}
	if got := edge.Payload["linkRelations"]; !reflect.DeepEqual(got, []string{EvidenceRelSupports}) {
		t.Fatalf("yields edge linkRelations = %v, want [supports]", got)
	}
	edge, ok = explorationTestFindEdge(proj, fact1, findingNode, EdgeProves)
	if !ok {
		t.Fatalf("missing evidence proves finding edge")
	}
	if got := edge.Payload["linkRelations"]; !reflect.DeepEqual(got, []string{EvidenceRelSupports}) {
		t.Fatalf("proves edge linkRelations = %v, want [supports]", got)
	}

	explorationTestAssertOrdering(t, proj)
}

func TestBuildExplorationProjectionIsDeterministicAndReadOnly(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	seed := seedExplorationTask(t, store, "det")

	// Two independent root hypotheses created in reverse ID order: the
	// projection must sort by ID, not by query/creation order.
	if _, err := store.CreateHypothesis(ctx, Hypothesis{
		ID: "det_hyp_zzz", TaskID: seed.task.ID, Title: "Second root intent",
	}); err != nil {
		t.Fatalf("create zzz hypothesis: %v", err)
	}
	if _, err := store.CreateHypothesis(ctx, Hypothesis{
		ID: "det_hyp_aaa", TaskID: seed.task.ID, Title: "First root intent",
	}); err != nil {
		t.Fatalf("create aaa hypothesis: %v", err)
	}

	tables := []string{
		"tasks", "hypotheses", "findings", "evidence", "assets",
		"evidence_links", "evidence_verifications", "graph_nodes", "graph_edges",
	}
	before := make(map[string]int, len(tables))
	for _, table := range tables {
		before[table] = explorationTestTableCount(t, store, table)
	}

	first, err := store.BuildExplorationProjection(ctx, seed.task.ID)
	if err != nil {
		t.Fatalf("first build: %v", err)
	}
	second, err := store.BuildExplorationProjection(ctx, seed.task.ID)
	if err != nil {
		t.Fatalf("second build: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("projection is not deterministic across identical builds")
	}
	if firstJSON, secondJSON := explorationTestJSON(t, first), explorationTestJSON(t, second); firstJSON != secondJSON {
		t.Fatalf("projection JSON differs across builds:\n%s\n%s", firstJSON, secondJSON)
	}

	for _, table := range tables {
		if after := explorationTestTableCount(t, store, table); after != before[table] {
			t.Fatalf("table %s changed from %d to %d rows while building the projection", table, before[table], after)
		}
	}

	// Root intents are ordered by ID even though zzz was created first.
	wantIntents := []string{
		"intent:det_hyp_aaa",
		"intent:det_hyp_child",
		"intent:det_hyp_parent",
		"intent:det_hyp_zzz",
	}
	var gotIntents []string
	for _, n := range first.Nodes {
		if n.Kind == NodeIntent {
			gotIntents = append(gotIntents, n.ID)
		}
	}
	if !reflect.DeepEqual(gotIntents, wantIntents) {
		t.Fatalf("intent order = %v, want %v", gotIntents, wantIntents)
	}

	explorationTestAssertOrdering(t, first)
}

func TestBuildExplorationProjectionGraphEdgesAndHints(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	seed := seedExplorationTask(t, store, "graph")

	graph, err := store.GetGraph(ctx, seed.task.ID)
	if err != nil {
		t.Fatalf("get graph: %v", err)
	}
	goalGraphNodeID := ""
	for _, n := range graph.Nodes {
		if n.Kind == NodeGoal {
			goalGraphNodeID = n.ID
			break
		}
	}
	if goalGraphNodeID == "" {
		t.Fatal("task goal graph node not found")
	}

	factWithEvidence, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: seed.task.ID, Kind: NodeFact, Title: "Graph fact backed by evidence",
		Status: "verified", Payload: map[string]any{"evidence_ref": seed.evidence.ID, "trust_tier": "target"},
	})
	if err != nil {
		t.Fatalf("upsert evidence-backed graph fact: %v", err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seed.task.ID, Src: goalGraphNodeID, Dst: factWithEvidence.ID, Rel: EdgeDerivedFrom,
	}); err != nil {
		t.Fatalf("add evidence-backed fact edge: %v", err)
	}

	graphFact, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: seed.task.ID, Kind: NodeFact, Title: "Graph-only fact", Status: "trusted",
	})
	if err != nil {
		t.Fatalf("upsert graph-only fact: %v", err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seed.task.ID, Src: goalGraphNodeID, Dst: graphFact.ID, Rel: EdgeDerivedFrom,
	}); err != nil {
		t.Fatalf("add graph-only fact edge: %v", err)
	}

	hint, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: seed.task.ID, Kind: NodeHint, Title: "Try the password reset flow",
		Status: "open", Payload: map[string]any{"asset_id": seed.asset.ID},
	})
	if err != nil {
		t.Fatalf("upsert hint: %v", err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seed.task.ID, Src: hint.ID, Dst: seed.parent.ID, Rel: EdgeSpawns,
	}); err != nil {
		t.Fatalf("add hint spawns intent edge: %v", err)
	}

	findingGraphNode, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: seed.task.ID, Kind: NodeFinding, Title: seed.finding.Title,
		Status: seed.finding.Status, Payload: map[string]any{"findingId": seed.finding.ID},
	})
	if err != nil {
		t.Fatalf("upsert finding graph node: %v", err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seed.task.ID, Src: goalGraphNodeID, Dst: findingGraphNode.ID, Rel: EdgeYields,
	}); err != nil {
		t.Fatalf("add goal yields finding edge: %v", err)
	}

	// An untyped relation is not part of the exploration edge vocabulary.
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seed.task.ID, Src: goalGraphNodeID, Dst: hint.ID, Rel: "supports",
	}); err != nil {
		t.Fatalf("add unsupported relation edge: %v", err)
	}

	proj, err := store.BuildExplorationProjection(ctx, seed.task.ID)
	if err != nil {
		t.Fatalf("BuildExplorationProjection: %v", err)
	}

	goalID := "goal:" + seed.task.ID
	parentIntent := "intent:" + seed.parent.ID
	findingNode := "finding:" + seed.finding.ID
	evidenceFact := "fact:" + seed.evidence.ID
	graphFactNode := "fact:" + graphFact.ID
	hintNode := "hint:" + hint.ID

	// The evidence-backed graph fact merges into the evidence-derived fact node
	// instead of producing a duplicate; the graph-only fact becomes a fact node.
	if !explorationTestHasNode(proj, evidenceFact) {
		t.Fatalf("missing evidence fact node %q", evidenceFact)
	}
	if explorationTestHasNode(proj, "fact:"+factWithEvidence.ID) {
		t.Fatalf("evidence-backed graph fact %q must merge into %q", factWithEvidence.ID, evidenceFact)
	}
	if n := explorationTestNode(t, proj, graphFactNode); n.Kind != NodeFact || n.Status != "trusted" || n.Title != "Graph-only fact" {
		t.Fatalf("graph-only fact node = %+v", n)
	}
	if n := explorationTestNode(t, proj, evidenceFact); n.Title != seed.evidence.Title {
		t.Fatalf("merged fact node title = %q, want evidence title %q", n.Title, seed.evidence.Title)
	}

	hintN := explorationTestNode(t, proj, hintNode)
	if hintN.Kind != NodeHint || hintN.Status != "open" {
		t.Fatalf("hint node = %+v", hintN)
	}
	if !reflect.DeepEqual(hintN.AssetRefs, []string{seed.asset.ID}) {
		t.Fatalf("hint asset refs = %v, want [%s]", hintN.AssetRefs, seed.asset.ID)
	}
	if !explorationTestHasAnchor(proj, hintNode, seed.asset.ID) {
		t.Fatalf("missing hint anchor %s -> %s", hintNode, seed.asset.ID)
	}

	// Recorded graph_edges are passed through when both endpoints resolve.
	for _, want := range []string{
		explorationTestEdgeKey(goalID, evidenceFact, EdgeDerivedFrom),
		explorationTestEdgeKey(goalID, graphFactNode, EdgeDerivedFrom),
		explorationTestEdgeKey(hintNode, parentIntent, EdgeSpawns),
	} {
		found := false
		for _, got := range explorationTestEdgeKeys(proj) {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing passed-through graph edge %q; edges=%v", want, explorationTestEdgeKeys(proj))
		}
	}
	if n := explorationTestEdgeCount(proj, goalID, findingNode, EdgeYields); n != 1 {
		t.Fatalf("goal yields finding edge count = %d, want 1 (synthesized + graph edge deduped)", n)
	}
	for _, e := range proj.Edges {
		if e.Relation == "supports" {
			t.Fatalf("unsupported relation leaked into projection: %+v", e)
		}
	}

	if len(proj.Nodes) != 8 {
		t.Fatalf("node count = %d, want 8; nodes=%v", len(proj.Nodes), explorationTestNodeIDs(proj))
	}
	if len(proj.Edges) != 11 {
		t.Fatalf("edge count = %d, want 11; edges=%v", len(proj.Edges), explorationTestEdgeKeys(proj))
	}
	explorationTestAssertOrdering(t, proj)
}

func TestBuildExplorationProjectionDoesNotChangeVerificationAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name: "Contradiction task", Goal: "Check candidate finding authority", Scope: []string{"auth.acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	ev, err := store.AddEvidence(ctx, Evidence{
		ID: "auth_evd_1", TaskID: task.ID, Kind: EvidenceHTTP,
		Title: "Control request returns 403", Host: "auth.acme.test",
		VerificationStatus: "unverified", Content: "GET /admin -> 403",
	})
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	asset, err := store.UpsertAsset(ctx, Asset{
		TaskID: task.ID, Type: AssetURL, Value: "https://auth.acme.test/admin", URL: "https://auth.acme.test/admin",
		RootDomain: "auth.acme.test",
	})
	if err != nil {
		t.Fatalf("upsert asset: %v", err)
	}
	finding, err := store.CreateFinding(ctx, Finding{
		ID: "auth_fnd_1", TaskID: task.ID, AssetID: asset.ID, Title: "Candidate admin bypass",
		Severity: SeverityHigh, Status: FindingCandidate, EvidenceIDs: []string{ev.ID},
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: ev.ID, TargetKind: "finding", TargetID: finding.ID, Relation: EvidenceRelContradicts,
	}); err != nil {
		t.Fatalf("link contradicting evidence: %v", err)
	}

	verificationsBefore := explorationTestTableCount(t, store, "evidence_verifications")
	proj, err := store.BuildExplorationProjection(ctx, task.ID)
	if err != nil {
		t.Fatalf("BuildExplorationProjection: %v", err)
	}

	factNode := explorationTestNode(t, proj, "fact:"+ev.ID)
	if factNode.Status != "unverified" {
		t.Fatalf("fact status = %q, want raw evidence status %q", factNode.Status, "unverified")
	}
	findingNode := explorationTestNode(t, proj, "finding:"+finding.ID)
	if findingNode.Status != FindingCandidate {
		t.Fatalf("finding status = %q, want raw candidate status (never promoted by projection)", findingNode.Status)
	}

	edge, ok := explorationTestFindEdge(proj, factNode.ID, findingNode.ID, EdgeDerivedFrom)
	if !ok {
		t.Fatalf("missing contradiction lineage edge; edges=%v", explorationTestEdgeKeys(proj))
	}
	if got := edge.Payload["linkRelations"]; !reflect.DeepEqual(got, []string{EvidenceRelContradicts}) {
		t.Fatalf("contradiction edge linkRelations = %v, want [contradicts]", got)
	}
	if _, ok := explorationTestFindEdge(proj, factNode.ID, findingNode.ID, EdgeProves); ok {
		t.Fatal("contradicting evidence must not be projected as a proves edge, even when listed in finding.evidence_ids")
	}

	stored, err := store.GetFinding(ctx, finding.ID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if stored.Status != FindingCandidate {
		t.Fatalf("stored finding status changed to %q", stored.Status)
	}
	if after := explorationTestTableCount(t, store, "evidence_verifications"); after != verificationsBefore {
		t.Fatalf("evidence_verifications changed from %d to %d rows", verificationsBefore, after)
	}
}

func TestBuildExplorationProjectionExcludesCrossTaskData(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	seedA := seedExplorationTask(t, store, "xa")
	seedB := seedExplorationTask(t, store, "xb")

	// Deliberately cross-task rows: a link from A's evidence to B's hypothesis,
	// a link from B's evidence to A's finding, and a graph edge in A that names
	// B's hypothesis. The projection must drop all of them.
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: seedA.evidence.ID, TargetKind: "hypothesis", TargetID: seedB.parent.ID, Relation: EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("link A evidence to B hypothesis: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: seedB.evidence.ID, TargetKind: "finding", TargetID: seedA.finding.ID, Relation: EvidenceRelSupports,
	}); err != nil {
		t.Fatalf("link B evidence to A finding: %v", err)
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seedA.task.ID, Src: seedB.parent.ID, Dst: seedA.finding.ID, Rel: EdgeYields,
	}); err != nil {
		t.Fatalf("add cross-task graph edge: %v", err)
	}
	// A graph fact node owned by A whose stale payload names B's evidence: the
	// node becomes a task-A fact, but B's evidence id must not be copied through.
	staleGraphFact, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: seedA.task.ID, Kind: NodeFact, Title: "Stale graph fact",
		Status: "trusted", Payload: map[string]any{"evidence_ref": seedB.evidence.ID, "trust_tier": "target"},
	})
	if err != nil {
		t.Fatalf("upsert stale graph fact: %v", err)
	}
	graphA, err := store.GetGraph(ctx, seedA.task.ID)
	if err != nil {
		t.Fatalf("get A graph: %v", err)
	}
	goalGraphNodeA := ""
	for _, n := range graphA.Nodes {
		if n.Kind == NodeGoal {
			goalGraphNodeA = n.ID
			break
		}
	}
	if goalGraphNodeA == "" {
		t.Fatal("A goal graph node not found")
	}
	if err := store.AddGraphEdge(ctx, GraphEdge{
		TaskID: seedA.task.ID, Src: goalGraphNodeA, Dst: staleGraphFact.ID, Rel: EdgeDerivedFrom,
	}); err != nil {
		t.Fatalf("add stale graph fact edge: %v", err)
	}

	// A hypothesis in A that names B's asset and B's hypothesis as its parent:
	// neither may resolve into anchors or spawns edges.
	crossHyp, err := store.CreateHypothesis(ctx, Hypothesis{
		ID: "xa_hyp_cross", TaskID: seedA.task.ID, ParentID: seedB.parent.ID,
		TargetAssetID: seedB.asset.ID, Title: "Cross-task references",
	})
	if err != nil {
		t.Fatalf("create cross-reference hypothesis: %v", err)
	}

	projA, err := store.BuildExplorationProjection(ctx, seedA.task.ID)
	if err != nil {
		t.Fatalf("build A projection: %v", err)
	}
	projB, err := store.BuildExplorationProjection(ctx, seedB.task.ID)
	if err != nil {
		t.Fatalf("build B projection: %v", err)
	}

	jsonA := explorationTestJSON(t, projA)
	for name, id := range map[string]string{
		"task": seedB.task.ID, "asset": seedB.asset.ID, "evidence": seedB.evidence.ID,
		"second evidence": seedB.second.ID, "finding": seedB.finding.ID,
		"parent hypothesis": seedB.parent.ID, "child hypothesis": seedB.child.ID,
	} {
		if strings.Contains(jsonA, id) {
			t.Fatalf("A projection leaked B's %s id %q", name, id)
		}
	}
	jsonB := explorationTestJSON(t, projB)
	for name, id := range map[string]string{
		"task": seedA.task.ID, "asset": seedA.asset.ID, "evidence": seedA.evidence.ID,
		"second evidence": seedA.second.ID, "finding": seedA.finding.ID,
		"parent hypothesis": seedA.parent.ID, "child hypothesis": seedA.child.ID,
		"cross hypothesis": crossHyp.ID,
	} {
		if strings.Contains(jsonB, id) {
			t.Fatalf("B projection leaked A's %s id %q", name, id)
		}
	}

	// The cross-reference hypothesis is a task A node, but its B references do
	// not resolve: no asset ref, no parent id payload, no spawns edge, no anchor.
	crossNode := explorationTestNode(t, projA, "intent:"+crossHyp.ID)
	if len(crossNode.AssetRefs) != 0 {
		t.Fatalf("cross-reference hypothesis asset refs = %v, want none", crossNode.AssetRefs)
	}
	if _, ok := crossNode.Payload["parentId"]; ok {
		t.Fatalf("cross-reference hypothesis payload kept cross-task parentId: %v", crossNode.Payload)
	}
	if explorationTestHasAnchor(projA, "intent:"+crossHyp.ID, seedB.asset.ID) {
		t.Fatal("cross-task anchor was created")
	}
	for _, e := range projA.Edges {
		if e.Src == "intent:"+seedB.parent.ID || e.Dst == "intent:"+seedB.parent.ID {
			t.Fatalf("cross-task graph edge leaked into A: %+v", e)
		}
	}
	if len(projA.Nodes) != 8 {
		t.Fatalf("A node count = %d, want 8; nodes=%v", len(projA.Nodes), explorationTestNodeIDs(projA))
	}
	if len(projA.Edges) != 9 {
		t.Fatalf("A edge count = %d, want 9; edges=%v", len(projA.Edges), explorationTestEdgeKeys(projA))
	}
	if len(projB.Nodes) != 6 || len(projB.Edges) != 8 {
		t.Fatalf("B shape = %d nodes / %d edges, want 6 / 8", len(projB.Nodes), len(projB.Edges))
	}
	for _, n := range projB.Nodes {
		for _, ref := range n.EvidenceRefs {
			if ref == seedA.evidence.ID {
				t.Fatalf("B node %q referenced A evidence %q", n.ID, ref)
			}
		}
	}
	explorationTestAssertOrdering(t, projA)
	explorationTestAssertOrdering(t, projB)
}
