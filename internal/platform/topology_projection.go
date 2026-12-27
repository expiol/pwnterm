package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// TopologyEventSchemaVersion identifies append-only topology.jsonl lines.
	TopologyEventSchemaVersion = "pwnterm.topology-event/1"
	// TopologySchemaVersion identifies materialized 4-zone topology snapshots.
	TopologySchemaVersion = "pwnterm.topology/1"

	// Canonical 4-zone IDs in strict left-to-right column order (0..3).
	ZoneControlPlane     = "control_plane"
	ZoneRelaysAndProxies = "relays_and_proxies"
	ZoneExternalSurface  = "external_surface"
	ZoneInternalSubnets  = "internal_subnets"
)

// TopologyMutationEvent is one append-only mutation recorded in <engDir>/topology.jsonl.
type TopologyMutationEvent struct {
	SchemaVersion string         `json:"schemaVersion"`
	Seq           int64          `json:"seq"`
	TaskID        string         `json:"taskId"`
	Kind          string         `json:"kind"`
	Zone          string         `json:"zone,omitempty"`
	NodeID        string         `json:"nodeId,omitempty"`
	EdgeID        string         `json:"edgeId,omitempty"`
	Src           string         `json:"src,omitempty"`
	Dst           string         `json:"dst,omitempty"`
	Rel           string         `json:"rel,omitempty"`
	RuntimeID     string         `json:"runtimeId,omitempty"`
	ViaRuntimeID  string         `json:"viaRuntimeId,omitempty"`
	ProxyProfile  string         `json:"proxyProfile,omitempty"`
	EvidenceID    string         `json:"evidenceId,omitempty"`
	SessionID     string         `json:"sessionId,omitempty"`
	Summary       string         `json:"summary,omitempty"`
	Attrs         map[string]any `json:"attrs,omitempty"`
	Timestamp     time.Time      `json:"timestamp"`
}

// TopologyZone describes one of the 4 strict left-to-right layout zones (0..3).
type TopologyZone struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Order     int    `json:"order"`
	NodeCount int    `json:"nodeCount"`
}

// TopologyGroup clusters external hosts by root domain or internal hosts by CIDR.
type TopologyGroup struct {
	ID        string   `json:"id"`
	Zone      string   `json:"zone"`
	Kind      string   `json:"kind"` // domain | cidr
	Label     string   `json:"label"`
	Domain    string   `json:"domain,omitempty"`
	CIDR      string   `json:"cidr,omitempty"`
	MemberIDs []string `json:"memberIds,omitempty"`
}

// TopologyNodeMetrics holds rolled-up drill-down counters for a node.
type TopologyNodeMetrics struct {
	EndpointCount         int `json:"endpointCount,omitempty"`
	ServiceCount          int `json:"serviceCount,omitempty"`
	TrafficCount          int `json:"trafficCount,omitempty"`
	EvidenceCount         int `json:"evidenceCount,omitempty"`
	VerifiedFindingCount  int `json:"verifiedFindingCount,omitempty"`
	CandidateFindingCount int `json:"candidateFindingCount,omitempty"`
	ActiveSessionCount    int `json:"activeSessionCount,omitempty"`
	CallbackEventCount    int `json:"callbackEventCount,omitempty"`
}

// TopologyNode is one visual entity in the 4-zone attack & network topology.
type TopologyNode struct {
	ID                 string              `json:"id"`
	Zone               string              `json:"zone"`
	ZoneOrder          int                 `json:"zoneOrder"`
	GroupID            string              `json:"groupId,omitempty"`
	Kind               string              `json:"kind"` // coordinator | runtime | relay | proxy_profile | listener | oast | host | service | endpoint_group | session | identity | finding
	Label              string              `json:"label"`
	Sublabel           string              `json:"sublabel,omitempty"`
	Status             string              `json:"status,omitempty"`
	Host               string              `json:"host,omitempty"`
	IP                 string              `json:"ip,omitempty"`
	Port               int                 `json:"port,omitempty"`
	Protocol           string              `json:"protocol,omitempty"`
	URL                string              `json:"url,omitempty"`
	CIDRs              []string            `json:"cidrs,omitempty"`
	Tech               []string            `json:"tech,omitempty"`
	TargetGateState    string              `json:"targetGateState,omitempty"`
	Risk               string              `json:"risk"` // critical | high | medium | low | info | candidate | none
	Verified           bool                `json:"verified,omitempty"`
	VerificationLevel  string              `json:"verificationLevel,omitempty"`
	Severity           string              `json:"severity,omitempty"`
	RuntimeID          string              `json:"runtimeId,omitempty"`
	ViaRuntimeID       string              `json:"viaRuntimeId,omitempty"`
	ProxyProfile       string              `json:"proxyProfile,omitempty"`
	IdentityRoles      []string            `json:"identityRoles,omitempty"`
	AssetIDs           []string            `json:"assetIds,omitempty"`
	FindingIDs         []string            `json:"findingIds,omitempty"`
	EvidenceIDs        []string            `json:"evidenceIds,omitempty"`
	SessionIDs         []string            `json:"sessionIds,omitempty"`
	SessionCastRelPath string              `json:"sessionCastRelPath,omitempty"`
	EndpointSamples    []string            `json:"endpointSamples,omitempty"`
	Metrics            TopologyNodeMetrics `json:"metrics,omitempty"`
	Attrs              map[string]any      `json:"attrs,omitempty"`
}

// TopologyEdge is a directed relationship carrying provenance, evidence, and session pointers.
type TopologyEdge struct {
	ID                 string         `json:"id"`
	Src                string         `json:"src"`
	Dst                string         `json:"dst"`
	Kind               string         `json:"kind"` // control_link | relay_route | advertises_cidr | probed | session_tunnel | proves_finding | attack_edge | exposes_endpoints
	Rel                string         `json:"rel,omitempty"`
	Label              string         `json:"label,omitempty"`
	Transport          string         `json:"transport,omitempty"`
	ProxyProfile       string         `json:"proxyProfile,omitempty"`
	IdentityRoles      []string       `json:"identityRoles,omitempty"`
	TrafficCount       int            `json:"trafficCount,omitempty"`
	Verified           bool           `json:"verified"`
	Confidence         float64        `json:"confidence,omitempty"`
	EvidenceIDs        []string       `json:"evidenceIds,omitempty"`
	SessionIDs         []string       `json:"sessionIds,omitempty"`
	SessionCastRelPath string         `json:"sessionCastRelPath,omitempty"`
	Attrs              map[string]any `json:"attrs,omitempty"`
}

// TopologySummary summarizes key counts across the snapshot.
type TopologySummary struct {
	TotalNodes        int `json:"totalNodes"`
	TotalEdges        int `json:"totalEdges"`
	TotalGroups       int `json:"totalGroups"`
	ExternalHosts     int `json:"externalHosts"`
	InternalHosts     int `json:"internalHosts"`
	RolledUpEndpoints int `json:"rolledUpEndpoints"`
	ActiveRelays      int `json:"activeRelays"`
	ProxyProfiles     int `json:"proxyProfiles"`
	ActiveSessions    int `json:"activeSessions"`
	VerifiedFindings  int `json:"verifiedFindings"`
	CandidateFindings int `json:"candidateFindings"`
}

// TopologySnapshot is the complete materialized 4-zone Attack & Network Topology.
type TopologySnapshot struct {
	SchemaVersion string          `json:"schemaVersion"`
	GeneratedAt   time.Time       `json:"generatedAt"`
	TaskID        string          `json:"taskId,omitempty"`
	IssueKey      string          `json:"issueKey,omitempty"`
	TaskName      string          `json:"taskName,omitempty"`
	FleetOnly     bool            `json:"fleetOnly,omitempty"`
	LastEventSeq  int64           `json:"lastEventSeq,omitempty"`
	Zones         []TopologyZone  `json:"zones"`
	Groups        []TopologyGroup `json:"groups,omitempty"`
	Nodes         []TopologyNode  `json:"nodes"`
	Edges         []TopologyEdge  `json:"edges"`
	AttackPaths   []AttackPath    `json:"attackPaths,omitempty"`
	Summary       TopologySummary `json:"summary"`
}

func canonicalTopologyZones() []TopologyZone {
	return []TopologyZone{
		{ID: ZoneControlPlane, Label: "Control Plane", Order: 0},
		{ID: ZoneRelaysAndProxies, Label: "Relays & Proxies", Order: 1},
		{ID: ZoneExternalSurface, Label: "External Surface", Order: 2},
		{ID: ZoneInternalSubnets, Label: "Internal Subnets", Order: 3},
	}
}

func zoneOrderOf(zone string) int {
	switch zone {
	case ZoneControlPlane:
		return 0
	case ZoneRelaysAndProxies:
		return 1
	case ZoneExternalSurface:
		return 2
	case ZoneInternalSubnets:
		return 3
	default:
		return 2
	}
}

// ResolveTask resolves a task reference (tsk_*, PWN-N, #N) or, when taskRef == "",
// selects the latest active/in-progress task (falling back to the most recently
// updated task). Returns ErrNotFound if no matching task exists.
func (s *Store) ResolveTask(ctx context.Context, taskRef string) (Task, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ref := strings.TrimSpace(taskRef)
	if ref != "" {
		return s.GetTask(ctx, ref)
	}
	var id string
	err := s.ReadDB().QueryRowContext(ctx, `SELECT id FROM tasks
		ORDER BY
			CASE
				WHEN status = 'running' OR board_status = 'in_progress' THEN 0
				WHEN status IN ('paused', 'queued') OR board_status IN ('in_review', 'todo', 'blocked') THEN 1
				ELSE 2
			END ASC,
			updated_at DESC,
			created_at DESC
		LIMIT 1`).Scan(&id)
	if err != nil || strings.TrimSpace(id) == "" {
		return Task{}, ErrNotFound
	}
	return s.GetTask(ctx, id)
}

// RecordTopologyMutation assigns a strictly monotonic per-task Seq and appends
// ev to <engDir>/topology.jsonl with 0600 permissions.
func (s *Store) RecordTopologyMutation(ctx context.Context, ev TopologyMutationEvent) (TopologyMutationEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	taskRef := strings.TrimSpace(ev.TaskID)
	if taskRef == "" {
		return TopologyMutationEvent{}, fmt.Errorf("topology mutation task_id is required")
	}
	if tk, err := s.GetTask(ctx, taskRef); err == nil {
		ev.TaskID = tk.ID
	} else {
		ev.TaskID = taskRef
	}
	ev.SchemaVersion = TopologyEventSchemaVersion
	ev.Kind = strings.TrimSpace(ev.Kind)
	if ev.Kind == "" {
		ev.Kind = "topology_updated"
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	dir, err := s.EnsureEngagementDir(ctx, ev.TaskID)
	if err != nil {
		return TopologyMutationEvent{}, err
	}
	path := filepath.Join(dir, "topology.jsonl")
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()

	existing, err := readJSONLinesUnlocked[TopologyMutationEvent](path)
	if err != nil {
		return TopologyMutationEvent{}, err
	}
	var maxSeq int64
	for _, item := range existing {
		if item.Seq > maxSeq {
			maxSeq = item.Seq
		}
	}
	if ev.Seq <= maxSeq {
		ev.Seq = maxSeq + 1
	}
	if err := appendJSONLineUnlocked(path, ev); err != nil {
		return TopologyMutationEvent{}, err
	}
	return ev, nil
}

// ListTopologyMutations reads all recorded topology mutation events for taskRef.
func (s *Store) ListTopologyMutations(ctx context.Context, taskRef string) ([]TopologyMutationEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	taskRef = strings.TrimSpace(taskRef)
	if taskRef == "" {
		return nil, fmt.Errorf("task_id is required")
	}
	if tk, err := s.GetTask(ctx, taskRef); err == nil {
		taskRef = tk.ID
	}
	dir, err := s.EngagementDir(ctx, taskRef)
	if err != nil {
		return nil, err
	}
	return readJSONLines[TopologyMutationEvent](s, filepath.Join(dir, "topology.jsonl"))
}

// SyncTopologySnapshot builds the 4-zone TopologySnapshot for taskID and
// atomically materializes it to <engDir>/topology.json (mode 0600).
func (s *Store) SyncTopologySnapshot(ctx context.Context, taskID string) (TopologySnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap, err := s.BuildTopologySnapshot(ctx, taskID)
	if err != nil {
		return TopologySnapshot{}, err
	}
	if strings.TrimSpace(snap.TaskID) != "" {
		dir, derr := s.EnsureEngagementDir(ctx, snap.TaskID)
		if derr != nil {
			return TopologySnapshot{}, derr
		}
		if werr := s.writeAtomicJSON(filepath.Join(dir, "topology.json"), snap); werr != nil {
			return TopologySnapshot{}, werr
		}
	}
	return snap, nil
}

type parsedCIDRRule struct {
	raw       string
	net       *net.IPNet
	ones      int
	runtimeID string
}

var twoLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.br": true, "com.hk": true, "com.tw": true, "com.sg": true,
}

func deriveRootDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	host = strings.TrimPrefix(host, "*.")
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return ""
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if twoLabelPublicSuffixes[lastTwo] && len(labels) >= 3 {
		return labels[len(labels)-3] + "." + lastTwo
	}
	return lastTwo
}

func isCGNATIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func isInternalIP(ip net.IP, cidrRules []parsedCIDRRule) (bool, string) {
	if ip == nil {
		return false, ""
	}
	bestCIDR := ""
	bestOnes := -1
	for _, r := range cidrRules {
		if r.net != nil && r.net.Contains(ip) && r.ones > bestOnes {
			bestOnes = r.ones
			bestCIDR = r.raw
		}
	}
	if bestCIDR != "" {
		return true, bestCIDR
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || isCGNATIPv4(ip) {
		if ip4 := ip.To4(); ip4 != nil {
			return true, fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
		}
		masked := ip.Mask(net.CIDRMask(64, 128))
		return true, masked.String() + "/64"
	}
	return false, ""
}

func isInternalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	for _, suffix := range []string{".internal", ".local", ".corp", ".lan", ".intranet", ".home.arpa", ".svc", ".cluster.local"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return !strings.Contains(h, ".")
}

func classifyTargetZoneAndGroup(host, ip, explicitRootDomain string, cidrRules []parsedCIDRRule) (zone, groupID, groupKind, groupLabel, domainVal, cidrVal string) {
	cleanHost := TargetHost(host)
	cleanIP := strings.TrimSpace(ip)
	if hIP := net.ParseIP(cleanHost); hIP != nil && cleanIP == "" {
		cleanIP = hIP.String()
	}

	for _, cand := range []string{cleanIP, cleanHost} {
		if parsed := net.ParseIP(cand); parsed != nil {
			if internal, matchedCIDR := isInternalIP(parsed, cidrRules); internal {
				return ZoneInternalSubnets, "grp:cidr:" + matchedCIDR, "cidr", matchedCIDR, "", matchedCIDR
			}
		}
	}
	if isInternalHostname(cleanHost) {
		suffix := "internal.local"
		if idx := strings.LastIndex(cleanHost, "."); idx >= 0 && idx+1 < len(cleanHost) {
			suffix = "*." + cleanHost[idx+1:]
		}
		return ZoneInternalSubnets, "grp:cidr:" + suffix, "cidr", suffix, "", suffix
	}

	rootDom := strings.ToLower(strings.TrimSpace(explicitRootDomain))
	if rootDom == "" {
		rootDom = deriveRootDomain(cleanHost)
	}
	if rootDom != "" {
		return ZoneExternalSurface, "grp:domain:" + rootDom, "domain", rootDom, rootDom, ""
	}
	return ZoneExternalSurface, "", "", "", "", ""
}

func severityRankScore(sev string) int {
	switch NormalizeSeverity(sev) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func isSessionActive(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "running", "active", "open", "idle", "attached":
		return true
	default:
		return false
	}
}

func isListenerActive(l StoredListener) bool {
	if !l.ClosedAt.IsZero() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(l.Status)) {
	case "closed", "stopped", "failed", "terminated":
		return false
	default:
		return true
	}
}

// BuildTopologySnapshot projects the 4-zone Attack & Network Topology Snapshot
// (`pwnterm.topology/1`) for taskRef (`tsk_*`, `PWN-N`, or `""` for latest
// active/most-recent task, falling back to a workspace fleet-only snapshot when
// no tasks exist).
func (s *Store) BuildTopologySnapshot(ctx context.Context, taskRef string) (TopologySnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	zones := canonicalTopologyZones()

	var task Task
	fleetOnly := false
	resolvedTask, terr := s.ResolveTask(ctx, taskRef)
	if terr != nil {
		if strings.TrimSpace(taskRef) == "" && errors.Is(terr, ErrNotFound) {
			fleetOnly = true
		} else {
			return TopologySnapshot{}, terr
		}
	} else {
		task = resolvedTask
	}

	taskID := task.ID
	runtimes, _ := s.ListRuntimes(ctx)

	var (
		assets          []Asset
		findings        []Finding
		evidenceList    []Evidence
		trafficList     []Traffic
		identities      []Identity
		sessions        []StoredSession
		listeners       []StoredListener
		oastList        []OASTInteraction
		oastEvents      []OASTEvent
		relayAudits     []RelayAuditRecord
		targetApprovals []TargetApproval
		attackEdges     []AttackEdge
		attackPaths     []AttackPath
		lastEventSeq    int64
	)

	if !fleetOnly {
		assets, _ = s.ListAssets(ctx, taskID, "", 2000)
		findings, _ = s.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
		evidenceList, _ = s.ListEvidence(ctx, taskID, "", 1000)
		trafficList, _ = s.ListTrafficAll(ctx, taskID, 10000)
		identities, _ = s.ListIdentities(ctx, taskID)
		sessions, _ = s.ListStoredSessions(ctx, taskID)
		listeners, _ = s.ListStoredListeners(ctx, taskID)
		oastList, _ = s.ListOASTInteractions(ctx, taskID, 200)
		oastEvents, _ = s.ListOASTEvents(ctx, taskID, "")
		relayAudits, _ = s.ListRelayAudit(ctx, taskID, "", 500)
		targetApprovals, _ = s.ListTargetApprovals(ctx, taskID)
		attackEdges, _ = s.ListAttackEdges(ctx, taskID)
		attackPaths, _ = s.QueryAttackPaths(ctx, taskID, "", "", 6, 10)
		if muts, merr := s.ListTopologyMutations(ctx, taskID); merr == nil {
			for _, m := range muts {
				if m.Seq > lastEventSeq {
					lastEventSeq = m.Seq
				}
			}
		}
	} else {
		relayAudits, _ = s.ListRelayAudit(ctx, "", "", 200)
		listeners, _ = s.ListStoredListeners(ctx, "")
		sessions, _ = s.ListStoredSessions(ctx, "")
	}

	// Map runtime IDs and names for canonical node resolution.
	runtimeByKey := map[string]RuntimeNode{}
	for _, rt := range runtimes {
		runtimeByKey[strings.TrimSpace(rt.ID)] = rt
		if rt.Name != "" {
			runtimeByKey[strings.ToLower(strings.TrimSpace(rt.Name))] = rt
		}
	}

	resolveRuntimeID := func(ref string) string {
		ref = strings.TrimSpace(ref)
		if ref == "" || ref == "local" || ref == "local-cli" {
			if _, ok := runtimeByKey["local"]; ok {
				return "local"
			}
			for _, rt := range runtimes {
				if strings.EqualFold(rt.Transport, "local") || strings.EqualFold(rt.ID, "local") {
					return rt.ID
				}
			}
			return "local"
		}
		if rt, ok := runtimeByKey[ref]; ok {
			return rt.ID
		}
		if rt, ok := runtimeByKey[strings.ToLower(ref)]; ok {
			return rt.ID
		}
		return ref
	}

	// Identify relay runtime IDs: explicit role=="relay" OR referenced via default_via / via_runtime_id / relay_audit.
	relayRuntimeIDs := map[string]bool{}
	markRelay := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || ref == "local" {
			return
		}
		relayRuntimeIDs[resolveRuntimeID(ref)] = true
	}
	for _, rt := range runtimes {
		if strings.EqualFold(strings.TrimSpace(rt.Role), "relay") {
			relayRuntimeIDs[rt.ID] = true
		}
		if strings.TrimSpace(rt.DefaultVia) != "" {
			markRelay(rt.DefaultVia)
		}
	}
	for _, a := range assets {
		markRelay(a.ViaRuntimeID)
	}
	for _, tr := range trafficList {
		markRelay(tr.ViaRuntimeID)
	}
	for _, ev := range evidenceList {
		markRelay(ev.ViaRuntimeID)
	}
	for _, f := range findings {
		markRelay(f.ViaRuntimeID)
	}
	for _, ses := range sessions {
		markRelay(ses.ViaRuntimeID)
	}
	for _, lst := range listeners {
		markRelay(lst.ViaRuntimeID)
	}
	for _, ra := range relayAudits {
		markRelay(ra.ViaRuntimeID)
	}

	// Collect RuntimeNode.InternalCIDRs rules.
	var cidrRules []parsedCIDRRule
	for _, rt := range runtimes {
		for _, rawCIDR := range rt.InternalCIDRs {
			rawCIDR = strings.TrimSpace(rawCIDR)
			if rawCIDR == "" {
				continue
			}
			if _, ipNet, err := net.ParseCIDR(rawCIDR); err == nil && ipNet != nil {
				ones, _ := ipNet.Mask.Size()
				cidrRules = append(cidrRules, parsedCIDRRule{
					raw:       ipNet.String(),
					net:       ipNet,
					ones:      ones,
					runtimeID: rt.ID,
				})
			}
		}
	}

	nodesByID := map[string]*TopologyNode{}
	var nodeOrder []string
	upsertNode := func(n TopologyNode) *TopologyNode {
		n.ZoneOrder = zoneOrderOf(n.Zone)
		if n.Risk == "" {
			n.Risk = "none"
		}
		if existing, ok := nodesByID[n.ID]; ok {
			return existing
		}
		cp := n
		nodesByID[n.ID] = &cp
		nodeOrder = append(nodeOrder, n.ID)
		return &cp
	}

	groupsByID := map[string]*TopologyGroup{}
	var groupOrder []string
	ensureGroup := func(id, zone, kind, label, domainVal, cidrVal string) *TopologyGroup {
		if id == "" {
			return nil
		}
		if g, ok := groupsByID[id]; ok {
			return g
		}
		g := &TopologyGroup{
			ID:     id,
			Zone:   zone,
			Kind:   kind,
			Label:  label,
			Domain: domainVal,
			CIDR:   cidrVal,
		}
		groupsByID[id] = g
		groupOrder = append(groupOrder, id)
		return g
	}
	addGroupMember := func(groupID, nodeID string) {
		if g, ok := groupsByID[groupID]; ok && nodeID != "" {
			g.MemberIDs = appendUniqueTrimmed(g.MemberIDs, nodeID)
		}
	}

	edgesByID := map[string]*TopologyEdge{}
	var edgeOrder []string
	upsertEdge := func(e TopologyEdge) *TopologyEdge {
		if e.Src == "" || e.Dst == "" || e.Src == e.Dst {
			return nil
		}
		if e.ID == "" {
			e.ID = fmt.Sprintf("edg:%s:%s->%s", firstNonEmptyStr(e.Kind, e.Rel, "link"), e.Src, e.Dst)
			if e.Rel != "" && e.Kind == "attack_edge" {
				e.ID = fmt.Sprintf("edg:attack:%s:%s->%s", e.Rel, e.Src, e.Dst)
			}
		}
		if existing, ok := edgesByID[e.ID]; ok {
			existing.TrafficCount += e.TrafficCount
			existing.IdentityRoles = appendUniqueTrimmed(existing.IdentityRoles, e.IdentityRoles...)
			existing.EvidenceIDs = appendUniqueTrimmed(existing.EvidenceIDs, e.EvidenceIDs...)
			existing.SessionIDs = appendUniqueTrimmed(existing.SessionIDs, e.SessionIDs...)
			if e.Verified {
				existing.Verified = true
			}
			if e.Confidence > existing.Confidence {
				existing.Confidence = e.Confidence
			}
			if existing.ProxyProfile == "" && e.ProxyProfile != "" {
				existing.ProxyProfile = e.ProxyProfile
			}
			if existing.SessionCastRelPath == "" && e.SessionCastRelPath != "" {
				existing.SessionCastRelPath = e.SessionCastRelPath
			}
			return existing
		}
		cp := e
		edgesByID[e.ID] = &cp
		edgeOrder = append(edgeOrder, e.ID)
		return &cp
	}

	// --- Zone 0 & Zone 1: Coordinator, Runtimes, Relays ------------------
	var taskIdentityRoles []string
	for _, ident := range identities {
		taskIdentityRoles = appendUniqueTrimmed(taskIdentityRoles, ident.RoleName)
	}
	sort.Strings(taskIdentityRoles)

	coordinatorNodeID := "rt:local"
	hasLocalRow := false
	for _, rt := range runtimes {
		if strings.EqualFold(rt.ID, "local") || strings.EqualFold(rt.Transport, "local") {
			hasLocalRow = true
			coordinatorNodeID = "rt:" + rt.ID
			break
		}
	}
	if !hasLocalRow {
		upsertNode(TopologyNode{
			ID:            "rt:local",
			Zone:          ZoneControlPlane,
			Kind:          "coordinator",
			Label:         "Local Coordinator",
			Sublabel:      "brain · local",
			Status:        "online",
			RuntimeID:     "local",
			IdentityRoles: taskIdentityRoles,
			Risk:          "none",
		})
	}

	activeRelaysCount := 0
	for _, rt := range runtimes {
		nodeID := "rt:" + rt.ID
		isRelay := relayRuntimeIDs[rt.ID] && nodeID != coordinatorNodeID
		zone := ZoneControlPlane
		kind := "runtime"
		if nodeID == coordinatorNodeID || strings.EqualFold(rt.Role, "brain") {
			kind = "coordinator"
		}
		if isRelay {
			zone = ZoneRelaysAndProxies
			kind = "relay"
			activeRelaysCount++
		}
		var normCIDRs []string
		for _, c := range rt.InternalCIDRs {
			if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil && ipNet != nil {
				normCIDRs = appendUniqueTrimmed(normCIDRs, ipNet.String())
			} else if strings.TrimSpace(c) != "" {
				normCIDRs = appendUniqueTrimmed(normCIDRs, strings.TrimSpace(c))
			}
		}
		n := upsertNode(TopologyNode{
			ID:        nodeID,
			Zone:      zone,
			Kind:      kind,
			Label:     firstNonEmptyStr(rt.Name, rt.Hostname, rt.ID),
			Sublabel:  strings.TrimSpace(strings.Join(filterNonEmpty(rt.Role, rt.Transport, rt.EgressIP), " · ")),
			Status:    firstNonEmptyStr(rt.Status, "online"),
			IP:        rt.EgressIP,
			CIDRs:     normCIDRs,
			RuntimeID: rt.ID,
			ViaRuntimeID: func() string {
				if rt.DefaultVia != "" {
					return resolveRuntimeID(rt.DefaultVia)
				}
				return ""
			}(),
			Risk: "none",
			Attrs: func() map[string]any {
				m := map[string]any{}
				if rt.Hostname != "" {
					m["hostname"] = rt.Hostname
				}
				if rt.SSHTarget != "" {
					m["sshTarget"] = RedactURL(rt.SSHTarget)
				}
				if len(rt.Capabilities) > 0 {
					m["capabilities"] = rt.Capabilities
				}
				if len(m) == 0 {
					return nil
				}
				return m
			}(),
		})
		if nodeID == coordinatorNodeID && len(taskIdentityRoles) > 0 {
			n.IdentityRoles = appendUniqueTrimmed(n.IdentityRoles, taskIdentityRoles...)
		}
		if nodeID != coordinatorNodeID {
			upsertEdge(TopologyEdge{
				Src:       coordinatorNodeID,
				Dst:       nodeID,
				Kind:      "control_link",
				Rel:       "controls",
				Transport: firstNonEmptyStr(rt.Transport, "ws"),
				Label:     firstNonEmptyStr(rt.Transport, "ws"),
				Verified:  true,
			})
		}
	}

	// Synthesize stub relay nodes for any referenced ViaRuntimeID not present in runtimes table.
	for relayID := range relayRuntimeIDs {
		nodeID := "rt:" + relayID
		if _, exists := nodesByID[nodeID]; !exists {
			activeRelaysCount++
			upsertNode(TopologyNode{
				ID:        nodeID,
				Zone:      ZoneRelaysAndProxies,
				Kind:      "relay",
				Label:     relayID,
				Sublabel:  "relay",
				Status:    "unknown",
				RuntimeID: relayID,
				Risk:      "none",
			})
			upsertEdge(TopologyEdge{
				Src:       coordinatorNodeID,
				Dst:       nodeID,
				Kind:      "control_link",
				Rel:       "controls",
				Transport: "relay",
				Verified:  false,
			})
		}
	}

	// DefaultVia edges & advertised internal CIDRs.
	for _, rt := range runtimes {
		srcID := "rt:" + rt.ID
		if strings.TrimSpace(rt.DefaultVia) != "" {
			viaID := "rt:" + resolveRuntimeID(rt.DefaultVia)
			upsertEdge(TopologyEdge{
				Src:      srcID,
				Dst:      viaID,
				Kind:     "relay_route",
				Rel:      "default_via",
				Label:    "default_via",
				Verified: true,
			})
		}
		for _, c := range nodesByID[srcID].CIDRs {
			grp := ensureGroup("grp:cidr:"+c, ZoneInternalSubnets, "cidr", c, "", c)
			if grp != nil {
				upsertEdge(TopologyEdge{
					Src:      srcID,
					Dst:      grp.ID,
					Kind:     "advertises_cidr",
					Rel:      "advertises_cidr",
					Label:    c,
					Verified: true,
				})
			}
		}
	}

	// Proxy profiles in Zone 1 (`relays_and_proxies`).
	proxyNames := map[string]bool{}
	if !fleetOnly {
		if p := strings.TrimSpace(task.DefaultProxyProfile); p != "" {
			proxyNames[p] = true
		}
		for _, p := range task.AllowedProxyProfiles {
			if p = strings.TrimSpace(p); p != "" {
				proxyNames[p] = true
			}
		}
		for _, tr := range trafficList {
			if p := strings.TrimSpace(tr.ProxyProfile); p != "" {
				proxyNames[p] = true
			}
		}
		for _, ev := range evidenceList {
			if ev.Meta != nil && ev.Meta.HTTP != nil {
				if p := strings.TrimSpace(ev.Meta.HTTP.ProxyProfile); p != "" {
					proxyNames[p] = true
				}
			}
		}
	}
	sortedProxies := make([]string, 0, len(proxyNames))
	for p := range proxyNames {
		sortedProxies = append(sortedProxies, p)
	}
	sort.Strings(sortedProxies)
	for _, p := range sortedProxies {
		isDefault := strings.EqualFold(p, strings.TrimSpace(task.DefaultProxyProfile))
		sublabel := "egress proxy profile"
		if isDefault {
			sublabel = "default egress proxy"
		}
		upsertNode(TopologyNode{
			ID:           "prx:" + p,
			Zone:         ZoneRelaysAndProxies,
			Kind:         "proxy_profile",
			Label:        p,
			Sublabel:     sublabel,
			Status:       "configured",
			ProxyProfile: p,
			Risk:         "none",
			Attrs:        map[string]any{"default": isDefault},
		})
		if isDefault {
			upsertEdge(TopologyEdge{
				Src:          coordinatorNodeID,
				Dst:          "prx:" + p,
				Kind:         "relay_route",
				Rel:          "default_proxy",
				Label:        p,
				ProxyProfile: p,
				Verified:     true,
			})
		}
	}

	// Active Listeners & OAST Interactions in Zone 1 (`relays_and_proxies`).
	for _, lst := range listeners {
		if !isListenerActive(lst) {
			continue
		}
		lstNodeID := "lst:" + lst.ID
		rtID := resolveRuntimeID(lst.RuntimeID)
		upsertNode(TopologyNode{
			ID:           lstNodeID,
			Zone:         ZoneRelaysAndProxies,
			Kind:         "listener",
			Label:        fmt.Sprintf("%s %s:%d", strings.ToUpper(firstNonEmptyStr(lst.Protocol, "tcp")), firstNonEmptyStr(lst.BindAddr, "0.0.0.0"), lst.Port),
			Sublabel:     lst.Status,
			Status:       lst.Status,
			Port:         lst.Port,
			Protocol:     lst.Protocol,
			RuntimeID:    rtID,
			ViaRuntimeID: lst.ViaRuntimeID,
			SessionIDs:   filterNonEmpty(lst.SessionID),
			Risk:         "none",
		})
		ownerNode := "rt:" + rtID
		if lst.ViaRuntimeID != "" {
			ownerNode = "rt:" + resolveRuntimeID(lst.ViaRuntimeID)
		}
		upsertEdge(TopologyEdge{
			Src:      ownerNode,
			Dst:      lstNodeID,
			Kind:     "control_link",
			Rel:      "listens",
			Verified: true,
		})
	}

	oastEventsByInteraction := map[string][]OASTEvent{}
	for _, oev := range oastEvents {
		oastEventsByInteraction[oev.InteractionID] = append(oastEventsByInteraction[oev.InteractionID], oev)
	}
	for _, oa := range oastList {
		evts := oastEventsByInteraction[oa.ID]
		oaNodeID := "oast:" + oa.ID
		upsertNode(TopologyNode{
			ID:         oaNodeID,
			Zone:       ZoneRelaysAndProxies,
			Kind:       "oast",
			Label:      firstNonEmptyStr(oa.Label, oa.ID),
			Sublabel:   oa.ListenAddr,
			Status:     oa.Status,
			URL:        oa.CallbackURL,
			FindingIDs: filterNonEmpty(oa.FindingID),
			Risk:       "none",
			Metrics: TopologyNodeMetrics{
				CallbackEventCount: len(evts),
			},
		})
		upsertEdge(TopologyEdge{
			Src:      coordinatorNodeID,
			Dst:      oaNodeID,
			Kind:     "control_link",
			Rel:      "oast_listener",
			Verified: true,
		})
	}

	// --- Zone 2 (`external_surface`) & Zone 3 (`internal_subnets`) -------
	gateStateByHost := map[string]string{}
	for _, ta := range targetApprovals {
		if h := TargetHost(ta.Host); h != "" {
			gateStateByHost[h] = ta.State
		}
	}
	defaultGateState := TargetGateUnregistered
	if !fleetOnly && !task.TargetGateEnabled {
		defaultGateState = TargetGateDisabled
	}

	type hostRollup struct {
		host            string
		ip              string
		rootDomain      string
		ports           []int
		protocols       []string
		url             string
		title           string
		tech            []string
		assetIDs        []string
		endpointAssets  []string
		endpointSamples []string
		endpointCount   int
		serviceAssets   []Asset
		nonServiceCount int
		evidenceIDs     []string
		identityRoles   []string
		trafficCount    int
		viaRuntimeID    string
		runtimeID       string
	}
	hostsMap := map[string]*hostRollup{}
	ensureHostRollup := func(rawHost, rawIP, rawRootDomain string) *hostRollup {
		h := TargetHost(rawHost)
		if h == "" && rawIP != "" {
			h = TargetHost(rawIP)
		}
		if h == "" || strings.Contains(h, "*") {
			return nil
		}
		hr, ok := hostsMap[h]
		if !ok {
			hr = &hostRollup{host: h}
			hostsMap[h] = hr
		}
		if hr.ip == "" && strings.TrimSpace(rawIP) != "" {
			hr.ip = strings.TrimSpace(rawIP)
		}
		if hr.ip == "" && net.ParseIP(h) != nil {
			hr.ip = h
		}
		if hr.rootDomain == "" && strings.TrimSpace(rawRootDomain) != "" {
			hr.rootDomain = strings.ToLower(strings.TrimSpace(rawRootDomain))
		}
		return hr
	}

	for _, a := range assets {
		h, p := resolveHostAndPort(firstNonEmptyStr(a.URL, a.Value), a.Value)
		if h == "" && a.IP != "" {
			h = TargetHost(a.IP)
		}
		hr := ensureHostRollup(h, a.IP, a.RootDomain)
		if hr == nil {
			continue
		}
		port := a.Port
		if port == 0 {
			port = p
		}
		if strings.EqualFold(strings.TrimSpace(a.Type), AssetEndpoint) {
			hr.endpointCount++
			hr.endpointAssets = appendUniqueTrimmed(hr.endpointAssets, a.ID)
			sample := strings.TrimSpace(firstNonEmptyStr(a.URL, a.Value))
			if sample != "" && len(hr.endpointSamples) < 12 {
				hr.endpointSamples = appendUniqueTrimmed(hr.endpointSamples, RedactURL(sample))
			}
			continue
		}
		hr.assetIDs = appendUniqueTrimmed(hr.assetIDs, a.ID)
		hr.tech = appendUniqueTrimmed(hr.tech, a.Tech...)
		if a.SourceEvidenceID != "" {
			hr.evidenceIDs = appendUniqueTrimmed(hr.evidenceIDs, a.SourceEvidenceID)
		}
		if hr.url == "" && a.URL != "" {
			hr.url = RedactURL(a.URL)
		}
		if hr.title == "" && a.Title != "" {
			hr.title = a.Title
		}
		if hr.viaRuntimeID == "" && a.ViaRuntimeID != "" {
			hr.viaRuntimeID = resolveRuntimeID(a.ViaRuntimeID)
		}
		if hr.runtimeID == "" && a.RuntimeID != "" {
			hr.runtimeID = resolveRuntimeID(a.RuntimeID)
		}
		if port > 0 {
			hasPort := false
			for _, existingPort := range hr.ports {
				if existingPort == port {
					hasPort = true
					break
				}
			}
			if !hasPort {
				hr.ports = append(hr.ports, port)
			}
		}
		if proto := firstNonEmptyStr(a.Service, a.Protocol); proto != "" {
			hr.protocols = appendUniqueTrimmed(hr.protocols, proto)
		}
		if strings.EqualFold(strings.TrimSpace(a.Type), AssetService) && port > 0 {
			aCopy := a
			aCopy.Port = port
			hr.serviceAssets = append(hr.serviceAssets, aCopy)
		} else {
			hr.nonServiceCount++
		}
	}

	// Ensure hosts observed in traffic, evidence, findings, or relay audit also materialize.
	for _, tr := range trafficList {
		h, p := resolveHostAndPort(tr.URL, tr.Host)
		hr := ensureHostRollup(h, "", "")
		if hr == nil {
			continue
		}
		hr.trafficCount++
		hr.identityRoles = appendUniqueTrimmed(hr.identityRoles, tr.IdentityRole)
		if p > 0 && len(hr.ports) == 0 {
			hr.ports = append(hr.ports, p)
		}
	}
	for _, ev := range evidenceList {
		evURL := ""
		if ev.Meta != nil && ev.Meta.HTTP != nil {
			evURL = ev.Meta.HTTP.URL
		} else if ev.Meta != nil && ev.Meta.Matrix != nil {
			evURL = ev.Meta.Matrix.URL
		}
		h, _ := resolveHostAndPort(evURL, ev.Host)
		if hr := ensureHostRollup(h, "", ""); hr != nil {
			hr.evidenceIDs = appendUniqueTrimmed(hr.evidenceIDs, ev.ID)
			if ev.Meta != nil && ev.Meta.HTTP != nil {
				hr.identityRoles = appendUniqueTrimmed(hr.identityRoles, ev.Meta.HTTP.IdentityRole)
			}
		}
	}
	for _, ra := range relayAudits {
		if !fleetOnly {
			h, p := resolveHostAndPort(ra.Target, ra.Target)
			if hr := ensureHostRollup(h, "", ""); hr != nil && p > 0 && len(hr.ports) == 0 {
				hr.ports = append(hr.ports, p)
			}
		}
	}

	// Map host and host:port -> primary node ID in Zone 2 / Zone 3.
	targetNodeByHost := map[string]string{}
	targetNodeByHostPort := map[string]string{}
	targetNodeByAssetID := map[string]string{}

	hostKeys := make([]string, 0, len(hostsMap))
	for h := range hostsMap {
		hostKeys = append(hostKeys, h)
	}
	sort.Strings(hostKeys)

	externalHostsCount := 0
	internalHostsCount := 0
	rolledUpEndpointsTotal := 0

	for _, h := range hostKeys {
		hr := hostsMap[h]
		sort.Ints(hr.ports)
		sort.Strings(hr.identityRoles)
		zone, grpID, grpKind, grpLabel, domVal, cidrVal := classifyTargetZoneAndGroup(hr.host, hr.ip, hr.rootDomain, cidrRules)
		if grpID != "" {
			ensureGroup(grpID, zone, grpKind, grpLabel, domVal, cidrVal)
		}
		if zone == ZoneInternalSubnets {
			internalHostsCount++
		} else {
			externalHostsCount++
		}

		gateState := defaultGateState
		if st, ok := gateStateByHost[hr.host]; ok && st != "" {
			gateState = st
		}

		hostNodeID := "hst:" + hr.host
		label := hr.host
		var primaryPort int
		var primaryProto string
		if len(hr.ports) == 1 {
			primaryPort = hr.ports[0]
			if hr.nonServiceCount == 0 && len(hr.serviceAssets) == 1 {
				label = fmt.Sprintf("%s:%d", hr.host, primaryPort)
			}
		}
		if len(hr.protocols) > 0 {
			primaryProto = strings.Join(hr.protocols, ",")
		}
		hostKind := "host"
		if hr.nonServiceCount == 0 && len(hr.serviceAssets) == 1 && hr.endpointCount == 0 {
			hostKind = "service"
		}

		upsertNode(TopologyNode{
			ID:              hostNodeID,
			Zone:            zone,
			GroupID:         grpID,
			Kind:            hostKind,
			Label:           label,
			Sublabel:        firstNonEmptyStr(hr.title, primaryProto, hr.ip),
			Host:            hr.host,
			IP:              hr.ip,
			Port:            primaryPort,
			Protocol:        primaryProto,
			URL:             hr.url,
			Tech:            hr.tech,
			TargetGateState: gateState,
			Risk:            "none",
			RuntimeID:       hr.runtimeID,
			ViaRuntimeID:    hr.viaRuntimeID,
			IdentityRoles:   hr.identityRoles,
			AssetIDs:        hr.assetIDs,
			EvidenceIDs:     hr.evidenceIDs,
			EndpointSamples: hr.endpointSamples,
			Metrics: TopologyNodeMetrics{
				EndpointCount: hr.endpointCount,
				ServiceCount:  len(hr.serviceAssets),
				TrafficCount:  hr.trafficCount,
				EvidenceCount: len(hr.evidenceIDs),
			},
		})
		addGroupMember(grpID, hostNodeID)
		targetNodeByHost[hr.host] = hostNodeID
		if hr.ip != "" {
			if _, exists := targetNodeByHost[hr.ip]; !exists {
				targetNodeByHost[hr.ip] = hostNodeID
			}
		}
		for _, p := range hr.ports {
			targetNodeByHostPort[fmt.Sprintf("%s:%d", hr.host, p)] = hostNodeID
			if hr.ip != "" {
				targetNodeByHostPort[fmt.Sprintf("%s:%d", hr.ip, p)] = hostNodeID
			}
		}
		for _, aid := range hr.assetIDs {
			targetNodeByAssetID[aid] = hostNodeID
		}

		// When a host has multiple distinct service assets, materialize child service nodes.
		if len(hr.serviceAssets) > 1 {
			for _, sa := range hr.serviceAssets {
				svcNodeID := fmt.Sprintf("svc:%s:%d", hr.host, sa.Port)
				proto := firstNonEmptyStr(sa.Service, sa.Protocol, "tcp")
				upsertNode(TopologyNode{
					ID:              svcNodeID,
					Zone:            zone,
					GroupID:         grpID,
					Kind:            "service",
					Label:           fmt.Sprintf("%s:%d", hr.host, sa.Port),
					Sublabel:        strings.TrimSpace(proto + " " + sa.Version),
					Host:            hr.host,
					IP:              firstNonEmptyStr(sa.IP, hr.ip),
					Port:            sa.Port,
					Protocol:        proto,
					TargetGateState: gateState,
					Risk:            "none",
					AssetIDs:        []string{sa.ID},
					EvidenceIDs:     filterNonEmpty(sa.SourceEvidenceID),
				})
				addGroupMember(grpID, svcNodeID)
				targetNodeByHostPort[fmt.Sprintf("%s:%d", hr.host, sa.Port)] = svcNodeID
				if hr.ip != "" {
					targetNodeByHostPort[fmt.Sprintf("%s:%d", hr.ip, sa.Port)] = svcNodeID
				}
				targetNodeByAssetID[sa.ID] = svcNodeID
			}
		}

		// Roll up endpoint assets onto a single endpoint_group node per host (anti-hairball!).
		if hr.endpointCount > 0 {
			rolledUpEndpointsTotal += hr.endpointCount
			epgID := "epg:" + hr.host
			upsertNode(TopologyNode{
				ID:              epgID,
				Zone:            zone,
				GroupID:         grpID,
				Kind:            "endpoint_group",
				Label:           fmt.Sprintf("%s (%d endpoints)", hr.host, hr.endpointCount),
				Sublabel:        "rolled-up API/web routes",
				Host:            hr.host,
				IP:              hr.ip,
				TargetGateState: gateState,
				Risk:            "none",
				AssetIDs:        hr.endpointAssets,
				EndpointSamples: hr.endpointSamples,
				Metrics: TopologyNodeMetrics{
					EndpointCount: hr.endpointCount,
				},
			})
			addGroupMember(grpID, epgID)
			for _, eid := range hr.endpointAssets {
				targetNodeByAssetID[eid] = hostNodeID
			}
			upsertEdge(TopologyEdge{
				Src:      hostNodeID,
				Dst:      epgID,
				Kind:     "exposes_endpoints",
				Rel:      "endpoints",
				Label:    fmt.Sprintf("%d routes", hr.endpointCount),
				Verified: true,
			})
		}
	}

	resolveTargetNodeID := func(assetID, rawURL, rawTarget string) string {
		if aid := strings.TrimSpace(assetID); aid != "" {
			if nid, ok := targetNodeByAssetID[aid]; ok {
				return nid
			}
		}
		for _, cand := range []string{rawURL, rawTarget} {
			h, p := resolveHostAndPort(cand, cand)
			if h == "" {
				continue
			}
			if p > 0 {
				if nid, ok := targetNodeByHostPort[fmt.Sprintf("%s:%d", h, p)]; ok {
					return nid
				}
			}
			if nid, ok := targetNodeByHost[h]; ok {
				return nid
			}
		}
		return ""
	}

	// --- Probed & Relay-Routed Edges from Traffic, Assets & Relay Audit ---
	routeToTarget := func(fromRt, viaRt, proxyProf, dstNodeID string, roles []string, trafficDelta int, evIDs []string) {
		if dstNodeID == "" {
			return
		}
		srcNode := "rt:" + resolveRuntimeID(fromRt)
		if _, ok := nodesByID[srcNode]; !ok {
			srcNode = coordinatorNodeID
		}
		hopSrc := srcNode
		if strings.TrimSpace(viaRt) != "" {
			viaNode := "rt:" + resolveRuntimeID(viaRt)
			if viaNode != hopSrc {
				upsertEdge(TopologyEdge{
					Src:      hopSrc,
					Dst:      viaNode,
					Kind:     "relay_route",
					Rel:      "via_relay",
					Verified: true,
				})
				hopSrc = viaNode
			}
		}
		if p := strings.TrimSpace(proxyProf); p != "" {
			prxNode := "prx:" + p
			if prxNode != hopSrc {
				upsertEdge(TopologyEdge{
					Src:          hopSrc,
					Dst:          prxNode,
					Kind:         "relay_route",
					Rel:          "via_proxy",
					ProxyProfile: p,
					Verified:     true,
				})
				hopSrc = prxNode
			}
		}
		upsertEdge(TopologyEdge{
			Src:           hopSrc,
			Dst:           dstNodeID,
			Kind:          "probed",
			Rel:           "probed",
			ProxyProfile:  strings.TrimSpace(proxyProf),
			IdentityRoles: roles,
			TrafficCount:  trafficDelta,
			EvidenceIDs:   evIDs,
			Verified:      trafficDelta > 0 || len(evIDs) > 0,
		})
	}

	for _, tr := range trafficList {
		dst := resolveTargetNodeID("", tr.URL, tr.Host)
		routeToTarget(tr.RuntimeID, tr.ViaRuntimeID, tr.ProxyProfile, dst, filterNonEmpty(tr.IdentityRole), 1, nil)
	}
	for _, a := range assets {
		if strings.EqualFold(a.Type, AssetEndpoint) {
			continue
		}
		dst := resolveTargetNodeID(a.ID, a.URL, firstNonEmptyStr(a.Value, a.IP))
		routeToTarget(a.RuntimeID, a.ViaRuntimeID, "", dst, nil, 0, filterNonEmpty(a.SourceEvidenceID))
	}
	for _, ev := range evidenceList {
		var evURL, evProxy string
		var evRoles []string
		if ev.Meta != nil && ev.Meta.HTTP != nil {
			evURL = ev.Meta.HTTP.URL
			evProxy = ev.Meta.HTTP.ProxyProfile
			evRoles = filterNonEmpty(ev.Meta.HTTP.IdentityRole)
		} else if ev.Meta != nil && ev.Meta.Matrix != nil {
			evURL = ev.Meta.Matrix.URL
			for _, row := range ev.Meta.Matrix.Rows {
				evRoles = appendUniqueTrimmed(evRoles, row.Role)
			}
		}
		dst := resolveTargetNodeID("", evURL, ev.Host)
		routeToTarget(ev.RuntimeID, ev.ViaRuntimeID, evProxy, dst, evRoles, 0, []string{ev.ID})
	}
	for _, ra := range relayAudits {
		srcNode := "rt:" + resolveRuntimeID(ra.SrcRuntimeID)
		if _, ok := nodesByID[srcNode]; !ok {
			srcNode = coordinatorNodeID
		}
		viaNode := "rt:" + resolveRuntimeID(ra.ViaRuntimeID)
		if viaNode != srcNode {
			upsertEdge(TopologyEdge{
				Src:      srcNode,
				Dst:      viaNode,
				Kind:     "relay_route",
				Rel:      "relay_audit",
				Verified: strings.EqualFold(ra.Outcome, "allowed"),
			})
		}
		if dst := resolveTargetNodeID("", ra.Target, ra.Target); dst != "" {
			upsertEdge(TopologyEdge{
				Src:      viaNode,
				Dst:      dst,
				Kind:     "relay_route",
				Rel:      "relayed_to",
				Label:    ra.Outcome,
				Verified: strings.EqualFold(ra.Outcome, "allowed"),
			})
		}
	}

	// --- Active & Recorded StoredSessions (`ses:<id>`) & `session_tunnel` Edges ---
	activeSessionsCount := 0
	var primaryEngSessionsDir string
	if !fleetOnly && strings.TrimSpace(taskID) != "" {
		if engDir, derr := s.EngagementDir(ctx, taskID); derr == nil && engDir != "" {
			primaryEngSessionsDir = filepath.Join(engDir, "sessions")
		}
	}
	globalSessionsDir := s.GlobalSessionsDir()
	engSessionsDirCache := map[string]string{}
	if primaryEngSessionsDir != "" {
		engSessionsDirCache[strings.TrimSpace(taskID)] = primaryEngSessionsDir
	}

	for _, ses := range sessions {
		isActive := isSessionActive(ses.Status)
		safeSesID, serr := sanitizeStorageID(ses.ID)
		if serr != nil {
			safeSesID = ses.ID
		}
		hasRecording := ses.LastSeq > 0
		if !isActive && !hasRecording && serr == nil {
			sesTask := strings.TrimSpace(ses.TaskID)
			if sesTask != "" {
				sDir, cached := engSessionsDirCache[sesTask]
				if !cached {
					if engDir, derr := s.EngagementDir(ctx, sesTask); derr == nil && engDir != "" {
						sDir = filepath.Join(engDir, "sessions")
					}
					engSessionsDirCache[sesTask] = sDir
				}
				if sDir != "" {
					if fi, stErr := os.Stat(filepath.Join(sDir, safeSesID+".cast")); stErr == nil && !fi.IsDir() && fi.Size() > 0 {
						hasRecording = true
					}
				}
			}
			if !hasRecording && globalSessionsDir != "" {
				if fi, stErr := os.Stat(filepath.Join(globalSessionsDir, safeSesID+".cast")); stErr == nil && !fi.IsDir() && fi.Size() > 0 {
					hasRecording = true
				}
			}
		}
		if !isActive && !hasRecording {
			continue
		}
		if isActive {
			activeSessionsCount++
		}
		sesNodeID := "ses:" + ses.ID
		castRel := "sessions/" + safeSesID + ".cast"

		// Match session target host/IP from TargetScope, Command, Name, or Purpose.
		var matchedTargetNode string
		searchBlob := strings.ToLower(strings.Join([]string{ses.TargetScope, ses.Command, ses.Name, ses.Purpose}, " "))
		if nid := resolveTargetNodeID("", ses.TargetScope, ses.TargetScope); nid != "" {
			matchedTargetNode = nid
		}
		if matchedTargetNode == "" {
			for _, h := range hostKeys {
				hr := hostsMap[h]
				if (h != "" && strings.Contains(searchBlob, strings.ToLower(h))) ||
					(hr.ip != "" && strings.Contains(searchBlob, strings.ToLower(hr.ip))) {
					matchedTargetNode = targetNodeByHost[h]
					for _, p := range hr.ports {
						hp := fmt.Sprintf("%s:%d", h, p)
						if strings.Contains(searchBlob, strings.ToLower(hp)) {
							matchedTargetNode = targetNodeByHostPort[hp]
							break
						}
					}
					break
				}
			}
		}

		sesZone := ZoneControlPlane
		if matchedTargetNode != "" || strings.TrimSpace(ses.ViaRuntimeID) != "" || relayRuntimeIDs[resolveRuntimeID(ses.RuntimeID)] {
			sesZone = ZoneRelaysAndProxies
		}
		execRtID := resolveRuntimeID(ses.RuntimeID)
		upsertNode(TopologyNode{
			ID:                 sesNodeID,
			Zone:               sesZone,
			Kind:               "session",
			Label:              redactBundleText(firstNonEmptyStr(ses.Name, ses.ID)),
			Sublabel:           singleLineLimit(redactBundleText(firstNonEmptyStr(ses.Purpose, ses.Command, ses.Backend)), 72),
			Status:             firstNonEmptyStr(ses.Status, "running"),
			RuntimeID:          execRtID,
			ViaRuntimeID:       ses.ViaRuntimeID,
			SessionIDs:         []string{ses.ID},
			SessionCastRelPath: castRel,
			Risk:               "none",
			Metrics: func() TopologyNodeMetrics {
				if isActive {
					return TopologyNodeMetrics{ActiveSessionCount: 1}
				}
				return TopologyNodeMetrics{}
			}(),
			Attrs: map[string]any{
				"backend":            ses.Backend,
				"sessionCastRelPath": castRel,
			},
		})
		if execNode, ok := nodesByID["rt:"+execRtID]; ok {
			if isActive {
				execNode.Metrics.ActiveSessionCount++
			}
			execNode.SessionIDs = appendUniqueTrimmed(execNode.SessionIDs, ses.ID)
		}

		hopRuntimeNode := "rt:" + execRtID
		if _, ok := nodesByID[hopRuntimeNode]; !ok {
			hopRuntimeNode = coordinatorNodeID
		}
		if strings.TrimSpace(ses.ViaRuntimeID) != "" {
			viaNode := "rt:" + resolveRuntimeID(ses.ViaRuntimeID)
			if viaNode != hopRuntimeNode {
				upsertEdge(TopologyEdge{
					Src:      hopRuntimeNode,
					Dst:      viaNode,
					Kind:     "relay_route",
					Rel:      "via_relay",
					Verified: true,
				})
				hopRuntimeNode = viaNode
			}
		}
		upsertEdge(TopologyEdge{
			Src:                hopRuntimeNode,
			Dst:                sesNodeID,
			Kind:               "session_tunnel",
			Rel:                "spawns_session",
			SessionIDs:         []string{ses.ID},
			SessionCastRelPath: castRel,
			Verified:           true,
		})
		if matchedTargetNode != "" {
			if tNode, ok := nodesByID[matchedTargetNode]; ok {
				if isActive {
					tNode.Metrics.ActiveSessionCount++
				}
				tNode.SessionIDs = appendUniqueTrimmed(tNode.SessionIDs, ses.ID)
			}
			upsertEdge(TopologyEdge{
				Src:                sesNodeID,
				Dst:                matchedTargetNode,
				Kind:               "session_tunnel",
				Rel:                "tunnels_to",
				SessionIDs:         []string{ses.ID},
				SessionCastRelPath: castRel,
				Verified:           true,
			})
		}
	}

	// --- Findings (`fnd:<id>`), Host Risk Roll-Up & `proves_finding` ------
	verifiedFindingsCount := 0
	candidateFindingsCount := 0
	var ledger *verificationLedger
	if !fleetOnly {
		ledger, _ = s.loadVerificationLedger(ctx, taskID)
		sections, serr := s.SplitFindingsByVerification(ctx, taskID, findings)
		if serr == nil {
			verifiedFindingsCount = sections.VerifiedCount()
			candidateFindingsCount = sections.CandidateCount()

			bestVerifiedSevByNode := map[string]string{}
			hasCandidateByNode := map[string]bool{}

			allActiveFindings := make([]Finding, 0, len(sections.Verified)+len(sections.Candidates))
			allActiveFindings = append(allActiveFindings, sections.Verified...)
			allActiveFindings = append(allActiveFindings, sections.Candidates...)

			for _, f := range allActiveFindings {
				truth := sections.Truths[f.ID]
				targetNodeID := resolveTargetNodeID(f.AssetID, f.URL, f.Target)
				fZone := ZoneExternalSurface
				fGroup := ""
				fHost := TargetHost(firstNonEmptyStr(f.URL, f.Target))
				if tNode, ok := nodesByID[targetNodeID]; ok {
					fZone = tNode.Zone
					fGroup = tNode.GroupID
					if fHost == "" {
						fHost = tNode.Host
					}
					tNode.FindingIDs = appendUniqueTrimmed(tNode.FindingIDs, f.ID)
					if truth.Verified {
						tNode.Metrics.VerifiedFindingCount++
						if severityRankScore(f.Severity) > severityRankScore(bestVerifiedSevByNode[targetNodeID]) {
							bestVerifiedSevByNode[targetNodeID] = NormalizeSeverity(f.Severity)
						}
					} else {
						tNode.Metrics.CandidateFindingCount++
						hasCandidateByNode[targetNodeID] = true
					}
				} else if fHost != "" {
					z, grpID, grpKind, grpLabel, domVal, cidrVal := classifyTargetZoneAndGroup(fHost, "", "", cidrRules)
					fZone = z
					fGroup = grpID
					if grpID != "" {
						ensureGroup(grpID, z, grpKind, grpLabel, domVal, cidrVal)
					}
				}

				evIDs := truth.VerifiedEvidenceIDs
				if len(evIDs) == 0 {
					evIDs = truth.SupportingEvidenceIDs
				}
				if len(evIDs) == 0 {
					evIDs = f.EvidenceIDs
				}
				fRisk := "candidate"
				verLevel := VerificationCandidate
				if truth.Verified {
					fRisk = NormalizeSeverity(f.Severity)
					verLevel = VerificationVerified
				}
				fndNodeID := "fnd:" + f.ID
				upsertNode(TopologyNode{
					ID:                fndNodeID,
					Zone:              fZone,
					GroupID:           fGroup,
					Kind:              "finding",
					Label:             f.Title,
					Sublabel:          fmt.Sprintf("%s · %s", strings.ToUpper(NormalizeSeverity(f.Severity)), verLevel),
					Status:            f.Status,
					Host:              fHost,
					URL:               RedactURL(f.URL),
					Risk:              fRisk,
					Verified:          truth.Verified,
					VerificationLevel: verLevel,
					Severity:          NormalizeSeverity(f.Severity),
					RuntimeID:         f.RuntimeID,
					ViaRuntimeID:      f.ViaRuntimeID,
					EvidenceIDs:       evIDs,
					FindingIDs:        []string{f.ID},
					Attrs: map[string]any{
						"category":   f.Category,
						"verifiedBy": truth.VerifiedBy,
						"reason":     truth.Reason,
					},
				})
				addGroupMember(fGroup, fndNodeID)

				if targetNodeID != "" {
					upsertEdge(TopologyEdge{
						Src:         targetNodeID,
						Dst:         fndNodeID,
						Kind:        "proves_finding",
						Rel:         "proves_finding",
						Label:       verLevel,
						Verified:    truth.Verified,
						Confidence:  f.Confidence,
						EvidenceIDs: evIDs,
					})
				}
				for _, oa := range oastList {
					if oa.FindingID == f.ID {
						upsertEdge(TopologyEdge{
							Src:         "oast:" + oa.ID,
							Dst:         fndNodeID,
							Kind:        "proves_finding",
							Rel:         "oast_callback",
							Verified:    truth.Verified,
							EvidenceIDs: evIDs,
						})
					}
				}
			}

			for nid, sev := range bestVerifiedSevByNode {
				if n, ok := nodesByID[nid]; ok {
					n.Risk = sev
					n.Verified = true
				}
			}
			for nid := range hasCandidateByNode {
				if n, ok := nodesByID[nid]; ok && bestVerifiedSevByNode[nid] == "" {
					n.Risk = "candidate"
				}
			}
		}
	}

	// --- Project Directed Attack Graph Edges (`graph_edges`) --------------
	resolveAttackGraphRef := func(ref string) string {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return ""
		}
		if _, ok := nodesByID[ref]; ok {
			return ref
		}
		for _, prefix := range []string{"rt:", "hst:", "svc:", "fnd:", "ses:", "prx:", "lst:", "oast:"} {
			if _, ok := nodesByID[prefix+ref]; ok {
				return prefix + ref
			}
		}
		if strings.HasPrefix(ref, "fnd_") {
			if _, ok := nodesByID["fnd:"+ref]; ok {
				return "fnd:" + ref
			}
		}
		if strings.HasPrefix(ref, "ses_") {
			if _, ok := nodesByID["ses:"+ref]; ok {
				return "ses:" + ref
			}
		}
		if strings.HasPrefix(ref, "ast_") {
			if nid, ok := targetNodeByAssetID[ref]; ok {
				return nid
			}
		}
		if nid := resolveTargetNodeID("", ref, ref); nid != "" {
			return nid
		}
		// Synthesize a lightweight graph fact/entity node so attack edges never dangle.
		synID := " atk:" + ref
		synID = strings.TrimSpace(synID)
		z, grpID, grpKind, grpLabel, domVal, cidrVal := classifyTargetZoneAndGroup(ref, "", "", cidrRules)
		if grpID != "" {
			ensureGroup(grpID, z, grpKind, grpLabel, domVal, cidrVal)
		}
		upsertNode(TopologyNode{
			ID:      synID,
			Zone:    z,
			GroupID: grpID,
			Kind:    "host",
			Label:   ref,
			Risk:    "none",
		})
		addGroupMember(grpID, synID)
		return synID
	}

	for _, ae := range attackEdges {
		srcID := resolveAttackGraphRef(ae.Src)
		dstID := resolveAttackGraphRef(ae.Dst)
		if srcID == "" || dstID == "" || srcID == dstID {
			continue
		}
		hopVerified := false
		if ledger != nil && strings.TrimSpace(ae.EvidenceID) != "" {
			if ledger.evidenceTruth(ae.EvidenceID).Verified {
				hopVerified = true
				for _, contraEvID := range ledger.edgeContradictions[strconv.FormatInt(ae.ID, 10)] {
					if ledger.evidenceTruth(contraEvID).Verified {
						hopVerified = false
						break
					}
				}
			}
		}
		upsertEdge(TopologyEdge{
			Src:         srcID,
			Dst:         dstID,
			Kind:        "attack_edge",
			Rel:         ae.Rel,
			Label:       ae.Rel,
			Verified:    hopVerified,
			Confidence:  ae.Confidence,
			EvidenceIDs: filterNonEmpty(ae.EvidenceID),
			Attrs: func() map[string]any {
				if ae.AttemptID == "" {
					return nil
				}
				return map[string]any{"attemptId": ae.AttemptID}
			}(),
		})
	}

	// Assemble ordered slices & compute zone counts.
	nodes := make([]TopologyNode, 0, len(nodeOrder))
	zoneCounts := map[string]int{}
	for _, id := range nodeOrder {
		n := *nodesByID[id]
		zoneCounts[n.Zone]++
		nodes = append(nodes, n)
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].ZoneOrder != nodes[j].ZoneOrder {
			return nodes[i].ZoneOrder < nodes[j].ZoneOrder
		}
		return nodes[i].ID < nodes[j].ID
	})
	for i := range zones {
		zones[i].NodeCount = zoneCounts[zones[i].ID]
	}

	groups := make([]TopologyGroup, 0, len(groupOrder))
	for _, gid := range groupOrder {
		g := *groupsByID[gid]
		sort.Strings(g.MemberIDs)
		groups = append(groups, g)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if zoneOrderOf(groups[i].Zone) != zoneOrderOf(groups[j].Zone) {
			return zoneOrderOf(groups[i].Zone) < zoneOrderOf(groups[j].Zone)
		}
		return groups[i].ID < groups[j].ID
	})

	edges := make([]TopologyEdge, 0, len(edgeOrder))
	for _, eid := range edgeOrder {
		e := *edgesByID[eid]
		sort.Strings(e.IdentityRoles)
		sort.Strings(e.EvidenceIDs)
		sort.Strings(e.SessionIDs)
		edges = append(edges, e)
	}
	sort.SliceStable(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	for i := range attackPaths {
		if attackPaths[i].UnverifiedGap != "" {
			attackPaths[i].UnverifiedGap = redactBundleText(attackPaths[i].UnverifiedGap)
		}
	}

	return TopologySnapshot{
		SchemaVersion: TopologySchemaVersion,
		GeneratedAt:   now,
		TaskID:        task.ID,
		IssueKey:      task.IssueKey,
		TaskName:      redactBundleText(task.Name),
		FleetOnly:     fleetOnly,
		LastEventSeq:  lastEventSeq,
		Zones:         zones,
		Groups:        groups,
		Nodes:         nodes,
		Edges:         edges,
		AttackPaths:   attackPaths,
		Summary: TopologySummary{
			TotalNodes:        len(nodes),
			TotalEdges:        len(edges),
			TotalGroups:       len(groups),
			ExternalHosts:     externalHostsCount,
			InternalHosts:     internalHostsCount,
			RolledUpEndpoints: rolledUpEndpointsTotal,
			ActiveRelays:      activeRelaysCount,
			ProxyProfiles:     len(sortedProxies),
			ActiveSessions:    activeSessionsCount,
			VerifiedFindings:  verifiedFindingsCount,
			CandidateFindings: candidateFindingsCount,
		},
	}, nil
}

func filterNonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}
