package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// GraphEvidenceSchemaVersion identifies self-contained Graph-Native Evidence packets.
const GraphEvidenceSchemaVersion = "pwnterm.evidence/1"

// GraphEvidenceDocument is a self-contained, redacted evidence packet stored on
// disk under engagements/<IssueKey>/evidence/<evidenceID>.json and served by
// GET /api/v1/evidence/{id} and exported inside ZIP evidence bundles.
type GraphEvidenceDocument struct {
	SchemaVersion  string                    `json:"schemaVersion"`
	ID             string                    `json:"id"`
	TaskID         string                    `json:"taskId"`
	IssueKey       string                    `json:"issueKey,omitempty"`
	FindingID      string                    `json:"findingId,omitempty"`
	Kind           string                    `json:"kind"`
	Category       string                    `json:"category,omitempty"`
	Title          string                    `json:"title"`
	Claim          string                    `json:"claim,omitempty"`
	ReproCmd       string                    `json:"reproCmd,omitempty"`
	SourceTool     string                    `json:"sourceTool,omitempty"`
	Host           string                    `json:"host,omitempty"`
	Path           string                    `json:"path,omitempty"`
	Trust          string                    `json:"trust,omitempty"`
	RedactionState string                    `json:"redactionState,omitempty"`
	Graph          EvidenceGraphAnchor       `json:"graph"`
	Meta           *EvidenceMeta             `json:"meta,omitempty"`
	Payload        EvidencePayloadRef        `json:"payload"`
	Links          []EvidenceLinkEntry       `json:"links,omitempty"`
	Verification   EvidenceVerificationBlock `json:"verification"`
	CapturedAt     time.Time                 `json:"capturedAt,omitempty"`
	CreatedAt      time.Time                 `json:"createdAt"`
}

// EvidenceGraphAnchor positions one evidence item inside the multi-hop
// execution/network topology and binds it to the target asset and identity role(s).
type EvidenceGraphAnchor struct {
	FromRuntime   string   `json:"fromRuntime"`
	ViaRuntime    string   `json:"viaRuntime,omitempty"`
	ProxyProfile  string   `json:"proxyProfile,omitempty"`
	TargetHost    string   `json:"targetHost,omitempty"`
	TargetURL     string   `json:"targetUrl,omitempty"`
	TargetPort    int      `json:"targetPort,omitempty"`
	TargetAssetID string   `json:"targetAssetId,omitempty"`
	IdentityRole  string   `json:"identityRole,omitempty"`
	IdentityRoles []string `json:"identityRoles,omitempty"`
	Relation      string   `json:"relation"` // supports | reproduces | contradicts | observes
	RunID         string   `json:"runId,omitempty"`
	SessionID     string   `json:"sessionId,omitempty"`
}

// EvidencePayloadRef describes the inline or CAS-externalized proof payload.
type EvidencePayloadRef struct {
	SHA256      string `json:"sha256,omitempty"`
	SizeBytes   int64  `json:"sizeBytes"`
	Inline      bool   `json:"inline"`
	Content     string `json:"content,omitempty"`
	BlobRef     string `json:"blobRef,omitempty"`
	BlobRelPath string `json:"blobRelPath,omitempty"`
	ArtifactID  string `json:"artifactId,omitempty"`
}

// EvidenceLinkEntry captures an enriched directional link from evidence to a
// finding, hypothesis, criterion, attempt, or attack-graph edge.
type EvidenceLinkEntry struct {
	TargetKind string    `json:"targetKind"`
	TargetID   string    `json:"targetId"`
	Relation   string    `json:"relation"`
	Confidence float64   `json:"confidence,omitempty"`
	CreatedBy  string    `json:"createdBy,omitempty"`
	Title      string    `json:"title,omitempty"`
	Status     string    `json:"status,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	CreatedAt  time.Time `json:"createdAt,omitempty"`
}

// EvidenceVerificationBlock pairs read-time authoritative verification truth
// with the chronological audit trail of oracle and operator verification rows.
type EvidenceVerificationBlock struct {
	Truth    EvidenceTruth                 `json:"truth"`
	Receipts []EvidenceVerificationReceipt `json:"receipts,omitempty"`
}

// EvidenceVerificationReceipt projects one evidence_verifications record with
// server-evaluated Trusted authority status and decoded oracle receipt JSON.
type EvidenceVerificationReceipt struct {
	ID            string          `json:"id"`
	CriterionID   string          `json:"criterionId,omitempty"`
	VerifierRunID string          `json:"verifierRunId,omitempty"`
	VerifiedBy    string          `json:"verifiedBy"`
	Trusted       bool            `json:"trusted"`
	Method        string          `json:"method"`
	Result        string          `json:"result"`
	OracleReceipt json.RawMessage `json:"oracleReceipt,omitempty"`
	Note          string          `json:"note,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
}

func isSafePathSegment(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" || id == "." || id == ".." {
		return false
	}
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return false
	}
	return filepath.Base(id) == id
}

func redactEvidenceMetaCopy(meta *EvidenceMeta) *EvidenceMeta {
	if meta == nil {
		return nil
	}
	out := &EvidenceMeta{}
	if meta.HTTP != nil {
		cp := *meta.HTTP
		cp.URL = RedactURL(cp.URL)
		cp.RequestHeaders = RedactHeaderText(cp.RequestHeaders)
		cp.ResponseHeaders = RedactHeaderText(cp.ResponseHeaders)
		out.HTTP = &cp
	}
	if meta.Matrix != nil {
		cp := *meta.Matrix
		cp.URL = RedactURL(cp.URL)
		if meta.Matrix.TrafficIDs != nil {
			cp.TrafficIDs = append([]string(nil), meta.Matrix.TrafficIDs...)
		}
		if meta.Matrix.Rows != nil {
			cp.Rows = append([]EvidenceMatrixRow(nil), meta.Matrix.Rows...)
		}
		out.Matrix = &cp
	}
	if meta.Command != nil {
		cp := *meta.Command
		out.Command = &cp
	}
	if len(meta.Oracle) > 0 {
		out.Oracle = append(json.RawMessage(nil), meta.Oracle...)
	}
	if out.HTTP == nil && out.Matrix == nil && out.Command == nil && len(out.Oracle) == 0 {
		return nil
	}
	return out
}

func resolveHostAndPort(rawURL, rawHost string) (string, int) {
	var host string
	var port int

	parseCandidate := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			return
		}
		if strings.Contains(cand, "://") {
			if u, err := url.Parse(cand); err == nil && u.Host != "" {
				if host == "" {
					host = TargetHost(u.Host)
				}
				if p := u.Port(); p != "" {
					if n, nerr := strconv.Atoi(p); nerr == nil && n > 0 {
						port = n
					}
				} else if port == 0 {
					switch strings.ToLower(u.Scheme) {
					case "https", "wss":
						port = 443
					case "http", "ws":
						port = 80
					}
				}
				return
			}
		}
		// Try host:port split (ignoring bare IPv6 literals without brackets+port).
		if h, p, err := net.SplitHostPort(cand); err == nil {
			if host == "" {
				host = TargetHost(h)
			}
			if port == 0 {
				if n, nerr := strconv.Atoi(p); nerr == nil && n > 0 {
					port = n
				}
			}
			return
		}
		if host == "" {
			host = TargetHost(cand)
		}
	}

	parseCandidate(rawURL)
	parseCandidate(rawHost)
	return host, port
}

func normalizeComparableURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(raw), "/")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if (scheme == "http" && strings.HasSuffix(host, ":80")) || (scheme == "https" && strings.HasSuffix(host, ":443")) {
		if h, _, serr := net.SplitHostPort(host); serr == nil {
			host = h
		}
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	return scheme + "://" + host + cleanPath
}

func matchTargetAssetID(assets []Asset, targetURL, targetHost string, targetPort int) string {
	if len(assets) == 0 {
		return ""
	}
	normURL := normalizeComparableURL(targetURL)
	normHost := strings.ToLower(strings.TrimSpace(targetHost))

	// 1. Exact URL match (prefer url/app/service before endpoint if tied, or exact endpoint URL).
	if normURL != "" {
		var endpointMatch string
		for _, a := range assets {
			for _, cand := range []string{a.URL, a.Value} {
				if cand != "" && strings.Contains(cand, "://") && normalizeComparableURL(cand) == normURL {
					if !strings.EqualFold(a.Type, AssetEndpoint) {
						return a.ID
					}
					if endpointMatch == "" {
						endpointMatch = a.ID
					}
				}
			}
		}
		if endpointMatch != "" {
			return endpointMatch
		}
	}

	if normHost == "" {
		return ""
	}

	assetTypeRank := func(t string) int {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case AssetService:
			return 1
		case AssetApp, AssetURL:
			return 2
		case AssetDomain:
			return 3
		case AssetIP:
			return 4
		case AssetEndpoint:
			return 5
		default:
			return 6
		}
	}

	// 2. host:port match
	if targetPort > 0 {
		bestID := ""
		bestRank := 99
		for _, a := range assets {
			aHost, aPort := resolveHostAndPort(firstNonEmptyStr(a.URL, a.Value), a.Value)
			if aHost == "" && a.IP != "" {
				aHost = TargetHost(a.IP)
			}
			if a.Port > 0 {
				aPort = a.Port
			}
			if aHost == normHost && aPort == targetPort {
				if r := assetTypeRank(a.Type); r < bestRank {
					bestRank = r
					bestID = a.ID
				}
			}
		}
		if bestID != "" {
			return bestID
		}
	}

	// 3. host match
	bestID := ""
	bestRank := 99
	for _, a := range assets {
		aHost := TargetHost(firstNonEmptyStr(a.Value, a.URL))
		if aHost == normHost {
			if r := assetTypeRank(a.Type); r < bestRank {
				bestRank = r
				bestID = a.ID
			}
		}
	}
	if bestID != "" {
		return bestID
	}

	// 4. IP match
	for _, a := range assets {
		if strings.EqualFold(strings.TrimSpace(a.IP), normHost) || TargetHost(a.Value) == normHost {
			return a.ID
		}
	}
	return ""
}

func appendUniqueTrimmed(list []string, vals ...string) []string {
	for _, raw := range vals {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		dup := false
		for _, cur := range list {
			if cur == v {
				dup = true
				break
			}
		}
		if !dup {
			list = append(list, v)
		}
	}
	return list
}

// BuildEvidenceDocument constructs a Graph-Native Evidence packet (pwnterm.evidence/1)
// for evidenceID, resolving traffic provenance, same-task target asset linkage,
// directional evidence links, and read-time verification truth + oracle receipts.
func (s *Store) BuildEvidenceDocument(ctx context.Context, taskID, evidenceID string) (GraphEvidenceDocument, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	evidenceID = strings.TrimSpace(evidenceID)
	if err := ValidateEvidenceID(evidenceID); err != nil {
		return GraphEvidenceDocument{}, err
	}
	ev, err := s.GetEvidence(ctx, evidenceID)
	if err != nil {
		return GraphEvidenceDocument{}, err
	}
	reqTask := strings.TrimSpace(taskID)
	if reqTask != "" && reqTask != ev.TaskID {
		resolved, terr := s.GetTask(ctx, reqTask)
		if terr != nil {
			return GraphEvidenceDocument{}, terr
		}
		if resolved.ID != ev.TaskID {
			return GraphEvidenceDocument{}, ErrNotFound
		}
	}
	taskID = ev.TaskID

	var issueKey string
	_ = s.ReadDB().QueryRowContext(ctx, `SELECT issue_key FROM tasks WHERE id = ?`, taskID).Scan(&issueKey)

	meta := redactEvidenceMetaCopy(ev.Meta)
	fromRuntime := strings.TrimSpace(ev.RuntimeID)
	viaRuntime := strings.TrimSpace(ev.ViaRuntimeID)
	var proxyProfile, primaryRole, targetURL string
	var roles []string

	lookupTrafficProvenance := func(trID string) {
		trID = strings.TrimSpace(trID)
		if trID == "" {
			return
		}
		var tProxy, tRole, tRt, tVia, tHost, tURL string
		qerr := s.ReadDB().QueryRowContext(ctx,
			`SELECT proxy_profile, identity_role, runtime_id, via_runtime_id, host, url FROM traffic WHERE id = ? AND task_id = ?`,
			trID, taskID).Scan(&tProxy, &tRole, &tRt, &tVia, &tHost, &tURL)
		if qerr != nil {
			return
		}
		if proxyProfile == "" && strings.TrimSpace(tProxy) != "" {
			proxyProfile = strings.TrimSpace(tProxy)
		}
		if primaryRole == "" && strings.TrimSpace(tRole) != "" {
			primaryRole = strings.TrimSpace(tRole)
		}
		roles = appendUniqueTrimmed(roles, tRole)
		if fromRuntime == "" && strings.TrimSpace(tRt) != "" {
			fromRuntime = strings.TrimSpace(tRt)
		}
		if viaRuntime == "" && strings.TrimSpace(tVia) != "" {
			viaRuntime = strings.TrimSpace(tVia)
		}
		if targetURL == "" && strings.TrimSpace(tURL) != "" {
			targetURL = RedactURL(strings.TrimSpace(tURL))
		}
		if ev.Host == "" && strings.TrimSpace(tHost) != "" {
			ev.Host = strings.TrimSpace(tHost)
		}
	}

	if meta != nil {
		if meta.HTTP != nil {
			proxyProfile = strings.TrimSpace(meta.HTTP.ProxyProfile)
			primaryRole = strings.TrimSpace(meta.HTTP.IdentityRole)
			roles = appendUniqueTrimmed(roles, primaryRole)
			targetURL = strings.TrimSpace(meta.HTTP.URL)
			if meta.HTTP.TrafficID != "" {
				lookupTrafficProvenance(meta.HTTP.TrafficID)
				if meta.HTTP.ProxyProfile == "" && proxyProfile != "" {
					meta.HTTP.ProxyProfile = proxyProfile
				}
				if meta.HTTP.IdentityRole == "" && primaryRole != "" {
					meta.HTTP.IdentityRole = primaryRole
				}
			}
		}
		if meta.Matrix != nil {
			if targetURL == "" && strings.TrimSpace(meta.Matrix.URL) != "" {
				targetURL = strings.TrimSpace(meta.Matrix.URL)
			}
			for _, row := range meta.Matrix.Rows {
				roles = appendUniqueTrimmed(roles, row.Role)
				if row.TrafficID != "" && proxyProfile == "" {
					lookupTrafficProvenance(row.TrafficID)
				}
			}
			for _, trID := range meta.Matrix.TrafficIDs {
				if proxyProfile == "" || fromRuntime == "" {
					lookupTrafficProvenance(trID)
				}
			}
		}
		if len(meta.Oracle) > 0 {
			var rec struct {
				URL      string `json:"url"`
				Requests []struct {
					Role      string `json:"role"`
					TrafficID string `json:"trafficId"`
				} `json:"requests"`
			}
			if json.Unmarshal(meta.Oracle, &rec) == nil {
				if targetURL == "" && strings.TrimSpace(rec.URL) != "" {
					targetURL = RedactURL(strings.TrimSpace(rec.URL))
				}
				for _, r := range rec.Requests {
					roles = appendUniqueTrimmed(roles, r.Role)
					if proxyProfile == "" && r.TrafficID != "" {
						lookupTrafficProvenance(r.TrafficID)
					}
				}
			}
		}
	}

	if primaryRole == "" && len(roles) > 0 {
		primaryRole = roles[0]
	}
	if fromRuntime == "" {
		fromRuntime = "local"
	}

	targetHost, targetPort := resolveHostAndPort(targetURL, ev.Host)
	assets, _ := s.ListAssets(ctx, taskID, "", 2000)
	targetAssetID := matchTargetAssetID(assets, targetURL, targetHost, targetPort)

	// Build enriched link entries from evidence_links + fallback finding anchor.
	anchorLookup := make(map[string]EvidenceAnchor, len(ev.Links))
	for _, a := range ev.Links {
		anchorLookup[a.TargetKind+"|"+a.TargetID] = a
	}

	var links []EvidenceLinkEntry
	seenLink := map[string]bool{}
	linkRows, lerr := s.ReadDB().QueryContext(ctx, `SELECT target_kind, target_id, relation, confidence, created_by, created_at
		FROM evidence_links WHERE evidence_id = ? ORDER BY created_at ASC`, ev.ID)
	if lerr == nil {
		for linkRows.Next() {
			var entry EvidenceLinkEntry
			var created int64
			if linkRows.Scan(&entry.TargetKind, &entry.TargetID, &entry.Relation, &entry.Confidence, &entry.CreatedBy, &created) == nil {
				entry.CreatedAt = fromMS(created)
				if info, ok := anchorLookup[entry.TargetKind+"|"+entry.TargetID]; ok {
					entry.Title = info.Title
					entry.Status = info.Status
					entry.Severity = info.Severity
				}
				key := entry.TargetKind + "|" + entry.TargetID + "|" + entry.Relation
				if !seenLink[key] {
					seenLink[key] = true
					links = append(links, entry)
				}
			}
		}
		_ = linkRows.Close()
	}
	for _, a := range ev.Links {
		rel := strings.TrimSpace(a.Relation)
		if rel == "" {
			rel = EvidenceRelSupports
		}
		hasTarget := false
		for _, existing := range links {
			if existing.TargetKind == a.TargetKind && existing.TargetID == a.TargetID {
				hasTarget = true
				break
			}
		}
		if !hasTarget {
			links = append(links, EvidenceLinkEntry{
				TargetKind: a.TargetKind,
				TargetID:   a.TargetID,
				Relation:   rel,
				Title:      a.Title,
				Status:     a.Status,
				Severity:   a.Severity,
			})
		}
	}

	relation := derivePrimaryEvidenceRelation(ev, links)

	blobRef := strings.ToLower(strings.TrimSpace(ev.BlobRef))
	blobRelPath := ""
	if len(blobRef) >= 2 {
		blobRelPath = "../../blobs/sha256/" + blobRef[:2] + "/" + blobRef
	}
	redactedContent := RedactHeaderText(ev.Content)
	redactionState := strings.TrimSpace(ev.RedactionState)
	if redactionState == "" {
		redactionState = "redacted"
	}
	sizeBytes := ev.Size
	if sizeBytes == 0 && redactedContent != "" && blobRef == "" {
		sizeBytes = int64(len(redactedContent))
	}

	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return GraphEvidenceDocument{}, err
	}
	truth := ledger.evidenceTruth(ev.ID)
	verRows := ledger.verificationsByEvidence[ev.ID]
	receipts := make([]EvidenceVerificationReceipt, 0, len(verRows))
	for _, v := range verRows {
		rec := EvidenceVerificationReceipt{
			ID:            v.ID,
			CriterionID:   v.CriterionID,
			VerifierRunID: v.VerifierRunID,
			VerifiedBy:    v.VerifiedBy,
			Trusted:       TrustedVerificationRow(v),
			Method:        v.Method,
			Result:        v.Result,
			CreatedAt:     v.CreatedAt,
		}
		trimmed := strings.TrimSpace(v.Details)
		if trimmed != "" {
			if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
				rec.OracleReceipt = json.RawMessage(trimmed)
			} else {
				rec.Note = RedactText(trimmed)
			}
		}
		receipts = append(receipts, rec)
	}

	doc := GraphEvidenceDocument{
		SchemaVersion:  GraphEvidenceSchemaVersion,
		ID:             ev.ID,
		TaskID:         taskID,
		IssueKey:       issueKey,
		FindingID:      ev.FindingID,
		Kind:           ev.Kind,
		Category:       ev.Category,
		Title:          redactBundleText(ev.Title),
		Claim:          redactBundleText(ev.Claim),
		ReproCmd:       redactBundleText(ev.ReproCmd),
		SourceTool:     ev.SourceTool,
		Host:           ev.Host,
		Path:           RedactURL(ev.Path),
		Trust:          ev.Trust,
		RedactionState: redactionState,
		Graph: EvidenceGraphAnchor{
			FromRuntime:   fromRuntime,
			ViaRuntime:    viaRuntime,
			ProxyProfile:  proxyProfile,
			TargetHost:    targetHost,
			TargetURL:     targetURL,
			TargetPort:    targetPort,
			TargetAssetID: targetAssetID,
			IdentityRole:  primaryRole,
			IdentityRoles: roles,
			Relation:      relation,
			RunID:         ev.RunID,
			SessionID:     ev.SessionID,
		},
		Meta: meta,
		Payload: EvidencePayloadRef{
			SHA256:      ev.SHA256,
			SizeBytes:   sizeBytes,
			Inline:      blobRef == "",
			Content:     redactedContent,
			BlobRef:     blobRef,
			BlobRelPath: blobRelPath,
			ArtifactID:  ev.ArtifactID,
		},
		Links: links,
		Verification: EvidenceVerificationBlock{
			Truth:    truth,
			Receipts: receipts,
		},
		CapturedAt: ev.CapturedAt,
		CreatedAt:  ev.CreatedAt,
	}
	return doc, nil
}

func derivePrimaryEvidenceRelation(ev Evidence, links []EvidenceLinkEntry) string {
	hasSupports := false
	hasReproduces := false
	hasContradicts := false
	for _, l := range links {
		switch strings.ToLower(strings.TrimSpace(l.Relation)) {
		case EvidenceRelReproduces:
			hasReproduces = true
		case EvidenceRelSupports:
			hasSupports = true
		case EvidenceRelContradicts:
			hasContradicts = true
		}
	}
	switch {
	case hasReproduces:
		return EvidenceRelReproduces
	case hasSupports:
		return EvidenceRelSupports
	case hasContradicts:
		return EvidenceRelContradicts
	case strings.TrimSpace(ev.FindingID) != "":
		return EvidenceRelSupports
	default:
		return "observes"
	}
}

// SyncEvidenceDocument builds and atomically writes <engDir>/evidence/<evidenceID>.json
// with 0600 permissions. If the evidence row no longer exists (ErrNotFound),
// any previously materialized <evidenceID>.json file is removed.
func (s *Store) SyncEvidenceDocument(ctx context.Context, taskID, evidenceID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	evidenceID = strings.TrimSpace(evidenceID)
	if !isSafePathSegment(evidenceID) {
		return fmt.Errorf("invalid evidence id %q", evidenceID)
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		if ev, gerr := s.GetEvidence(ctx, evidenceID); gerr == nil {
			taskID = ev.TaskID
		} else if errors.Is(gerr, ErrNotFound) {
			// Best-effort sweep across engagement dirs when taskID was omitted on delete.
			dirs, _ := s.ListEngagementDirs()
			for _, d := range dirs {
				p := filepath.Join(d, "evidence", evidenceID+".json")
				mu := s.lockForPath(p)
				mu.Lock()
				_ = os.Remove(p)
				mu.Unlock()
			}
			return nil
		} else {
			return gerr
		}
	}

	doc, berr := s.BuildEvidenceDocument(ctx, taskID, evidenceID)
	if errors.Is(berr, ErrNotFound) {
		if dir, derr := s.EngagementDir(ctx, taskID); derr == nil && dir != "" {
			p := filepath.Join(dir, "evidence", evidenceID+".json")
			mu := s.lockForPath(p)
			mu.Lock()
			err := os.Remove(p)
			mu.Unlock()
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	if berr != nil {
		return berr
	}

	dir, err := s.EnsureEngagementDir(ctx, doc.TaskID, "evidence")
	if err != nil {
		return err
	}
	return s.writeAtomicJSON(filepath.Join(dir, "evidence", doc.ID+".json"), doc)
}

// ReadEvidenceDocument resolves evidenceID via GetEvidence, builds the live
// GraphEvidenceDocument from current task assets, findings, links, and
// verification receipts, and refreshes <engDir>/evidence/<ev.ID>.json (0600).
func (s *Store) ReadEvidenceDocument(ctx context.Context, evidenceID string) (GraphEvidenceDocument, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	evidenceID = strings.TrimSpace(evidenceID)
	if err := ValidateEvidenceID(evidenceID); err != nil {
		return GraphEvidenceDocument{}, ErrNotFound
	}
	ev, err := s.GetEvidence(ctx, evidenceID)
	if err != nil {
		return GraphEvidenceDocument{}, err
	}

	doc, err := s.BuildEvidenceDocument(ctx, ev.TaskID, ev.ID)
	if err != nil {
		return GraphEvidenceDocument{}, err
	}
	if dir, eerr := s.EnsureEngagementDir(ctx, ev.TaskID, "evidence"); eerr == nil && dir != "" {
		_ = s.writeAtomicJSON(filepath.Join(dir, "evidence", ev.ID+".json"), doc)
	}
	// Deterministic link sorting on return.
	sort.SliceStable(doc.Links, func(i, j int) bool {
		if !doc.Links[i].CreatedAt.Equal(doc.Links[j].CreatedAt) {
			return doc.Links[i].CreatedAt.Before(doc.Links[j].CreatedAt)
		}
		if doc.Links[i].TargetKind != doc.Links[j].TargetKind {
			return doc.Links[i].TargetKind < doc.Links[j].TargetKind
		}
		return doc.Links[i].TargetID < doc.Links[j].TargetID
	})
	return doc, nil
}
