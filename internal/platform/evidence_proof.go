package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeEvidenceCategory maps aliases onto the three canonical proof categories.
func NormalizeEvidenceCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case EvidenceCategoryFindingProof, "finding", "vuln", "vuln_proof", "vulnerability", "exploit", "bola", "idor":
		return EvidenceCategoryFindingProof
	case EvidenceCategoryControlVerified, "control", "negative", "negative_proof", "falsified", "blocked", "defense":
		return EvidenceCategoryControlVerified
	case EvidenceCategorySurfaceProof, "surface", "exposure", "exposure_proof", "recon", "config", "fingerprint":
		return EvidenceCategorySurfaceProof
	default:
		return ""
	}
}

// POSIXShellQuote safely wraps a string in POSIX single quotes (`'` -> `'\”`).
func POSIXShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildCurlRepro builds a copy-paste-safe curl reproduction command from a redacted
// HTTP exchange. Redacted credential headers (`<redacted>`) are omitted from flags
// and noted in a leading shell comment so operators never send literal `<redacted>`.
func BuildCurlRepro(method, rawURL, reqHeaders, reqBody string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}

	var hdrFlags []string
	hadRedacted := false
	for _, line := range strings.Split(reqHeaders, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		if strings.Contains(strings.ToLower(v), "<redacted>") || strings.Contains(v, "REDACTED") {
			hadRedacted = true
			continue
		}
		hdrFlags = append(hdrFlags, "-H "+POSIXShellQuote(k+": "+v))
	}

	var parts []string
	parts = append(parts, "curl -isk --path-as-is")
	if method != "GET" || reqBody != "" {
		parts = append(parts, "-X "+POSIXShellQuote(method))
	}
	parts = append(parts, hdrFlags...)
	if reqBody != "" {
		parts = append(parts, "--data-binary "+POSIXShellQuote(reqBody))
	}
	parts = append(parts, POSIXShellQuote(rawURL))

	cmd := strings.Join(parts, " ")
	if hadRedacted {
		return "# NOTE: redacted auth/cookie headers omitted — supply live credentials\n" + cmd
	}
	return cmd
}

// CanonicalHTTPProofContent formats the deterministic flat text representation
// hashed into Evidence.SHA256 and verified offline by VerifyBundle.
func CanonicalHTTPProofContent(tr Traffic) string {
	reqHdr := ensureHostHeader(tr.RequestHeaders, tr.Host, tr.URL)
	return fmt.Sprintf("HTTP %s %s\nStatus: %d\n--- request headers ---\n%s\n--- request body ---\n%s\n--- response headers ---\n%s\n--- response body ---\n%s",
		tr.Method, tr.URL, tr.StatusCode, reqHdr, tr.RequestBody, tr.ResponseHeaders, tr.ResponseBody)
}

func ensureHostHeader(reqHeaders, host, rawURL string) string {
	trimmed := strings.TrimSpace(reqHeaders)
	resolvedHost := strings.TrimSpace(host)
	if resolvedHost == "" && rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
			resolvedHost = u.Host
		}
	}
	if resolvedHost == "" {
		return trimmed
	}
	for _, line := range strings.Split(trimmed, "\n") {
		if k, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Host") {
			return trimmed
		}
	}
	if trimmed == "" {
		return "Host: " + resolvedHost
	}
	return "Host: " + resolvedHost + "\n" + trimmed
}

// BuildTrafficEvidence constructs a structured HTTP Evidence item from a stored Traffic row.
func BuildTrafficEvidence(tr Traffic, category, title, claim, highlight string) Evidence {
	redacted := RedactTraffic(tr)
	reqHdr := ensureHostHeader(redacted.RequestHeaders, redacted.Host, redacted.URL)
	redacted.RequestHeaders = reqHdr

	cat := NormalizeEvidenceCategory(category)
	if cat == "" {
		cat = EvidenceCategorySurfaceProof
	}
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("%s %s → HTTP %d", redacted.Method, redacted.URL, redacted.StatusCode)
	}
	sourceTool := strings.TrimSpace(redacted.Source)
	if sourceTool == "" || sourceTool == "tool" {
		sourceTool = "http_request"
	}

	meta := &EvidenceMeta{
		HTTP: &EvidenceHTTPMeta{
			TrafficID:       redacted.ID,
			Method:          redacted.Method,
			URL:             redacted.URL,
			StatusCode:      redacted.StatusCode,
			DurationMS:      redacted.DurationMS,
			ProxyProfile:    strings.TrimSpace(redacted.ProxyProfile),
			IdentityRole:    strings.TrimSpace(redacted.IdentityRole),
			RequestHeaders:  reqHdr,
			RequestBody:     redacted.RequestBody,
			ResponseHeaders: redacted.ResponseHeaders,
			ResponseBody:    redacted.ResponseBody,
			Highlight:       strings.TrimSpace(highlight),
		},
	}

	return Evidence{
		TaskID:       redacted.TaskID,
		Kind:         EvidenceHTTP,
		Category:     cat,
		Title:        strings.TrimSpace(title),
		Claim:        strings.TrimSpace(claim),
		ReproCmd:     BuildCurlRepro(redacted.Method, redacted.URL, reqHdr, redacted.RequestBody),
		Content:      CanonicalHTTPProofContent(redacted),
		Meta:         meta,
		SourceTool:   sourceTool,
		Host:         redacted.Host,
		Trust:        TrustTarget,
		RuntimeID:    redacted.RuntimeID,
		ViaRuntimeID: redacted.ViaRuntimeID,
	}
}

// ParseLegacyHTTPContent parses pre-v12 flat HTTP evidence text into EvidenceHTTPMeta
// at read time without mutating stored Content or SHA-256 digests.
func ParseLegacyHTTPContent(content, fallbackHost string) *EvidenceHTTPMeta {
	if !strings.HasPrefix(content, "HTTP ") {
		return nil
	}
	firstNL := strings.IndexByte(content, '\n')
	if firstNL <= 5 {
		return nil
	}
	firstLine := strings.TrimSpace(content[5:firstNL])
	method, rawURL, ok := strings.Cut(firstLine, " ")
	if !ok || strings.TrimSpace(rawURL) == "" {
		return nil
	}
	rest := content[firstNL+1:]
	statusCode := 0
	if strings.HasPrefix(rest, "Status:") {
		lineEnd := strings.IndexByte(rest, '\n')
		statusLine := rest
		if lineEnd >= 0 {
			statusLine = rest[:lineEnd]
			rest = rest[lineEnd+1:]
		} else {
			rest = ""
		}
		statusCode, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(statusLine, "Status:")))
	}

	extractSection := func(src, marker, nextMarker string) string {
		idx := strings.Index(src, marker)
		if idx < 0 {
			return ""
		}
		sub := src[idx+len(marker):]
		sub = strings.TrimPrefix(sub, "\n")
		if nextMarker != "" {
			if end := strings.Index(sub, nextMarker); end >= 0 {
				sub = sub[:end]
			}
		}
		return strings.TrimRight(sub, "\r\n")
	}

	const (
		mReqH  = "--- request headers ---"
		mReqB  = "--- request body ---"
		mRespH = "--- response headers ---"
		mRespB = "--- response body ---"
	)
	reqH := ensureHostHeader(extractSection(rest, mReqH, mReqB), fallbackHost, strings.TrimSpace(rawURL))
	reqB := extractSection(rest, mReqB, mRespH)
	respH := extractSection(rest, mRespH, mRespB)
	respB := extractSection(rest, mRespB, "")

	return &EvidenceHTTPMeta{
		Method:          strings.TrimSpace(method),
		URL:             strings.TrimSpace(rawURL),
		StatusCode:      statusCode,
		RequestHeaders:  reqH,
		RequestBody:     reqB,
		ResponseHeaders: respH,
		ResponseBody:    respB,
	}
}

func marshalEvidenceMeta(meta *EvidenceMeta) string {
	if meta == nil || (meta.HTTP == nil && meta.Matrix == nil && meta.Command == nil && len(meta.Oracle) == 0) {
		return "{}"
	}
	raw, err := json.Marshal(meta)
	if err != nil || len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

func unmarshalEvidenceMeta(raw string) *EvidenceMeta {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}
	var m EvidenceMeta
	if json.Unmarshal([]byte(trimmed), &m) != nil {
		return nil
	}
	if m.HTTP == nil && m.Matrix == nil && m.Command == nil && len(m.Oracle) == 0 {
		return nil
	}
	return &m
}

// enrichEvidenceList performs a 2-query batch lookup (zero N+1) to populate
// Evidence.Links from evidence_links + findings + hypotheses + criteria, and
// enriches pre-v12 legacy rows with structured HTTP metadata, curl repro, and inferred category.
func (s *Store) enrichEvidenceList(ctx context.Context, items []Evidence) {
	if len(items) == 0 {
		return
	}
	db := s.ReadDB()
	ids := make([]any, 0, len(items))
	placeholders := make([]string, 0, len(items))
	idxByID := make(map[string][]int, len(items))
	findingIDs := map[string]bool{}

	for i := range items {
		id := items[i].ID
		if _, seen := idxByID[id]; !seen {
			ids = append(ids, id)
			placeholders = append(placeholders, "?")
		}
		idxByID[id] = append(idxByID[id], i)
		if items[i].FindingID != "" {
			findingIDs[items[i].FindingID] = true
		}
	}

	type rawLink struct {
		evID       string
		targetKind string
		targetID   string
		relation   string
	}
	var rawLinks []rawLink
	hypIDs := map[string]bool{}
	critIDs := map[string]bool{}

	if len(placeholders) > 0 {
		q := `SELECT evidence_id, target_kind, target_id, relation FROM evidence_links WHERE evidence_id IN (` + strings.Join(placeholders, ",") + `) ORDER BY created_at ASC`
		if rows, err := db.QueryContext(ctx, q, ids...); err == nil {
			for rows.Next() {
				var rl rawLink
				if rows.Scan(&rl.evID, &rl.targetKind, &rl.targetID, &rl.relation) == nil {
					rawLinks = append(rawLinks, rl)
					switch rl.targetKind {
					case "finding":
						findingIDs[rl.targetID] = true
					case "hypothesis":
						hypIDs[rl.targetID] = true
					case "criterion":
						critIDs[rl.targetID] = true
					}
				}
			}
			_ = rows.Close()
		}
	}

	type anchorInfo struct {
		title    string
		status   string
		severity string
		concl    string
	}
	findingsMap := map[string]anchorInfo{}
	if len(findingIDs) > 0 {
		args, ph := mapKeysToQuery(findingIDs)
		q := `SELECT id, title, status, severity FROM findings WHERE id IN (` + ph + `)`
		if rows, err := db.QueryContext(ctx, q, args...); err == nil {
			for rows.Next() {
				var id, title, status, sev string
				if rows.Scan(&id, &title, &status, &sev) == nil {
					findingsMap[id] = anchorInfo{title: title, status: status, severity: sev}
				}
			}
			_ = rows.Close()
		}
	}

	hypsMap := map[string]anchorInfo{}
	if len(hypIDs) > 0 {
		args, ph := mapKeysToQuery(hypIDs)
		q := `SELECT id, title, status, conclusion FROM hypotheses WHERE id IN (` + ph + `)`
		if rows, err := db.QueryContext(ctx, q, args...); err == nil {
			for rows.Next() {
				var id, title, status, concl string
				if rows.Scan(&id, &title, &status, &concl) == nil {
					hypsMap[id] = anchorInfo{title: title, status: status, concl: concl}
				}
			}
			_ = rows.Close()
		}
	}

	critsMap := map[string]anchorInfo{}
	if len(critIDs) > 0 {
		args, ph := mapKeysToQuery(critIDs)
		q := `SELECT id, statement, status FROM criteria WHERE id IN (` + ph + `)`
		if rows, err := db.QueryContext(ctx, q, args...); err == nil {
			for rows.Next() {
				var id, stmt, status string
				if rows.Scan(&id, &stmt, &status) == nil {
					critsMap[id] = anchorInfo{title: stmt, status: status}
				}
			}
			_ = rows.Close()
		}
	}

	for _, rl := range rawLinks {
		anchor := EvidenceAnchor{
			TargetKind: rl.targetKind,
			TargetID:   rl.targetID,
			Relation:   rl.relation,
		}
		var hypConcl string
		switch rl.targetKind {
		case "finding":
			if info, ok := findingsMap[rl.targetID]; ok {
				anchor.Title = info.title
				anchor.Status = info.status
				anchor.Severity = info.severity
			}
		case "hypothesis":
			if info, ok := hypsMap[rl.targetID]; ok {
				anchor.Title = info.title
				anchor.Status = info.status
				hypConcl = info.concl
			}
		case "criterion":
			if info, ok := critsMap[rl.targetID]; ok {
				anchor.Title = info.title
				anchor.Status = info.status
			}
		}
		for _, idx := range idxByID[rl.evID] {
			items[idx].Links = appendEvidenceAnchorUnique(items[idx].Links, anchor)
			if items[idx].FindingID == "" && rl.targetKind == "finding" {
				items[idx].FindingID = rl.targetID
			}
			if items[idx].Claim == "" && hypConcl != "" {
				items[idx].Claim = singleLineLimit(hypConcl, 220)
			}
		}
	}

	for i := range items {
		ev := &items[i]
		if ev.FindingID != "" {
			if info, ok := findingsMap[ev.FindingID]; ok {
				ev.Links = appendEvidenceAnchorUnique(ev.Links, EvidenceAnchor{
					TargetKind: "finding",
					TargetID:   ev.FindingID,
					Relation:   "supports",
					Title:      info.title,
					Status:     info.status,
					Severity:   info.severity,
				})
			}
		}
		// Fallback enrichment for pre-v12 legacy HTTP rows (never mutates Content or SHA256).
		if ev.Meta == nil && ev.Kind == EvidenceHTTP && ev.Content != "" {
			if parsed := ParseLegacyHTTPContent(ev.Content, ev.Host); parsed != nil {
				ev.Meta = &EvidenceMeta{HTTP: parsed}
				if ev.ReproCmd == "" {
					ev.ReproCmd = BuildCurlRepro(parsed.Method, parsed.URL, parsed.RequestHeaders, parsed.RequestBody)
				}
			}
		}
		if ev.Category == "" || ev.Category == EvidenceCategorySurfaceProof {
			if ev.FindingID != "" {
				ev.Category = EvidenceCategoryFindingProof
			} else {
				for _, l := range ev.Links {
					if l.TargetKind == "finding" {
						ev.Category = EvidenceCategoryFindingProof
						break
					}
					if l.Relation == "contradicts" || (l.TargetKind == "hypothesis" && l.Status == "falsified") {
						ev.Category = EvidenceCategoryControlVerified
					}
				}
			}
			if ev.Category == "" {
				ev.Category = EvidenceCategorySurfaceProof
			}
		}
	}
}

func mapKeysToQuery(m map[string]bool) ([]any, string) {
	args := make([]any, 0, len(m))
	ph := make([]string, 0, len(m))
	for k := range m {
		args = append(args, k)
		ph = append(ph, "?")
	}
	return args, strings.Join(ph, ",")
}

func appendEvidenceAnchorUnique(list []EvidenceAnchor, item EvidenceAnchor) []EvidenceAnchor {
	for _, existing := range list {
		if existing.TargetKind == item.TargetKind && existing.TargetID == item.TargetID {
			return list
		}
	}
	return append(list, item)
}

func singleLineLimit(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	r := []rune(s)
	if maxRunes > 0 && len(r) > maxRunes {
		return string(r[:maxRunes-1]) + "…"
	}
	return s
}
