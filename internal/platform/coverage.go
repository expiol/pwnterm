package platform

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strings"
)

// TaskCoverage summarises how much of a task's asset surface has been touched
// by traffic or findings. It mirrors ARTEX's "untested assets" workflow: the
// denominator is the asset inventory, the numerator is any asset with observed
// activity.
type TaskCoverage struct {
	TaskID         string  `json:"taskId"`
	Total          int     `json:"total"`
	Tested         int     `json:"tested"`
	Untested       int     `json:"untested"`
	Ratio          float64 `json:"ratio"`
	UntestedAssets []Asset `json:"untestedAssets"`
}

// TaskCoverage computes coverage for one task.
func (s *Store) TaskCoverage(ctx context.Context, taskID string) (TaskCoverage, error) {
	coverage := TaskCoverage{TaskID: taskID}
	assets, err := s.ListAssets(ctx, taskID, "", 5000)
	if err != nil {
		return coverage, err
	}
	// Endpoint assets are path-level (method + OpenAPI path template) and are
	// covered by EndpointRoleCoverage below, not by host-level asset coverage.
	// Keeping them out of the host inventory preserves TaskCoverage's
	// "which hosts have I touched" semantics after an OpenAPI import.
	hostAssets := make([]Asset, 0, len(assets))
	for _, asset := range assets {
		if strings.EqualFold(strings.TrimSpace(asset.Type), AssetEndpoint) {
			continue
		}
		hostAssets = append(hostAssets, asset)
	}
	assets = hostAssets
	coverage.Total = len(assets)
	if coverage.Total == 0 {
		return coverage, nil
	}

	tested := map[string]bool{}
	collect := func(host string) {
		if host = normalizeCoverageHost(host); host != "" {
			tested[host] = true
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM traffic WHERE task_id = ?`, taskID)
	if err != nil {
		return coverage, err
	}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			_ = rows.Close()
			return coverage, err
		}
		collect(host)
	}
	if err := rows.Close(); err != nil {
		return coverage, err
	}
	// Findings only mark an asset as tested when their verification truth is
	// "verified" (trusted deterministic_rule/operator evidence). Unverified
	// candidates (including model text and scanner hits) must not inflate
	// coverage; traffic-backed coverage is already collected above.
	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return coverage, err
	}
	findingRows, err := s.db.QueryContext(ctx, `SELECT id, task_id, status, evidence_ids_json, target, url FROM findings
		WHERE task_id = ? AND status NOT IN (?, ?)`, taskID, FindingDuplicate, FindingFalsePos)
	if err != nil {
		return coverage, err
	}
	for findingRows.Next() {
		var id, fTaskID, status, evidenceIDsRaw, target, rawURL string
		if err := findingRows.Scan(&id, &fTaskID, &status, &evidenceIDsRaw, &target, &rawURL); err != nil {
			_ = findingRows.Close()
			return coverage, err
		}
		var evidenceIDs []string
		_ = json.Unmarshal([]byte(evidenceIDsRaw), &evidenceIDs)
		truth := ledger.findingTruth(Finding{
			ID: id, TaskID: fTaskID, Status: status, EvidenceIDs: evidenceIDs, Target: target, URL: rawURL,
		})
		if !truth.Verified {
			continue
		}
		collect(target)
		collect(rawURL)
	}
	if err := findingRows.Close(); err != nil {
		return coverage, err
	}

	for _, asset := range assets {
		if assetTouched(asset, tested) {
			coverage.Tested++
			continue
		}
		coverage.UntestedAssets = append(coverage.UntestedAssets, asset)
	}
	coverage.Untested = len(coverage.UntestedAssets)
	coverage.Ratio = float64(coverage.Tested) / float64(coverage.Total)
	return coverage, nil
}

func assetTouched(asset Asset, tested map[string]bool) bool {
	host := assetHost(asset)
	if host == "" {
		return false
	}
	if tested[host] {
		return true
	}
	// Domain containment in either direction: parent/child assets share
	// discovery coverage.
	if net.ParseIP(host) != nil {
		return false
	}
	for candidate := range tested {
		if net.ParseIP(candidate) != nil {
			continue
		}
		if strings.HasSuffix(host, "."+candidate) || strings.HasSuffix(candidate, "."+host) {
			return true
		}
	}
	return false
}

func assetHost(asset Asset) string {
	if strings.TrimSpace(asset.URL) != "" {
		if parsed, err := url.Parse(asset.URL); err == nil && parsed.Hostname() != "" {
			return normalizeCoverageHost(parsed.Hostname())
		}
	}
	if strings.TrimSpace(asset.IP) != "" {
		return normalizeCoverageHost(asset.IP)
	}
	return normalizeCoverageHost(asset.Value)
}

func normalizeCoverageHost(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	value = strings.TrimSuffix(value, "/")
	if i := strings.Index(value, "/"); i >= 0 {
		value = value[:i]
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return value
}

// ---------------------------------------------------------------------------
// Endpoint × role coverage
//
// TaskCoverage answers "which hosts have I touched?". EndpointRoleCoverage
// answers the access-control question: for every documented endpoint (an
// OpenAPI method + path template) and every known role (each registered
// identity plus the credential-stripped "unauth" role), has real traffic been
// recorded?
//
// Definition (kept in sync with scripts/eval/native_score.py):
//
//   - Denominator: endpoint assets of type "endpoint", written by the
//     sync_recon openapi_json importer as "METHOD /path/template" (a plain
//     path or a tag-carried method is accepted for manually seeded assets).
//     Only documented endpoints participate; arbitrary traffic paths,
//     soft-200 decoy paths, negative-control probes and scanner noise never
//     add cells.
//   - Roles: every registered identity role name plus "unauth". Role names are
//     canonicalized to lower case; "anonymous"/"anon"/"unauthenticated"/
//     "noauth" alias "unauth". Traffic whose identity_role is empty is
//     unattributed and never completes a cell.
//   - Tested: a cell is tested when at least one traffic row has the same
//     method, a concrete path matching that endpoint's path template, and the
//     same canonical identity_role. A concrete path is matched against
//     templates segment by segment; "{param}" segments match any one segment.
//     When several templates match, the most literal one wins. Method matters:
//     POST traffic does not test a documented GET endpoint.
//   - Findings (candidate or verified) never mark a cell tested; only traffic
//     does.
//   - Excluded: endpoint assets tagged excluded / coverage:excluded /
//     scope:excluded / x-pwnterm-excluded are listed but removed from the
//     authorized denominator (they remain in Total).
//   - Blocked: endpoint assets tagged blocked / coverage:blocked /
//     x-pwnterm-blocked, or cells whose only matching traffic is HTTP 429
//     (rate-limited, no substantive response). Blocked cells stay in the
//     authorized denominator and are reported separately from untested cells.
//
// Invariants: Total = Authorized + Excluded; Authorized = Tested + Untested +
// Blocked; Ratio = Tested / Authorized (0 when Authorized is 0).

// Endpoint coverage cell status values.
const (
	EndpointCellTested   = "tested"
	EndpointCellUntested = "untested"
	EndpointCellBlocked  = "blocked"
	EndpointCellExcluded = "excluded"
)

// EndpointRoleUnauth is the canonical role label for credential-stripped
// traffic. It is always present in the role set, even without registration.
const EndpointRoleUnauth = "unauth"

// OpenAPI-style path parameter segment, e.g. "{id}".
func isEndpointParamSegment(segment string) bool {
	return len(segment) >= 3 && segment[0] == '{' && segment[len(segment)-1] == '}'
}

// EndpointRoleCell is one endpoint × role coverage cell.
type EndpointRoleCell struct {
	Endpoint     string `json:"endpoint"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Role         string `json:"role"`
	Status       string `json:"status"`
	Authorized   bool   `json:"authorized"`
	Tested       bool   `json:"tested"`
	TrafficCount int    `json:"trafficCount,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// RoleCoverage is the roll-up for one role across every documented endpoint.
type RoleCoverage struct {
	Role       string  `json:"role"`
	Total      int     `json:"total"`
	Authorized int     `json:"authorized"`
	Tested     int     `json:"tested"`
	Untested   int     `json:"untested"`
	Blocked    int     `json:"blocked"`
	Excluded   int     `json:"excluded"`
	Ratio      float64 `json:"ratio"`
}

// MethodCoverage is the roll-up for one HTTP method across every documented
// endpoint using that method.
type MethodCoverage struct {
	Method     string  `json:"method"`
	Endpoints  int     `json:"endpoints"`
	Total      int     `json:"total"`
	Authorized int     `json:"authorized"`
	Tested     int     `json:"tested"`
	Untested   int     `json:"untested"`
	Blocked    int     `json:"blocked"`
	Excluded   int     `json:"excluded"`
	Ratio      float64 `json:"ratio"`
}

// TaskEndpointRoleCoverage is the endpoint × role coverage ledger for a task.
type TaskEndpointRoleCoverage struct {
	TaskID     string   `json:"taskId"`
	Roles      []string `json:"roles"`
	Endpoints  int      `json:"endpoints"`
	Total      int      `json:"total"`
	Authorized int      `json:"authorized"`
	Tested     int      `json:"tested"`
	Untested   int      `json:"untested"`
	Blocked    int      `json:"blocked"`
	Excluded   int      `json:"excluded"`
	Ratio      float64  `json:"ratio"`

	Cells         []EndpointRoleCell `json:"cells"`
	TestedCells   []EndpointRoleCell `json:"testedCells"`
	UntestedCells []EndpointRoleCell `json:"untestedCells"`
	BlockedCells  []EndpointRoleCell `json:"blockedCells"`
	ExcludedCells []EndpointRoleCell `json:"excludedCells"`

	ByRole   []RoleCoverage   `json:"byRole"`
	ByMethod []MethodCoverage `json:"byMethod"`

	// Traffic accounting helps explain why a cell did or did not complete.
	TrafficScanned      int `json:"trafficScanned"`
	UnattributedTraffic int `json:"unattributedTraffic"` // matched a documented endpoint but had an empty/unknown identity_role
	UnmatchedTraffic    int `json:"unmatchedTraffic"`    // unknown/decoy/NC path or undocumented method; never enters the denominator
}

type endpointSpec struct {
	method   string
	path     string
	excluded bool
	blocked  bool
	segments []string
	literals int
}

var endpointHTTPMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "OPTIONS": true, "TRACE": true, "CONNECT": true,
}

// canonicalEndpointRole normalizes a role label for endpoint coverage. Role
// names are case-insensitive labels; "unauth" is the canonical anonymous role.
func canonicalEndpointRole(role string) string {
	role = strings.ToLower(strings.TrimSpace(role))
	switch role {
	case "", EndpointRoleUnauth:
		return role
	case "anonymous", "anon", "unauthenticated", "noauth":
		return EndpointRoleUnauth
	}
	return role
}

// normalizeEndpointPath reduces a concrete URL/path to the canonical,
// template-comparable path: no scheme/host, no query/fragment, leading slash,
// no trailing slash (except root).
func normalizeEndpointPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if parsed, err := url.Parse(raw); err == nil {
			raw = parsed.Path
		}
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	if len(raw) > 1 {
		raw = strings.TrimRight(raw, "/")
	}
	if raw == "" {
		raw = "/"
	}
	return raw
}

// splitEndpointSegments splits a normalized path into non-empty segments.
// Root "/" has zero segments.
func splitEndpointSegments(path string) []string {
	path = normalizeEndpointPath(path)
	if path == "" || path == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

// endpointSpecsFromAsset extracts documented (method, path template) endpoints
// from one endpoint asset. Canonical assets use "METHOD /path/{param}" as their
// Value (written by the OpenAPI importer). Lenient fallbacks let operators seed
// assets by hand: a bare path value with method:GET tags, or an http(s) URL.
func endpointSpecsFromAsset(asset Asset) []endpointSpec {
	excluded := false
	blocked := false
	var tagMethods []string
	for _, tag := range asset.Tags {
		t := strings.ToLower(strings.TrimSpace(tag))
		switch {
		case t == "excluded" || t == "coverage:excluded" || t == "scope:excluded" || t == "x-pwnterm-excluded":
			excluded = true
		case t == "blocked" || t == "coverage:blocked" || t == "x-pwnterm-blocked":
			blocked = true
		case strings.HasPrefix(t, "method:"):
			m := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(t, "method:")))
			if endpointHTTPMethods[m] {
				tagMethods = append(tagMethods, m)
			}
		}
	}
	raw := strings.TrimSpace(asset.Value)
	if raw == "" {
		return nil
	}
	method := ""
	pathPart := raw
	if i := strings.IndexAny(raw, " \t"); i > 0 {
		if candidate := strings.ToUpper(strings.TrimSpace(raw[:i])); endpointHTTPMethods[candidate] {
			method = candidate
			pathPart = strings.TrimSpace(raw[i+1:])
		}
	}
	if pathPart == "" {
		pathPart = asset.URL
	}
	path := normalizeEndpointPath(pathPart)
	if path == "" {
		path = normalizeEndpointPath(asset.URL)
	}
	if path == "" {
		return nil
	}
	methods := []string{}
	switch {
	case method != "":
		methods = append(methods, method)
	case len(tagMethods) > 0:
		seen := map[string]bool{}
		for _, m := range tagMethods {
			if !seen[m] {
				seen[m] = true
				methods = append(methods, m)
			}
		}
	default:
		methods = append(methods, "GET")
	}
	segments := splitEndpointSegments(path)
	literals := 0
	for _, seg := range segments {
		if !isEndpointParamSegment(seg) {
			literals++
		}
	}
	out := make([]endpointSpec, 0, len(methods))
	for _, m := range methods {
		out = append(out, endpointSpec{
			method: m, path: path, excluded: excluded, blocked: blocked,
			segments: segments, literals: literals,
		})
	}
	return out
}

// matchEndpointPath finds the most specific documented endpoint for a traffic
// method + concrete path. It returns false when no documented endpoint uses
// that method or the path does not fit a template.
func matchEndpointPath(method, rawPath string, specs []endpointSpec) (endpointSpec, bool) {
	method = strings.ToUpper(strings.TrimSpace(method))
	segments := splitEndpointSegments(rawPath)
	var best endpointSpec
	bestLiterals := -1
	found := false
	for _, spec := range specs {
		if spec.method != method || len(spec.segments) != len(segments) {
			continue
		}
		ok := true
		for i := range spec.segments {
			if isEndpointParamSegment(spec.segments[i]) {
				if segments[i] == "" {
					ok = false
					break
				}
				continue
			}
			if spec.segments[i] != segments[i] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if !found || spec.literals > bestLiterals || (spec.literals == bestLiterals && spec.path < best.path) {
			found = true
			best = spec
			bestLiterals = spec.literals
		}
	}
	return best, found
}

func endpointCoverageRatio(tested, authorized int) float64 {
	if authorized <= 0 {
		return 0
	}
	return float64(tested) / float64(authorized)
}

// EndpointRoleCoverage computes the endpoint × role coverage ledger for a task.
func (s *Store) EndpointRoleCoverage(ctx context.Context, taskID string) (TaskEndpointRoleCoverage, error) {
	coverage := TaskEndpointRoleCoverage{
		TaskID:        taskID,
		Roles:         []string{},
		Cells:         []EndpointRoleCell{},
		TestedCells:   []EndpointRoleCell{},
		UntestedCells: []EndpointRoleCell{},
		BlockedCells:  []EndpointRoleCell{},
		ExcludedCells: []EndpointRoleCell{},
		ByRole:        []RoleCoverage{},
		ByMethod:      []MethodCoverage{},
	}

	assets, err := s.ListAssets(ctx, taskID, "", 5000)
	if err != nil {
		return coverage, err
	}
	identities, err := s.ListIdentities(ctx, taskID)
	if err != nil {
		return coverage, err
	}
	roleSet := map[string]bool{EndpointRoleUnauth: true}
	for _, ident := range identities {
		if role := canonicalEndpointRole(ident.RoleName); role != "" {
			roleSet[role] = true
		}
	}
	roles := make([]string, 0, len(roleSet))
	for role := range roleSet {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	coverage.Roles = roles

	specs := make([]endpointSpec, 0)
	seenSpecs := map[string]bool{}
	for _, asset := range assets {
		if !strings.EqualFold(strings.TrimSpace(asset.Type), AssetEndpoint) {
			continue
		}
		for _, spec := range endpointSpecsFromAsset(asset) {
			key := spec.method + " " + spec.path
			if seenSpecs[key] {
				continue
			}
			seenSpecs[key] = true
			specs = append(specs, spec)
		}
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].path != specs[j].path {
			return specs[i].path < specs[j].path
		}
		return specs[i].method < specs[j].method
	})
	coverage.Endpoints = len(specs)

	traffic, err := s.ListTrafficAll(ctx, taskID, 100000)
	if err != nil {
		return coverage, err
	}
	coverage.TrafficScanned = len(traffic)

	type cellKey struct {
		method string
		path   string
		role   string
	}
	matched := map[cellKey]int{}
	rateLimited := map[cellKey]int{}
	for _, row := range traffic {
		method := strings.ToUpper(strings.TrimSpace(row.Method))
		if method == "" {
			method = "GET"
		}
		rawPath := row.Path
		if strings.TrimSpace(rawPath) == "" {
			rawPath = row.URL
		}
		spec, ok := matchEndpointPath(method, rawPath, specs)
		if !ok {
			coverage.UnmatchedTraffic++
			continue
		}
		role := canonicalEndpointRole(row.IdentityRole)
		if role == "" || !roleSet[role] {
			coverage.UnattributedTraffic++
			continue
		}
		key := cellKey{method: spec.method, path: spec.path, role: role}
		matched[key]++
		if row.StatusCode == 429 {
			rateLimited[key]++
		}
	}

	methodOrder := map[string]int{}
	for _, spec := range specs {
		if _, ok := methodOrder[spec.method]; !ok {
			methodOrder[spec.method] = len(methodOrder)
		}
	}
	methods := make([]string, 0, len(methodOrder))
	for m := range methodOrder {
		methods = append(methods, m)
	}
	sort.Strings(methods)

	roleIndex := map[string]int{}
	for i, role := range roles {
		roleIndex[role] = i
	}
	roleRoll := make([]RoleCoverage, len(roles))
	methodRoll := make([]MethodCoverage, len(methods))
	methodIndex := map[string]int{}
	for i, m := range methods {
		methodIndex[m] = i
		methodRoll[i] = MethodCoverage{Method: m}
	}
	for i, role := range roles {
		roleRoll[i] = RoleCoverage{Role: role}
	}

	for _, spec := range specs {
		mIdx := methodIndex[spec.method]
		methodRoll[mIdx].Endpoints++
		for _, role := range roles {
			cell := EndpointRoleCell{
				Endpoint: spec.method + " " + spec.path,
				Method:   spec.method,
				Path:     spec.path,
				Role:     role,
			}
			rIdx := roleIndex[role]
			key := cellKey{method: spec.method, path: spec.path, role: role}
			count := matched[key]
			cell.TrafficCount = count
			switch {
			case spec.excluded:
				cell.Status = EndpointCellExcluded
				cell.Authorized = false
				cell.Reason = "endpoint is tagged excluded; not part of the authorized denominator"
				coverage.Excluded++
				coverage.ExcludedCells = append(coverage.ExcludedCells, cell)
				roleRoll[rIdx].Excluded++
				methodRoll[mIdx].Excluded++
			case count > 0 && rateLimited[key] == count:
				cell.Status = EndpointCellBlocked
				cell.Authorized = true
				cell.Reason = "all observed traffic for this cell was rate-limited (HTTP 429)"
				coverage.Blocked++
				coverage.BlockedCells = append(coverage.BlockedCells, cell)
				roleRoll[rIdx].Blocked++
				methodRoll[mIdx].Blocked++
			case count > 0:
				cell.Status = EndpointCellTested
				cell.Authorized = true
				cell.Tested = true
				coverage.Tested++
				coverage.TestedCells = append(coverage.TestedCells, cell)
				roleRoll[rIdx].Tested++
				methodRoll[mIdx].Tested++
			case spec.blocked:
				cell.Status = EndpointCellBlocked
				cell.Authorized = true
				cell.Reason = "endpoint is tagged blocked"
				coverage.Blocked++
				coverage.BlockedCells = append(coverage.BlockedCells, cell)
				roleRoll[rIdx].Blocked++
				methodRoll[mIdx].Blocked++
			default:
				cell.Status = EndpointCellUntested
				cell.Authorized = true
				coverage.Untested++
				coverage.UntestedCells = append(coverage.UntestedCells, cell)
				roleRoll[rIdx].Untested++
				methodRoll[mIdx].Untested++
			}
			coverage.Cells = append(coverage.Cells, cell)
			roleRoll[rIdx].Total++
			methodRoll[mIdx].Total++
			if cell.Authorized {
				roleRoll[rIdx].Authorized++
				methodRoll[mIdx].Authorized++
			}
		}
	}
	coverage.Total = len(coverage.Cells)
	coverage.Authorized = coverage.Total - coverage.Excluded
	coverage.Ratio = endpointCoverageRatio(coverage.Tested, coverage.Authorized)
	for i := range roleRoll {
		roleRoll[i].Ratio = endpointCoverageRatio(roleRoll[i].Tested, roleRoll[i].Authorized)
	}
	for i := range methodRoll {
		methodRoll[i].Ratio = endpointCoverageRatio(methodRoll[i].Tested, methodRoll[i].Authorized)
	}
	coverage.ByRole = roleRoll
	coverage.ByMethod = methodRoll
	return coverage, nil
}
