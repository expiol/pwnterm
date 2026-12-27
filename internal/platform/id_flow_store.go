package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	maxResourceJSONBytes  = 256 * 1024
	maxResourceJSONDepth  = 6
	maxExtractedObjectIDs = 32
	maxObservedIDLen      = 128
	maxJSONNodesVisited   = 2048
)

// ResourceObject represents an observed object/entity identifier captured from
// API traffic for cross-role BOLA/IDOR candidate discovery.
type ResourceObject struct {
	ID              string    `json:"id"`
	TaskID          string    `json:"taskId"`
	RoleName        string    `json:"roleName,omitempty"`
	Tenant          string    `json:"tenant,omitempty"`
	ObjectType      string    `json:"objectType,omitempty"`
	FieldName       string    `json:"fieldName"`
	ObservedID      string    `json:"observedId"`
	SourceURL       string    `json:"sourceUrl,omitempty"`
	SourceTrafficID string    `json:"sourceTrafficId,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

var (
	positiveIntIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,24}$`)
	apiVersionSegPattern = regexp.MustCompile(`(?i)^v[0-9]+(?:\.[0-9]+)*$`)
	uuidLikeSegPattern   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexLikeSegPattern    = regexp.MustCompile(`(?i)^[0-9a-f]{12,}$`)
)

var nonIDTokenStopwords = map[string]bool{
	"true":         true,
	"false":        true,
	"null":         true,
	"nil":          true,
	"none":         true,
	"undefined":    true,
	"nan":          true,
	"ok":           true,
	"okay":         true,
	"yes":          true,
	"no":           true,
	"success":      true,
	"succeeded":    true,
	"error":        true,
	"err":          true,
	"fail":         true,
	"failed":       true,
	"failure":      true,
	"pending":      true,
	"queued":       true,
	"running":      true,
	"active":       true,
	"inactive":     true,
	"enabled":      true,
	"disabled":     true,
	"open":         true,
	"closed":       true,
	"done":         true,
	"completed":    true,
	"cancelled":    true,
	"canceled":     true,
	"deleted":      true,
	"archived":     true,
	"created":      true,
	"updated":      true,
	"approved":     true,
	"denied":       true,
	"rejected":     true,
	"expired":      true,
	"valid":        true,
	"invalid":      true,
	"healthy":      true,
	"unhealthy":    true,
	"ready":        true,
	"warning":      true,
	"info":         true,
	"critical":     true,
	"high":         true,
	"medium":       true,
	"low":          true,
	"unknown":      true,
	"default":      true,
	"unauthorized": true,
	"forbidden":    true,
	"not_found":    true,
	"notfound":     true,
}

var genericEnvelopeKeys = map[string]bool{
	"data":     true,
	"result":   true,
	"results":  true,
	"payload":  true,
	"response": true,
	"body":     true,
	"list":     true,
	"records":  true,
	"rows":     true,
	"items":    true,
	"edges":    true,
	"node":     true,
	"nodes":    true,
	"content":  true,
	"meta":     true,
	"metadata": true,
	"page":     true,
}

var urlBoilerplateSegments = map[string]bool{
	"api":      true,
	"rest":     true,
	"graphql":  true,
	"rpc":      true,
	"public":   true,
	"private":  true,
	"internal": true,
	"external": true,
	"web":      true,
	"app":      true,
}

// ExtractResourceIDsFromJSON deterministically parses a JSON response body (up to
// 256 KiB), walks nested objects and arrays up to depth 6, and extracts up to 32
// realistic resource identifiers with inferred ObjectType metadata.
func ExtractResourceIDsFromJSON(sourceURL string, rawBody string) []ResourceObject {
	trimmed := strings.TrimSpace(rawBody)
	if len(trimmed) == 0 || len(trimmed) > maxResourceJSONBytes {
		return nil
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return nil
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil
	}
	// Reject trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}

	cleanURL := strings.TrimSpace(sourceURL)
	urlObjectType := inferObjectTypeFromURL(cleanURL)

	out := make([]ResourceObject, 0, 8)
	seen := make(map[string]bool)
	visitedNodes := 0

	var walk func(node any, depth int, domainParent string, immediateParent string)
	walk = func(node any, depth int, domainParent string, immediateParent string) {
		if depth > maxResourceJSONDepth || len(out) >= maxExtractedObjectIDs || visitedNodes >= maxJSONNodesVisited {
			return
		}
		visitedNodes++
		switch val := node.(type) {
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			// Extract scalar ID fields at this level first, then recurse into nested structures.
			for _, k := range keys {
				if len(out) >= maxExtractedObjectIDs {
					return
				}
				v := val[k]
				switch v.(type) {
				case map[string]any, []any:
					continue
				}
				matched, fieldPrefix := matchResourceIDField(k)
				if !matched {
					continue
				}
				obsID, ok := normalizeObservedIDValue(v)
				if !ok {
					continue
				}
				dedupKey := k + "\x00" + obsID
				if seen[dedupKey] {
					continue
				}
				seen[dedupKey] = true
				objType := resolveInferredObjectType(fieldPrefix, domainParent, immediateParent, urlObjectType)
				out = append(out, ResourceObject{
					ObjectType: objType,
					FieldName:  k,
					ObservedID: obsID,
					SourceURL:  cleanURL,
				})
			}

			if depth == maxResourceJSONDepth {
				return
			}
			for _, k := range keys {
				if len(out) >= maxExtractedObjectIDs || visitedNodes >= maxJSONNodesVisited {
					return
				}
				v := val[k]
				switch v.(type) {
				case map[string]any, []any:
					nextDomain := domainParent
					normKey := camelToSnake(strings.TrimSpace(k))
					if normKey != "" && !genericEnvelopeKeys[normKey] {
						nextDomain = normKey
					}
					walk(v, depth+1, nextDomain, normKey)
				}
			}

		case []any:
			if depth == maxResourceJSONDepth {
				return
			}
			for _, elem := range val {
				if len(out) >= maxExtractedObjectIDs || visitedNodes >= maxJSONNodesVisited {
					return
				}
				walk(elem, depth+1, domainParent, immediateParent)
			}
		}
	}

	walk(root, 0, "", "")
	return out
}

func matchResourceIDField(field string) (bool, string) {
	field = strings.TrimSpace(field)
	if field == "" {
		return false, ""
	}
	lower := strings.ToLower(field)
	switch lower {
	case "id", "uuid", "uid":
		return true, ""
	}

	// Snake-case / kebab-case suffixes: *_id, *_uuid, *_uid
	for _, suf := range []string{"_id", "_uuid", "_uid", "-id", "-uuid", "-uid"} {
		if strings.HasSuffix(lower, suf) {
			prefix := strings.TrimRight(field[:len(field)-len(suf)], "_-")
			if prefix != "" {
				return true, prefix
			}
		}
	}

	// CamelCase / PascalCase suffixes: *Id, *ID, *UUID, *Uuid, *Uid, *UID
	for _, suf := range []string{"UUID", "Uuid", "UID", "Uid", "Id", "ID"} {
		if strings.HasSuffix(field, suf) && len(field) > len(suf) {
			prefix := field[:len(field)-len(suf)]
			lastRune := rune(prefix[len(prefix)-1])
			if unicode.IsLower(lastRune) || unicode.IsDigit(lastRune) {
				return true, prefix
			}
		}
	}
	return false, ""
}

func normalizeObservedIDValue(v any) (string, bool) {
	switch raw := v.(type) {
	case nil, bool, map[string]any, []any:
		return "", false
	case json.Number:
		s := strings.TrimSpace(raw.String())
		if !positiveIntIDPattern.MatchString(s) {
			return "", false
		}
		return s, true
	case float64:
		if raw <= 0 || raw != float64(int64(raw)) {
			return "", false
		}
		s := fmt.Sprintf("%d", int64(raw))
		if !positiveIntIDPattern.MatchString(s) {
			return "", false
		}
		return s, true
	case string:
		s := strings.TrimSpace(raw)
		if s == "" || len(s) > maxObservedIDLen || s == "0" {
			return "", false
		}
		lower := strings.ToLower(s)
		if nonIDTokenStopwords[lower] {
			return "", false
		}
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			return "", false
		}
		for _, r := range s {
			if unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '\\' {
				return "", false
			}
		}
		return s, true
	default:
		return "", false
	}
}

func resolveInferredObjectType(fieldPrefix, domainParent, immediateParent, urlObjectType string) string {
	if fieldPrefix != "" {
		if s := singularizeNoun(camelToSnake(fieldPrefix)); s != "" {
			return s
		}
	}
	if domainParent != "" {
		if s := singularizeNoun(domainParent); s != "" {
			return s
		}
	}
	if urlObjectType != "" {
		return urlObjectType
	}
	if immediateParent != "" && immediateParent != "data" && immediateParent != "result" && immediateParent != "results" && immediateParent != "payload" && immediateParent != "response" && immediateParent != "body" {
		return singularizeNoun(immediateParent)
	}
	return ""
}

func inferObjectTypeFromURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	pathStr := rawURL
	if strings.Contains(rawURL, "://") {
		if u, err := url.Parse(rawURL); err == nil {
			pathStr = u.Path
		}
	} else if idx := strings.IndexAny(rawURL, "?#"); idx >= 0 {
		pathStr = rawURL[:idx]
	}

	rawParts := strings.Split(pathStr, "/")
	segs := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		p = strings.TrimSpace(p)
		if p != "" {
			segs = append(segs, p)
		}
	}
	if len(segs) == 0 {
		return ""
	}

	// If the final path segment looks like an ID or parameter placeholder, prefer
	// the noun segment immediately preceding it (e.g., /api/v1/orders/101 -> order).
	if len(segs) >= 2 && looksLikeURLIDSegment(segs[len(segs)-1]) {
		prev := camelToSnake(segs[len(segs)-2])
		if isDomainNounSegment(prev, segs[len(segs)-2]) {
			return singularizeNoun(prev)
		}
	}

	for i := len(segs) - 1; i >= 0; i-- {
		norm := camelToSnake(segs[i])
		if isDomainNounSegment(norm, segs[i]) {
			return singularizeNoun(norm)
		}
	}
	return ""
}

func isDomainNounSegment(norm, raw string) bool {
	if norm == "" || urlBoilerplateSegments[norm] || apiVersionSegPattern.MatchString(raw) {
		return false
	}
	return !looksLikeURLIDSegment(raw)
}

func looksLikeURLIDSegment(seg string) bool {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return true
	}
	if strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "<") {
		return true
	}
	if positiveIntIDPattern.MatchString(seg) || uuidLikeSegPattern.MatchString(seg) || hexLikeSegPattern.MatchString(seg) {
		return true
	}
	hasDigit := false
	for _, r := range seg {
		if unicode.IsDigit(r) {
			hasDigit = true
			break
		}
	}
	return hasDigit && !apiVersionSegPattern.MatchString(seg)
}

func camelToSnake(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(runes) + 4)
	for i, r := range runes {
		if r == '-' || r == '.' || r == ' ' {
			if b.Len() > 0 {
				b.WriteByte('_')
			}
			continue
		}
		if unicode.IsUpper(r) {
			if i > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
				if prev != '_' && prev != '-' && (unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower)) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.Trim(b.String(), "_")
}

func singularizeNoun(noun string) string {
	noun = strings.Trim(strings.ToLower(strings.TrimSpace(noun)), "_")
	if noun == "" {
		return ""
	}
	prefix := ""
	word := noun
	if idx := strings.LastIndexByte(noun, '_'); idx >= 0 {
		prefix = noun[:idx+1]
		word = noun[idx+1:]
	}
	return prefix + singularizeWord(word)
}

func singularizeWord(w string) string {
	if len(w) <= 2 {
		return w
	}
	// Words ending in "ss", "us" (status, campus), or specific invariant words.
	switch w {
	case "status", "access", "address", "process", "alias", "canvas", "series", "species", "news", "data", "meta", "auth", "dns", "tls", "cors":
		return w
	case "people":
		return "person"
	case "children":
		return "child"
	case "indices":
		return "index"
	case "matrices":
		return "matrix"
	case "analyses":
		return "analysis"
	}
	if strings.HasSuffix(w, "ss") || strings.HasSuffix(w, "us") || strings.HasSuffix(w, "is") {
		return w
	}
	if strings.HasSuffix(w, "ies") && len(w) > 4 {
		return w[:len(w)-3] + "y"
	}
	for _, esSuffix := range []string{"ches", "shes", "xes", "zes", "sses"} {
		if strings.HasSuffix(w, esSuffix) && len(w) > len(esSuffix)+1 {
			return w[:len(w)-2]
		}
	}
	if strings.HasSuffix(w, "s") && len(w) > 3 {
		return w[:len(w)-1]
	}
	return w
}

const resourceObjectSelectColumns = `id, task_id, role_name, tenant, object_type, field_name,
	observed_id, source_url, source_traffic_id, created_at, updated_at`

// UpsertResourceObjects stores observed resource identifiers in the task's
// cross-endpoint object/ID dataflow graph, deduplicating on (task_id, role_name, field_name, observed_id).
func (s *Store) UpsertResourceObjects(ctx context.Context, taskID, roleName, tenant, sourceURL, trafficID string, objs []ResourceObject) (int, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return 0, fmt.Errorf("task_id is required")
	}
	if len(objs) == 0 {
		return 0, nil
	}
	roleName = strings.TrimSpace(roleName)
	tenant = strings.TrimSpace(tenant)
	sourceURL = strings.TrimSpace(sourceURL)
	trafficID = strings.TrimSpace(trafficID)

	if tenant == "" && roleName != "" && !strings.EqualFold(roleName, "unauth") {
		if ident, ierr := s.GetIdentityByRole(ctx, taskID, roleName); ierr == nil && ident.Tenant != "" {
			tenant = ident.Tenant
		}
	}

	nowMS := ms(time.Now().UTC())
	upserted := 0
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for _, obj := range objs {
			fieldName := strings.TrimSpace(obj.FieldName)
			observedID := strings.TrimSpace(obj.ObservedID)
			if fieldName == "" || observedID == "" {
				continue
			}
			rName := roleName
			if rName == "" {
				rName = strings.TrimSpace(obj.RoleName)
			}
			tName := tenant
			if tName == "" {
				tName = strings.TrimSpace(obj.Tenant)
			}
			sURL := sourceURL
			if sURL == "" {
				sURL = strings.TrimSpace(obj.SourceURL)
			}
			trfID := trafficID
			if trfID == "" {
				trfID = strings.TrimSpace(obj.SourceTrafficID)
			}
			objType := singularizeNoun(camelToSnake(obj.ObjectType))
			id := strings.TrimSpace(obj.ID)
			if id == "" {
				id = NewID("rob")
			}
			createdMS := nowMS
			if !obj.CreatedAt.IsZero() {
				createdMS = ms(obj.CreatedAt)
			}
			if _, xerr := tx.ExecContext(ctx, `INSERT INTO resource_objects
				(id, task_id, role_name, tenant, object_type, field_name, observed_id, source_url, source_traffic_id, created_at, updated_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(task_id, role_name, field_name, observed_id) DO UPDATE SET
					tenant = CASE WHEN excluded.tenant != '' THEN excluded.tenant ELSE resource_objects.tenant END,
					object_type = CASE WHEN excluded.object_type != '' THEN excluded.object_type ELSE resource_objects.object_type END,
					source_url = CASE WHEN excluded.source_url != '' THEN excluded.source_url ELSE resource_objects.source_url END,
					source_traffic_id = CASE WHEN excluded.source_traffic_id != '' THEN excluded.source_traffic_id ELSE resource_objects.source_traffic_id END,
					updated_at = excluded.updated_at`,
				id, taskID, rName, tName, objType, fieldName, observedID, sURL, trfID, createdMS, nowMS); xerr != nil {
				return xerr
			}
			upserted++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return upserted, nil
}

// ListResourceObjects lists observed resource identifiers for a task filtered by
// optional roleName and objectType.
func (s *Store) ListResourceObjects(ctx context.Context, taskID, roleName, objectType string, limit int) ([]ResourceObject, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("task_id is required")
	}
	limit = clampLimit(limit, 500)
	clauses := []string{"task_id = ?"}
	args := []any{taskID}
	if role := strings.TrimSpace(roleName); role != "" {
		clauses = append(clauses, "role_name = ?")
		args = append(args, role)
	}
	if objType := strings.TrimSpace(objectType); objType != "" {
		normType := singularizeNoun(camelToSnake(objType))
		clauses = append(clauses, "(LOWER(object_type) = LOWER(?) OR LOWER(object_type) = LOWER(?))")
		args = append(args, objType, normType)
	}
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT `+resourceObjectSelectColumns+`
		FROM resource_objects WHERE `+strings.Join(clauses, " AND ")+` ORDER BY updated_at DESC, id ASC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceObject
	for rows.Next() {
		item, err := scanResourceObject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CrossRoleCandidateIDs returns resource identifiers observed by non-empty roles
// OTHER than requesterRole and "unauth", optionally matching objectHint against
// object_type or field_name for cross-user / cross-tenant BOLA/IDOR testing.
func (s *Store) CrossRoleCandidateIDs(ctx context.Context, taskID, requesterRole, objectHint string, limit int) ([]ResourceObject, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("task_id is required")
	}
	limit = clampLimit(limit, 200)
	clauses := []string{
		"task_id = ?",
		"role_name != ''",
		"LOWER(role_name) != 'unauth'",
	}
	args := []any{taskID}
	if reqRole := strings.TrimSpace(requesterRole); reqRole != "" {
		clauses = append(clauses, "LOWER(role_name) != LOWER(?)")
		args = append(args, reqRole)
	}
	if hint := strings.TrimSpace(objectHint); hint != "" {
		normHint := singularizeNoun(camelToSnake(hint))
		rawLike := "%" + strings.ToLower(hint) + "%"
		normLike := "%" + normHint + "%"
		clauses = append(clauses, "(LOWER(object_type) = LOWER(?) OR LOWER(object_type) = ? OR LOWER(field_name) = LOWER(?) OR LOWER(object_type) LIKE ? OR LOWER(field_name) LIKE ? OR LOWER(field_name) LIKE ?)")
		args = append(args, hint, normHint, hint, normLike, rawLike, normLike)
	}
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT `+resourceObjectSelectColumns+`
		FROM resource_objects WHERE `+strings.Join(clauses, " AND ")+` ORDER BY updated_at DESC, id ASC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceObject
	for rows.Next() {
		item, err := scanResourceObject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanResourceObject(sc scanner) (ResourceObject, error) {
	var r ResourceObject
	var created, updated int64
	if err := sc.Scan(&r.ID, &r.TaskID, &r.RoleName, &r.Tenant, &r.ObjectType, &r.FieldName,
		&r.ObservedID, &r.SourceURL, &r.SourceTrafficID, &created, &updated); err != nil {
		return ResourceObject{}, err
	}
	r.CreatedAt = fromMS(created)
	r.UpdatedAt = fromMS(updated)
	return r, nil
}
