package tools

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	maxJSReconBytes     = 8 * 1024 * 1024
	maxOpenAPISpecBytes = 8 * 1024 * 1024
)

func readBoundedLocalFile(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d bytes limit", filePath, maxBytes)
	}
	return data, nil
}

// =============================================================================
// Tool 4: js_recon (Zero-dependency Lexical State-Machine Tokenizer + SourceMap v3 VLQ)
// =============================================================================

type jsTokKind int

const (
	jsTokIdent jsTokKind = iota + 1
	jsTokNumber
	jsTokString
	jsTokTemplate
	jsTokRegex
	jsTokPunct
)

type jsToken struct {
	Kind jsTokKind
	Text string
	Line int
	Col  int
}

type jsLexState int

const (
	jsStateCode jsLexState = iota
	jsStateLineComment
	jsStateBlockComment
	jsStateString
	jsStateTemplate
	jsStateRegex
)

var jsRegexPrefixKeywords = map[string]bool{
	"return": true, "throw": true, "case": true, "typeof": true,
	"void": true, "delete": true, "in": true, "instanceof": true,
	"new": true, "yield": true, "await": true, "else": true, "do": true,
}

// tokenizeJavaScript scans JavaScript/TypeScript bundle text with an explicit
// state machine (Code, LineComment, BlockComment, String, Template with nested
// ${...} brace tracking, and Regex with division-vs-regex disambiguation).
// It also extracts any //# sourceMappingURL=... directive found in comments.
func tokenizeJavaScript(src string) ([]jsToken, string) {
	var tokens []jsToken
	var sourceMapRef string

	state := jsStateCode
	var stringQuote byte
	regexInClass := false
	var templateBraceStack []int // tracks nested '{' depth inside ${...}

	line, col := 1, 1
	advancePos := func(ch byte) {
		if ch == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}

	canStartRegex := func() bool {
		if len(tokens) == 0 {
			return true
		}
		prev := tokens[len(tokens)-1]
		switch prev.Kind {
		case jsTokIdent:
			return jsRegexPrefixKeywords[prev.Text]
		case jsTokNumber, jsTokString, jsTokTemplate, jsTokRegex:
			return false
		case jsTokPunct:
			switch prev.Text {
			case ")", "]", "++", "--":
				return false
			default:
				return true
			}
		}
		return true
	}

	var cur bytes.Buffer
	tokLine, tokCol := 1, 1

	n := len(src)
	i := 0
	for i < n {
		ch := src[i]

		switch state {
		case jsStateCode:
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' || ch == '\v' {
				advancePos(ch)
				i++
				continue
			}
			if ch == '/' && i+1 < n && src[i+1] == '/' {
				state = jsStateLineComment
				cur.Reset()
				advancePos('/')
				advancePos('/')
				i += 2
				continue
			}
			if ch == '/' && i+1 < n && src[i+1] == '*' {
				state = jsStateBlockComment
				cur.Reset()
				advancePos('/')
				advancePos('*')
				i += 2
				continue
			}
			if ch == '\'' || ch == '"' {
				state = jsStateString
				stringQuote = ch
				cur.Reset()
				tokLine, tokCol = line, col
				advancePos(ch)
				i++
				continue
			}
			if ch == '`' {
				state = jsStateTemplate
				cur.Reset()
				tokLine, tokCol = line, col
				advancePos(ch)
				i++
				continue
			}
			if ch == '/' && canStartRegex() {
				state = jsStateRegex
				regexInClass = false
				cur.Reset()
				tokLine, tokCol = line, col
				advancePos(ch)
				i++
				continue
			}

			// Template ${...} expression return handling.
			if ch == '{' && len(templateBraceStack) > 0 {
				templateBraceStack[len(templateBraceStack)-1]++
				tokens = append(tokens, jsToken{Kind: jsTokPunct, Text: "{", Line: line, Col: col})
				advancePos(ch)
				i++
				continue
			}
			if ch == '}' && len(templateBraceStack) > 0 {
				top := len(templateBraceStack) - 1
				if templateBraceStack[top] == 0 {
					templateBraceStack = templateBraceStack[:top]
					state = jsStateTemplate
					cur.Reset()
					cur.WriteString("{param}")
					tokLine, tokCol = line, col
					advancePos(ch)
					i++
					continue
				}
				templateBraceStack[top]--
				tokens = append(tokens, jsToken{Kind: jsTokPunct, Text: "}", Line: line, Col: col})
				advancePos(ch)
				i++
				continue
			}

			if isJSIdentStart(ch) {
				start := i
				tl, tc := line, col
				for i < n && isJSIdentPart(src[i]) {
					advancePos(src[i])
					i++
				}
				tokens = append(tokens, jsToken{Kind: jsTokIdent, Text: src[start:i], Line: tl, Col: tc})
				continue
			}
			if ch >= '0' && ch <= '9' {
				start := i
				tl, tc := line, col
				for i < n && (isJSIdentPart(src[i]) || src[i] == '.') {
					advancePos(src[i])
					i++
				}
				tokens = append(tokens, jsToken{Kind: jsTokNumber, Text: src[start:i], Line: tl, Col: tc})
				continue
			}

			// Multi-char operators (++ -- => === == !== != && || ??)
			tl, tc := line, col
			if i+2 < n {
				tri := src[i : i+3]
				if tri == "===" || tri == "!==" || tri == "..." {
					for k := 0; k < 3; k++ {
						advancePos(src[i+k])
					}
					i += 3
					tokens = append(tokens, jsToken{Kind: jsTokPunct, Text: tri, Line: tl, Col: tc})
					continue
				}
			}
			if i+1 < n {
				duo := src[i : i+2]
				switch duo {
				case "++", "--", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.":
					advancePos(src[i])
					advancePos(src[i+1])
					i += 2
					tokens = append(tokens, jsToken{Kind: jsTokPunct, Text: duo, Line: tl, Col: tc})
					continue
				}
			}
			tokens = append(tokens, jsToken{Kind: jsTokPunct, Text: string(ch), Line: tl, Col: tc})
			advancePos(ch)
			i++

		case jsStateLineComment:
			if ch == '\n' {
				if ref := extractSourceMapComment(cur.String()); ref != "" {
					sourceMapRef = ref
				}
				state = jsStateCode
				advancePos(ch)
				i++
				continue
			}
			_ = cur.WriteByte(ch)
			advancePos(ch)
			i++

		case jsStateBlockComment:
			if ch == '*' && i+1 < n && src[i+1] == '/' {
				if ref := extractSourceMapComment(cur.String()); ref != "" {
					sourceMapRef = ref
				}
				state = jsStateCode
				advancePos('*')
				advancePos('/')
				i += 2
				continue
			}
			_ = cur.WriteByte(ch)
			advancePos(ch)
			i++

		case jsStateString:
			if ch == '\\' && i+1 < n {
				esc := src[i+1]
				advancePos(ch)
				advancePos(esc)
				i += 2
				switch esc {
				case 'n':
					_ = cur.WriteByte('\n')
				case 'r':
					_ = cur.WriteByte('\r')
				case 't':
					_ = cur.WriteByte('\t')
				case '\n', '\r':
					// line continuation
				default:
					_ = cur.WriteByte(esc)
				}
				continue
			}
			if ch == stringQuote || ch == '\n' {
				tokens = append(tokens, jsToken{Kind: jsTokString, Text: cur.String(), Line: tokLine, Col: tokCol})
				state = jsStateCode
				advancePos(ch)
				i++
				continue
			}
			_ = cur.WriteByte(ch)
			advancePos(ch)
			i++

		case jsStateTemplate:
			if ch == '\\' && i+1 < n {
				esc := src[i+1]
				_ = cur.WriteByte(esc)
				advancePos(ch)
				advancePos(esc)
				i += 2
				continue
			}
			if ch == '$' && i+1 < n && src[i+1] == '{' {
				if cur.Len() > 0 {
					tokens = append(tokens, jsToken{Kind: jsTokTemplate, Text: cur.String(), Line: tokLine, Col: tokCol})
					cur.Reset()
				}
				templateBraceStack = append(templateBraceStack, 0)
				state = jsStateCode
				advancePos('$')
				advancePos('{')
				i += 2
				continue
			}
			if ch == '`' {
				text := cur.String()
				// Coalesce adjacent template chunks (`...${id}...` -> `...{param}...`).
				if len(tokens) > 0 && tokens[len(tokens)-1].Kind == jsTokTemplate {
					tokens[len(tokens)-1].Text += text
				} else {
					tokens = append(tokens, jsToken{Kind: jsTokTemplate, Text: text, Line: tokLine, Col: tokCol})
				}
				state = jsStateCode
				advancePos(ch)
				i++
				continue
			}
			_ = cur.WriteByte(ch)
			advancePos(ch)
			i++

		case jsStateRegex:
			if ch == '\\' && i+1 < n {
				_ = cur.WriteByte(ch)
				_ = cur.WriteByte(src[i+1])
				advancePos(ch)
				advancePos(src[i+1])
				i += 2
				continue
			}
			if ch == '[' && !regexInClass {
				regexInClass = true
				_ = cur.WriteByte(ch)
				advancePos(ch)
				i++
				continue
			}
			if ch == ']' && regexInClass {
				regexInClass = false
				_ = cur.WriteByte(ch)
				advancePos(ch)
				i++
				continue
			}
			if ch == '\n' {
				// Unterminated regex on newline recovers back to Code cleanly.
				state = jsStateCode
				advancePos(ch)
				i++
				continue
			}
			if ch == '/' && !regexInClass {
				advancePos(ch)
				i++
				for i < n && isJSIdentPart(src[i]) {
					advancePos(src[i])
					i++
				}
				tokens = append(tokens, jsToken{Kind: jsTokRegex, Text: cur.String(), Line: tokLine, Col: tokCol})
				state = jsStateCode
				continue
			}
			_ = cur.WriteByte(ch)
			advancePos(ch)
			i++
		}
	}
	if state == jsStateLineComment {
		if ref := extractSourceMapComment(cur.String()); ref != "" {
			sourceMapRef = ref
		}
	}
	// Merge template segments separated by expression tokens when forming URL templates:
	// handled in analyzer below as well.
	return tokens, sourceMapRef
}

func isJSIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

func extractSourceMapComment(comment string) string {
	trimmed := strings.TrimSpace(comment)
	for _, prefix := range []string{"# sourceMappingURL=", "@ sourceMappingURL="} {
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// SourceMap v3 Parser & Base64 VLQ Decoder (with path traversal blocking)

type sourceMapV3 struct {
	Version        int      `json:"version"`
	File           string   `json:"file"`
	SourceRoot     string   `json:"sourceRoot"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
	Names          []string `json:"names"`
	Mappings       string   `json:"mappings"`
}

type sourceMapSegment struct {
	GenLine    int
	GenCol     int
	SourceIdx  int
	OrigLine   int
	OrigCol    int
	NameIdx    int
	HasSource  bool
	HasOrigPos bool
	HasName    bool
}

type sourceMapReport struct {
	Version            int      `json:"version"`
	File               string   `json:"file,omitempty"`
	SafeSources        []string `json:"safe_sources"`
	BlockedSourcePaths []string `json:"blocked_source_paths,omitempty"`
	DecodedSegments    int      `json:"decoded_segments"`
	MappedLines        int      `json:"mapped_lines"`
	NamesCount         int      `json:"names_count"`
}

func decodeVLQBase64Digit(c byte) (int, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A'), true
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26, true
	case c >= '0' && c <= '9':
		return int(c-'0') + 52, true
	case c == '+':
		return 62, true
	case c == '/':
		return 63, true
	default:
		return 0, false
	}
}

// decodeBase64VLQ decodes one sequence of Base64 VLQ signed integers from a
// SourceMap v3 segment (e.g. "AAAA" -> [0,0,0,0]).
func decodeBase64VLQ(segment string) ([]int, error) {
	var values []int
	shift := uint(0)
	continuation := 0

	for i := 0; i < len(segment); i++ {
		digit, ok := decodeVLQBase64Digit(segment[i])
		if !ok {
			return nil, fmt.Errorf("invalid Base64 VLQ character %q", segment[i])
		}
		hasCont := (digit & 32) != 0
		continuation += (digit & 31) << shift
		if hasCont {
			shift += 5
			if shift > 30 {
				return nil, fmt.Errorf("Base64 VLQ integer overflow")
			}
			continue
		}
		negate := (continuation & 1) == 1
		val := continuation >> 1
		if negate {
			val = -val
		}
		values = append(values, val)
		continuation = 0
		shift = 0
	}
	if shift != 0 {
		return nil, fmt.Errorf("truncated Base64 VLQ sequence")
	}
	return values, nil
}

// sanitizeSourceMapPath strips virtual bundler schemes and rejects any path
// that traverses above root via ".." components.
func sanitizeSourceMapPath(sourceRoot, rawSource string) (safe string, blocked bool) {
	combine := strings.TrimSpace(rawSource)
	for _, scheme := range []string{"webpack:///", "webpack://", "vite:///", "vite://", "file:///"} {
		if strings.HasPrefix(strings.ToLower(combine), scheme) {
			combine = combine[len(scheme):]
			break
		}
	}
	combine = strings.ReplaceAll(combine, "\\", "/")
	root := strings.ReplaceAll(strings.TrimSpace(sourceRoot), "\\", "/")

	joined := combine
	if root != "" && !strings.HasPrefix(combine, "/") {
		joined = strings.TrimRight(root, "/") + "/" + combine
	}

	// Check raw segments for ".." traversal before cleaning so "../../../etc/passwd"
	// (even with a leading "/") is deterministically blocked!
	depth := 0
	for _, seg := range strings.Split(joined, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			depth--
			if depth < 0 {
				return "", true
			}
			continue
		}
		depth++
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+joined), "/")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", true
	}
	return cleaned, false
}

func parseSourceMapV3(raw []byte) (sourceMapReport, []sourceMapSegment, []string, error) {
	var sm sourceMapV3
	if err := json.Unmarshal(raw, &sm); err != nil {
		return sourceMapReport{}, nil, nil, fmt.Errorf("invalid SourceMap JSON: %w", err)
	}
	if sm.Version != 3 {
		return sourceMapReport{}, nil, nil, fmt.Errorf("unsupported SourceMap version %d (expected 3)", sm.Version)
	}

	rep := sourceMapReport{
		Version:     sm.Version,
		File:        sm.File,
		SafeSources: []string{},
		NamesCount:  len(sm.Names),
	}
	for _, s := range sm.Sources {
		safe, blocked := sanitizeSourceMapPath(sm.SourceRoot, s)
		if blocked {
			rep.BlockedSourcePaths = append(rep.BlockedSourcePaths, s)
		} else {
			rep.SafeSources = append(rep.SafeSources, safe)
		}
	}

	var segments []sourceMapSegment
	srcIdx, origLine, origCol, nameIdx := 0, 0, 0, 0
	lines := strings.Split(sm.Mappings, ";")
	mappedLineCount := 0

	for genLineIdx, lineStr := range lines {
		if strings.TrimSpace(lineStr) == "" {
			continue
		}
		mappedLineCount++
		genCol := 0
		for _, segStr := range strings.Split(lineStr, ",") {
			if segStr == "" {
				continue
			}
			vals, err := decodeBase64VLQ(segStr)
			if err != nil {
				return rep, nil, nil, fmt.Errorf("decode SourceMap VLQ segment %q on line %d: %w", segStr, genLineIdx+1, err)
			}
			if len(vals) != 1 && len(vals) != 4 && len(vals) != 5 {
				return rep, nil, nil, fmt.Errorf("invalid SourceMap VLQ arity %d in segment %q", len(vals), segStr)
			}
			genCol += vals[0]
			seg := sourceMapSegment{GenLine: genLineIdx + 1, GenCol: genCol}
			if len(vals) >= 4 {
				srcIdx += vals[1]
				origLine += vals[2]
				origCol += vals[3]
				seg.SourceIdx = srcIdx
				seg.OrigLine = origLine + 1
				seg.OrigCol = origCol + 1
				seg.HasSource = true
				seg.HasOrigPos = true
			}
			if len(vals) == 5 {
				nameIdx += vals[4]
				seg.NameIdx = nameIdx
				seg.HasName = true
			}
			segments = append(segments, seg)
		}
	}
	rep.DecodedSegments = len(segments)
	rep.MappedLines = mappedLineCount
	return rep, segments, sm.SourcesContent, nil
}

// ---------------------------------------------------------------------------
// Token-stream JS Endpoint, Auth Header, Parameter & Dependency Extractor

type jsDiscoveredEndpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Kind   string `json:"kind"` // fetch | axios | xhr | trpc | literal
	Line   int    `json:"line,omitempty"`
}

type jsReconAnalysis struct {
	Endpoints      []jsDiscoveredEndpoint `json:"endpoints"`
	TRPCProcedures []string               `json:"trpc_procedures,omitempty"`
	ParameterKeys  []string               `json:"parameter_keys,omitempty"`
	AuthHeaders    []string               `json:"auth_headers,omitempty"`
	Dependencies   map[string]string      `json:"dependencies,omitempty"`
	SourceMapHint  string                 `json:"source_map_url_hint,omitempty"`
}

var (
	axiosMethods = map[string]string{
		"get": "GET", "post": "POST", "put": "PUT",
		"patch": "PATCH", "delete": "DELETE", "head": "HEAD", "options": "OPTIONS",
	}
	trpcCallKinds = map[string]string{
		"useQuery": "GET", "query": "GET", "fetch": "GET",
		"useMutation": "POST", "mutate": "POST",
	}
	semverLikeRE = regexp.MustCompile(`^[~^><=v]*\d+\.\d+`)
)

func analyzeJavaScriptSource(src string) jsReconAnalysis {
	tokens, smRef := tokenizeJavaScript(src)
	out := jsReconAnalysis{
		Endpoints:     []jsDiscoveredEndpoint{},
		Dependencies:  map[string]string{},
		SourceMapHint: smRef,
	}

	seenEndpoints := map[string]bool{}
	paramKeys := map[string]bool{}
	authHeaders := map[string]bool{}
	trpcProcs := map[string]bool{}
	axiosInstances := map[string]string{"axios": ""} // varName -> baseURL

	addEndpoint := func(method, rawPath, kind string, line int) {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		cleanP := strings.TrimSpace(rawPath)
		if cleanP == "" {
			return
		}
		// Extract query parameter names before normalizing path.
		if qIdx := strings.IndexByte(cleanP, '?'); qIdx >= 0 {
			qStr := cleanP[qIdx+1:]
			cleanP = cleanP[:qIdx]
			for _, part := range strings.Split(qStr, "&") {
				if k, _, ok := strings.Cut(part, "="); ok && isCleanKeyName(k) {
					paramKeys[k] = true
				}
			}
		}
		key := method + " " + cleanP
		if seenEndpoints[key] {
			return
		}
		seenEndpoints[key] = true
		out.Endpoints = append(out.Endpoints, jsDiscoveredEndpoint{
			Method: method, Path: cleanP, Kind: kind, Line: line,
		})
	}

	isStringy := func(t jsToken) bool {
		return t.Kind == jsTokString || t.Kind == jsTokTemplate
	}

	// Pass 1: discover axios.create({ baseURL: "..." }) bindings and defaults.baseURL = "..."
	for i := 0; i < len(tokens); i++ {
		// Pattern: <varName> = axios . create ( { ... baseURL : "..." ... } )
		if i+6 < len(tokens) && tokens[i].Kind == jsTokIdent && tokens[i+1].Text == "=" &&
			tokens[i+2].Text == "axios" && tokens[i+3].Text == "." && tokens[i+4].Text == "create" && tokens[i+5].Text == "(" {
			varName := tokens[i].Text
			objProps := extractJSObjectProps(tokens, i+6)
			axiosInstances[varName] = objProps["baseURL"]
		}
		// Pattern: <inst>.defaults.baseURL = "..."
		if i+6 < len(tokens) && tokens[i].Kind == jsTokIdent && tokens[i+1].Text == "." &&
			tokens[i+2].Text == "defaults" && tokens[i+3].Text == "." && tokens[i+4].Text == "baseURL" &&
			tokens[i+5].Text == "=" && isStringy(tokens[i+6]) {
			axiosInstances[tokens[i].Text] = tokens[i+6].Text
		}
	}

	// Pass 2: extract API calls, headers, parameters, tRPC procedures, and package.json dependencies.
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// 1) fetch(urlExpr, { method, headers, body })
		if tok.Kind == jsTokIdent && tok.Text == "fetch" && i+1 < len(tokens) && tokens[i+1].Text == "(" {
			urlStr, nextIdx := consumeJSURLArg(tokens, i+2, axiosInstances)
			method := "GET"
			if nextIdx < len(tokens) && tokens[nextIdx].Text == "," && nextIdx+1 < len(tokens) && tokens[nextIdx+1].Text == "{" {
				props, hdrs, bodyKeys := inspectJSFetchInitObject(tokens, nextIdx+1)
				if m := props["method"]; m != "" {
					method = strings.ToUpper(m)
				}
				for _, h := range hdrs {
					authHeaders[h] = true
				}
				for _, bk := range bodyKeys {
					paramKeys[bk] = true
				}
			}
			if urlStr != "" {
				addEndpoint(method, urlStr, "fetch", tok.Line)
			}
		}

		// 2) Axios calls: <inst>.<get|post|put|patch|delete>(path, dataOrCfg, cfg)
		if tok.Kind == jsTokIdent {
			if baseURL, isAxios := axiosInstances[tok.Text]; isAxios {
				if i+3 < len(tokens) && tokens[i+1].Text == "." && tokens[i+2].Kind == jsTokIdent && tokens[i+3].Text == "(" {
					if m, ok := axiosMethods[tokens[i+2].Text]; ok {
						subPath, nextIdx := consumeJSURLArg(tokens, i+4, axiosInstances)
						if subPath != "" {
							addEndpoint(m, joinBaseAndPath(baseURL, subPath), "axios", tok.Line)
						}
						// Extract body/params/headers from 2nd and 3rd object args.
						for argStep := 0; argStep < 2 && nextIdx < len(tokens) && tokens[nextIdx].Text == ","; argStep++ {
							if nextIdx+1 < len(tokens) && tokens[nextIdx+1].Text == "{" {
								_, hdrs, pkeys := inspectJSAxiosArgObject(tokens, nextIdx+1, m != "GET" && argStep == 0)
								for _, h := range hdrs {
									authHeaders[h] = true
								}
								for _, pk := range pkeys {
									paramKeys[pk] = true
								}
								nextIdx = skipBalancedBraces(tokens, nextIdx+1)
							} else {
								break
							}
						}
					}
				} else if i+2 < len(tokens) && tokens[i+1].Text == "(" && tokens[i+2].Text == "{" {
					// axios({ method: 'POST', url: '/api/orders', data: {...}, headers: {...} })
					props, hdrs, pkeys := inspectJSAxiosConfigObject(tokens, i+2)
					if u := props["url"]; u != "" {
						m := props["method"]
						if m == "" {
							m = "GET"
						}
						addEndpoint(m, joinBaseAndPath(baseURL, u), "axios", tok.Line)
					}
					for _, h := range hdrs {
						authHeaders[h] = true
					}
					for _, pk := range pkeys {
						paramKeys[pk] = true
					}
				}
			}
		}

		// 3) XMLHttpRequest: <xhr>.open("POST", "/api/...") and <xhr>.setRequestHeader("X-API-Key", ...)
		if tok.Text == "." && i+5 < len(tokens) && tokens[i+1].Text == "open" && tokens[i+2].Text == "(" &&
			isStringy(tokens[i+3]) && tokens[i+4].Text == "," {
			m := strings.ToUpper(tokens[i+3].Text)
			if isLikelyHTTPMethod(m) {
				u, _ := consumeJSURLArg(tokens, i+5, axiosInstances)
				if u != "" {
					addEndpoint(m, u, "xhr", tok.Line)
				}
			}
		}
		if tok.Text == "." && i+4 < len(tokens) && (tokens[i+1].Text == "setRequestHeader" || tokens[i+1].Text == "set") &&
			tokens[i+2].Text == "(" && isStringy(tokens[i+3]) {
			hName := strings.TrimSpace(tokens[i+3].Text)
			if isInterestingHeaderName(hName) {
				authHeaders[hName] = true
			}
		}

		// 4) tRPC client calls: <trpc|api|client>.<ns1>[.<ns2>].<useQuery|useMutation|query|mutate>( { key: ... } )
		if tok.Kind == jsTokIdent && (tok.Text == "trpc" || tok.Text == "api" || tok.Text == "trpcClient" || tok.Text == "rpc") {
			var chain []string
			j := i + 1
			for j+1 < len(tokens) && tokens[j].Text == "." && tokens[j+1].Kind == jsTokIdent {
				chain = append(chain, tokens[j+1].Text)
				j += 2
			}
			if len(chain) >= 2 && j < len(tokens) && tokens[j].Text == "(" {
				terminal := chain[len(chain)-1]
				if httpMethod, ok := trpcCallKinds[terminal]; ok {
					proc := strings.Join(chain[:len(chain)-1], ".")
					trpcProcs[proc] = true
					addEndpoint(httpMethod, "/api/trpc/"+proc, "trpc", tok.Line)
					if j+1 < len(tokens) && tokens[j+1].Text == "{" {
						for k := range extractJSObjectTopKeys(tokens, j+1) {
							if isCleanKeyName(k) {
								paramKeys[k] = true
							}
						}
					}
				}
			}
		}

		// 5) URLSearchParams({ a: "1", b: "2" })
		if tok.Kind == jsTokIdent && tok.Text == "URLSearchParams" && i+2 < len(tokens) && tokens[i+1].Text == "(" && tokens[i+2].Text == "{" {
			for k := range extractJSObjectTopKeys(tokens, i+2) {
				if isCleanKeyName(k) {
					paramKeys[k] = true
				}
			}
		}

		// 6) Embedded package.json dependencies / devDependencies blocks
		if (tok.Kind == jsTokString || tok.Kind == jsTokIdent) &&
			(tok.Text == "dependencies" || tok.Text == "devDependencies" || tok.Text == "peerDependencies") {
			if i+2 < len(tokens) && tokens[i+1].Text == ":" && tokens[i+2].Text == "{" {
				props := extractJSObjectProps(tokens, i+2)
				for pkg, ver := range props {
					if pkg != "" && semverLikeRE.MatchString(strings.TrimSpace(ver)) {
						out.Dependencies[pkg] = strings.TrimSpace(ver)
					}
				}
			}
		}

		// 7) Standalone API-shaped string/template literals (e.g. route constants)
		if isStringy(tok) && looksLikeAPIRouteLiteral(tok.Text) {
			addEndpoint("GET", tok.Text, "literal", tok.Line)
		}
	}

	out.TRPCProcedures = sortedBoolMapKeys(trpcProcs)
	out.ParameterKeys = sortedBoolMapKeys(paramKeys)
	out.AuthHeaders = sortedBoolMapKeys(authHeaders)
	if len(out.Dependencies) == 0 {
		out.Dependencies = nil
	}
	return out
}

// consumeJSURLArg reconstructs a URL/path expression starting at idx, handling
// string literals, template literals with ${expr} segments, and "+" concatenations.
func consumeJSURLArg(tokens []jsToken, idx int, vars map[string]string) (string, int) {
	if idx >= len(tokens) {
		return "", idx
	}
	var b strings.Builder
	cur := idx
	depth := 0
	for cur < len(tokens) {
		t := tokens[cur]
		if depth == 0 && (t.Text == "," || t.Text == ")") {
			break
		}
		if t.Text == "(" {
			depth++
			cur++
			continue
		}
		if t.Text == ")" {
			depth--
			cur++
			continue
		}
		switch t.Kind {
		case jsTokString, jsTokTemplate:
			txt := t.Text
			if strings.HasSuffix(b.String(), "{param}") && strings.HasPrefix(txt, "{param}") {
				txt = strings.TrimPrefix(txt, "{param}")
			}
			b.WriteString(txt)
		case jsTokIdent:
			if val, ok := vars[t.Text]; ok && val != "" && b.Len() == 0 {
				b.WriteString(strings.TrimRight(val, "/"))
			} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "{param}") {
				b.WriteString("{param}")
			}
		}
		cur++
	}
	res := strings.TrimSpace(b.String())
	if !looksLikeURLOrPath(res) {
		return "", cur
	}
	return res, cur
}

func skipBalancedBraces(tokens []jsToken, openIdx int) int {
	if openIdx >= len(tokens) || tokens[openIdx].Text != "{" {
		return openIdx
	}
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		if tokens[i].Text == "{" {
			depth++
		} else if tokens[i].Text == "}" {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(tokens)
}

func extractJSObjectTopKeys(tokens []jsToken, openIdx int) map[string]int {
	out := map[string]int{}
	if openIdx >= len(tokens) || tokens[openIdx].Text != "{" {
		return out
	}
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		txt := tokens[i].Text
		if txt == "{" || txt == "[" || txt == "(" {
			depth++
			continue
		}
		if txt == "}" || txt == "]" || txt == ")" {
			depth--
			if depth == 0 {
				break
			}
			continue
		}
		if depth == 1 && (tokens[i].Kind == jsTokIdent || tokens[i].Kind == jsTokString) {
			if i+1 < len(tokens) && tokens[i+1].Text == ":" {
				out[tokens[i].Text] = i + 2
			}
		}
	}
	return out
}

func extractJSObjectProps(tokens []jsToken, openIdx int) map[string]string {
	props := map[string]string{}
	for k, valIdx := range extractJSObjectTopKeys(tokens, openIdx) {
		if valIdx < len(tokens) && (tokens[valIdx].Kind == jsTokString || tokens[valIdx].Kind == jsTokTemplate || tokens[valIdx].Kind == jsTokIdent) {
			props[k] = tokens[valIdx].Text
		}
	}
	return props
}

func inspectJSFetchInitObject(tokens []jsToken, openIdx int) (props map[string]string, headers []string, bodyKeys []string) {
	props = extractJSObjectProps(tokens, openIdx)
	topKeys := extractJSObjectTopKeys(tokens, openIdx)
	if hIdx, ok := topKeys["headers"]; ok && hIdx < len(tokens) && tokens[hIdx].Text == "{" {
		for hk := range extractJSObjectTopKeys(tokens, hIdx) {
			if isInterestingHeaderName(hk) {
				headers = append(headers, hk)
			}
		}
	}
	if bIdx, ok := topKeys["body"]; ok {
		// body: JSON.stringify({ field1: ..., field2: ... }) or body: { ... }
		if bIdx < len(tokens) && tokens[bIdx].Text == "{" {
			for bk := range extractJSObjectTopKeys(tokens, bIdx) {
				if isCleanKeyName(bk) {
					bodyKeys = append(bodyKeys, bk)
				}
			}
		} else if bIdx+4 < len(tokens) && tokens[bIdx].Text == "JSON" && tokens[bIdx+1].Text == "." &&
			tokens[bIdx+2].Text == "stringify" && tokens[bIdx+3].Text == "(" && tokens[bIdx+4].Text == "{" {
			for bk := range extractJSObjectTopKeys(tokens, bIdx+4) {
				if isCleanKeyName(bk) {
					bodyKeys = append(bodyKeys, bk)
				}
			}
		}
	}
	return props, headers, bodyKeys
}

func inspectJSAxiosArgObject(tokens []jsToken, openIdx int, isBodyObj bool) (props map[string]string, headers []string, paramKeys []string) {
	props = extractJSObjectProps(tokens, openIdx)
	topKeys := extractJSObjectTopKeys(tokens, openIdx)
	if hIdx, ok := topKeys["headers"]; ok && hIdx < len(tokens) && tokens[hIdx].Text == "{" {
		for hk := range extractJSObjectTopKeys(tokens, hIdx) {
			if isInterestingHeaderName(hk) {
				headers = append(headers, hk)
			}
		}
	}
	if pIdx, ok := topKeys["params"]; ok && pIdx < len(tokens) && tokens[pIdx].Text == "{" {
		for pk := range extractJSObjectTopKeys(tokens, pIdx) {
			if isCleanKeyName(pk) {
				paramKeys = append(paramKeys, pk)
			}
		}
	}
	if isBodyObj {
		for bk := range topKeys {
			if bk != "headers" && bk != "params" && isCleanKeyName(bk) {
				paramKeys = append(paramKeys, bk)
			}
		}
	}
	return props, headers, paramKeys
}

func inspectJSAxiosConfigObject(tokens []jsToken, openIdx int) (props map[string]string, headers []string, paramKeys []string) {
	props, headers, paramKeys = inspectJSAxiosArgObject(tokens, openIdx, false)
	topKeys := extractJSObjectTopKeys(tokens, openIdx)
	if dIdx, ok := topKeys["data"]; ok && dIdx < len(tokens) && tokens[dIdx].Text == "{" {
		for dk := range extractJSObjectTopKeys(tokens, dIdx) {
			if isCleanKeyName(dk) {
				paramKeys = append(paramKeys, dk)
			}
		}
	}
	return props, headers, paramKeys
}

func joinBaseAndPath(baseURL, subPath string) string {
	baseURL = strings.TrimSpace(baseURL)
	subPath = strings.TrimSpace(subPath)
	if baseURL == "" || strings.HasPrefix(strings.ToLower(subPath), "http://") || strings.HasPrefix(strings.ToLower(subPath), "https://") {
		return subPath
	}
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(subPath, "/")
}

func looksLikeURLOrPath(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return strings.HasPrefix(s, "/") || strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://")
}

func looksLikeAPIRouteLiteral(s string) bool {
	if !looksLikeURLOrPath(s) || len(s) < 4 || strings.HasPrefix(s, "//") {
		return false
	}
	lower := strings.ToLower(s)
	for _, marker := range []string{"/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/trpc/", "/oauth/", "/auth/", "/admin/", "/internal/", "/webhook"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isLikelyHTTPMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func isInterestingHeaderName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "x-") {
		return true
	}
	for _, needle := range []string{"auth", "token", "key", "cookie", "session", "csrf", "xsrf", "secret", "signature", "tenant", "org"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isCleanKeyName(k string) bool {
	k = strings.TrimSpace(k)
	if k == "" || len(k) > 64 || strings.HasPrefix(k, "{") {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func sortedBoolMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// js_recon Tool Wrapper

type jsReconTool struct {
	*BaseTool
	set *platformToolset
}

func newJSReconTool(set *platformToolset) *jsReconTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":     map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"code":        map[string]any{"type": "string", "description": "inline JavaScript bundle text to analyze"},
			"file_path":   map[string]any{"type": "string", "description": "local file path to a JavaScript bundle"},
			"url":         map[string]any{"type": "string", "description": "in-scope http(s) URL of a JavaScript bundle to fetch and analyze"},
			"source_map":  map[string]any{"type": "string", "description": "optional inline SourceMap v3 JSON or local .map file path"},
			"base_url":    map[string]any{"type": "string", "description": "optional target origin (e.g. https://app.example.com) used to resolve relative endpoints when seed_assets=true"},
			"seed_assets": map[string]any{"type": "boolean", "description": "when true, upsert discovered in-scope endpoints into the task's workspace assets (default false)"},
		},
		"additionalProperties": false,
	}
	return &jsReconTool{
		BaseTool: newPlatformBase(toolJSRecon,
			"Analyze JavaScript bundles and SourceMap v3 files with a zero-dependency lexical state-machine tokenizer and Base64 VLQ decoder. "+
				"Extracts Axios baseURL + REST calls, fetch, XMLHttpRequest, tRPC procedures, query/body parameter keys, auth header names, and embedded package.json versions; "+
				"blocks '..' sourcemap path traversal and optionally seeds discovered in-scope endpoints into workspace assets.",
			schema),
		set: set,
	}
}

func (t *jsReconTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID     string `json:"task_id"`
		Code       string `json:"code"`
		FilePath   string `json:"file_path"`
		URL        string `json:"url"`
		SourceMap  string `json:"source_map"`
		BaseURL    string `json:"base_url"`
		SeedAssets bool   `json:"seed_assets"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid js_recon input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid js_recon input: unexpected trailing content")
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}

	var jsSource string
	baseOrigin := strings.TrimSpace(in.BaseURL)
	switch {
	case strings.TrimSpace(in.Code) != "":
		jsSource = in.Code
	case strings.TrimSpace(in.FilePath) != "":
		raw, rerr := readBoundedLocalFile(strings.TrimSpace(in.FilePath), maxJSReconBytes)
		if rerr != nil {
			return nil, fmt.Errorf("read JS file: %w", rerr)
		}
		jsSource = string(raw)
	case strings.TrimSpace(in.URL) != "":
		raw, rerr := fetchInScopeResource(ctx, store, task, in.URL, maxJSReconBytes)
		if rerr != nil {
			return nil, rerr
		}
		jsSource = string(raw)
		if baseOrigin == "" {
			if u, uerr := url.Parse(strings.TrimSpace(in.URL)); uerr == nil && u.Host != "" {
				baseOrigin = u.Scheme + "://" + u.Host
			}
		}
	default:
		if strings.TrimSpace(in.SourceMap) == "" {
			return nil, fmt.Errorf("one of code, file_path, url, or source_map is required")
		}
	}

	analysis := analyzeJavaScriptSource(jsSource)

	var smReport *sourceMapReport
	rawMapInput := strings.TrimSpace(in.SourceMap)
	if rawMapInput == "" && strings.HasPrefix(analysis.SourceMapHint, "data:application/json") {
		if comma := strings.IndexByte(analysis.SourceMapHint, ','); comma >= 0 {
			if decoded, derr := base64.StdEncoding.DecodeString(analysis.SourceMapHint[comma+1:]); derr == nil {
				rawMapInput = string(decoded)
			}
		}
	}
	if rawMapInput != "" {
		var rawMapBytes []byte
		if strings.HasPrefix(rawMapInput, "{") {
			if len(rawMapInput) > maxJSReconBytes {
				return nil, fmt.Errorf("inline source_map exceeds %d bytes limit", maxJSReconBytes)
			}
			rawMapBytes = []byte(rawMapInput)
		} else {
			data, rerr := readBoundedLocalFile(rawMapInput, maxJSReconBytes)
			if rerr != nil {
				return nil, fmt.Errorf("read source_map %q: %w", rawMapInput, rerr)
			}
			rawMapBytes = data
		}
		rep, _, sourcesContent, serr := parseSourceMapV3(rawMapBytes)
		if serr != nil {
			return nil, serr
		}
		smReport = &rep
		// Also extract endpoints/params/deps from embedded original sourcesContent!
		for _, sc := range sourcesContent {
			if strings.TrimSpace(sc) == "" {
				continue
			}
			sub := analyzeJavaScriptSource(sc)
			mergeJSReconAnalysis(&analysis, sub)
		}
	}

	var seeded []string
	var skippedOutOfScope []string
	if in.SeedAssets {
		for _, ep := range analysis.Endpoints {
			fullURL := resolveEndpointAgainstBase(baseOrigin, ep.Path)
			if fullURL == "" {
				continue
			}
			if len(task.ScopePolicy.Include) == 0 {
				skippedOutOfScope = append(skippedOutOfScope, ep.Method+" "+fullURL)
				continue
			}
			if ok, _ := platform.EvaluateScope(task.ScopePolicy, fullURL); !ok {
				skippedOutOfScope = append(skippedOutOfScope, ep.Method+" "+platform.RedactURL(fullURL))
				continue
			}
			val := ep.Method + " " + ep.Path
			if _, uerr := store.UpsertAsset(ctx, platform.Asset{
				TaskID: task.ID,
				Type:   platform.AssetEndpoint,
				Value:  val,
				URL:    platform.RedactURL(fullURL),
				Source: "js_recon",
				Tags:   []string{"js_recon", "method:" + ep.Method, "kind:" + ep.Kind},
			}); uerr == nil {
				seeded = append(seeded, val)
			}
		}
	}

	out := map[string]any{
		"task_id":                task.ID,
		"endpoints":              analysis.Endpoints,
		"trpc_procedures":        analysis.TRPCProcedures,
		"parameter_keys":         analysis.ParameterKeys,
		"auth_headers":           analysis.AuthHeaders,
		"dependencies":           analysis.Dependencies,
		"source_map_url_hint":    analysis.SourceMapHint,
		"source_map":             smReport,
		"seeded_assets":          seeded,
		"out_of_scope_endpoints": skippedOutOfScope,
	}
	return jsonToolResult(toolCtx, out)
}

func mergeJSReconAnalysis(dst *jsReconAnalysis, src jsReconAnalysis) {
	seenEP := map[string]bool{}
	for _, ep := range dst.Endpoints {
		seenEP[ep.Method+" "+ep.Path] = true
	}
	for _, ep := range src.Endpoints {
		k := ep.Method + " " + ep.Path
		if !seenEP[k] {
			seenEP[k] = true
			dst.Endpoints = append(dst.Endpoints, ep)
		}
	}
	dst.TRPCProcedures = mergeUniqueSortedStrings(dst.TRPCProcedures, src.TRPCProcedures)
	dst.ParameterKeys = mergeUniqueSortedStrings(dst.ParameterKeys, src.ParameterKeys)
	dst.AuthHeaders = mergeUniqueSortedStrings(dst.AuthHeaders, src.AuthHeaders)
	if len(src.Dependencies) > 0 {
		if dst.Dependencies == nil {
			dst.Dependencies = map[string]string{}
		}
		for k, v := range src.Dependencies {
			if _, exists := dst.Dependencies[k]; !exists {
				dst.Dependencies[k] = v
			}
		}
	}
}

func mergeUniqueSortedStrings(a, b []string) []string {
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		set[s] = true
	}
	return sortedBoolMapKeys(set)
}

func resolveEndpointAgainstBase(baseOrigin, epPath string) string {
	epPath = strings.TrimSpace(epPath)
	if strings.HasPrefix(strings.ToLower(epPath), "http://") || strings.HasPrefix(strings.ToLower(epPath), "https://") {
		return epPath
	}
	if baseOrigin == "" || !strings.HasPrefix(epPath, "/") {
		return ""
	}
	return strings.TrimRight(baseOrigin, "/") + epPath
}

func fetchInScopeResource(ctx context.Context, store *platform.Store, task platform.Task, rawURL string, maxBytes int) ([]byte, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("url must be an absolute http(s) URL")
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope; refusing to fetch URL", task.ID)
	}
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
		return nil, fmt.Errorf("URL %q is outside the authorized scope (%s)", platform.RedactURL(rawURL), reason)
	}
	if err := enforceTargetGate(ctx, store, task.ID, rawURL); err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if conn, used, derr := dialScopedIfActive(dialCtx, rawURL, addr); used {
				return conn, derr
			}
			if conn, used, derr := dialPinnedEgressIfActive(dialCtx, rawURL, addr); used {
				return conn, derr
			}
			host, port, serr := net.SplitHostPort(addr)
			if serr != nil {
				host, port = addr, "80"
				if parsed.Scheme == "https" {
					port = "443"
				}
			}
			return dialDirectWithIPScopeGuard(dialCtx, task.ScopePolicy, host, port, 15*time.Second)
		},
	}
	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, next.URL.String()); !ok {
				return fmt.Errorf("redirect target %q is outside the authorized scope (%s)", next.URL.Host, reason)
			}
			return enforceTargetGate(ctx, store, task.ID, next.URL.String())
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PwnTerm-Recon/1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch %s returned HTTP %d", platform.RedactURL(rawURL), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("fetched resource exceeds %d bytes limit", maxBytes)
	}
	return data, nil
}

// =============================================================================
// Tool 5: openapi_diff (Traffic vs OpenAPI 3.x / Swagger 2.0 Conformance Auditor)
// =============================================================================

var standardTransportHeaders = map[string]bool{
	"host": true, "user-agent": true, "accept": true, "accept-encoding": true,
	"accept-language": true, "content-length": true, "content-type": true,
	"connection": true, "cache-control": true, "pragma": true, "origin": true,
	"referer": true, "referrer": true, "cookie": true, "authorization": true,
	"sec-fetch-dest": true, "sec-fetch-mode": true, "sec-fetch-site": true,
	"sec-ch-ua": true, "sec-ch-ua-mobile": true, "sec-ch-ua-platform": true,
}

type openAPIDiffTool struct {
	*BaseTool
	set *platformToolset
}

func newOpenAPIDiffTool(set *platformToolset) *openAPIDiffTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":   map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"spec":      map[string]any{"type": "string", "description": "inline OpenAPI 3.x / Swagger 2.0 JSON specification"},
			"spec_path": map[string]any{"type": "string", "description": "local file path to an OpenAPI/Swagger JSON specification"},
			"spec_url":  map[string]any{"type": "string", "description": "in-scope http(s) URL to an OpenAPI/Swagger JSON specification"},
			"host":      map[string]any{"type": "string", "description": "optional host filter narrowing which recorded traffic rows are compared"},
		},
		"additionalProperties": false,
	}
	return &openAPIDiffTool{
		BaseTool: newReadOnlyPlatformBase(toolOpenAPIDiff,
			"Compare recorded task HTTP traffic against an OpenAPI 3.x / Swagger 2.0 specification (resolving internal #/... $refs with cycle detection and refusing external URL $refs). "+
				"Reports undocumented_exchange, undocumented_parameter, authentication_difference, undocumented_response_status, and missing_declared_operations with difference_is_not_vulnerability=true.",
			schema),
		set: set,
	}
}

type openAPIDeclaredOp struct {
	Method          string
	FullTemplate    string
	Segments        []string
	QueryParams     map[string]bool
	HeaderParams    map[string]bool
	BodyProps       map[string]bool
	HasBodySchema   bool
	StatusCodes     map[string]bool // "200", "404", "2XX", "default"
	RequiresAuth    bool
	AllowsAnonymous bool
}

func (t *openAPIDiffTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID   string `json:"task_id"`
		Spec     string `json:"spec"`
		SpecPath string `json:"spec_path"`
		SpecURL  string `json:"spec_url"`
		Host     string `json:"host"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid openapi_diff input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid openapi_diff input: unexpected trailing content")
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}

	var specBytes []byte
	switch {
	case strings.TrimSpace(in.Spec) != "":
		if len(in.Spec) > maxOpenAPISpecBytes {
			return nil, fmt.Errorf("inline spec exceeds %d bytes limit", maxOpenAPISpecBytes)
		}
		specBytes = []byte(in.Spec)
	case strings.TrimSpace(in.SpecPath) != "":
		data, rerr := readBoundedLocalFile(strings.TrimSpace(in.SpecPath), maxOpenAPISpecBytes)
		if rerr != nil {
			return nil, fmt.Errorf("read spec_path: %w", rerr)
		}
		specBytes = data
	case strings.TrimSpace(in.SpecURL) != "":
		data, rerr := fetchInScopeResource(ctx, store, task, in.SpecURL, maxOpenAPISpecBytes)
		if rerr != nil {
			return nil, rerr
		}
		specBytes = data
	default:
		return nil, fmt.Errorf("one of spec, spec_path, or spec_url is required")
	}

	ops, err := parseOpenAPISpecWithInternalRefs(specBytes)
	if err != nil {
		return nil, err
	}

	trafficRows, err := store.ListTrafficAll(ctx, task.ID, 10000)
	if err != nil {
		return nil, err
	}
	filterHost := strings.ToLower(strings.TrimSpace(in.Host))

	var undocumentedExchanges []map[string]any
	var undocumentedParams []map[string]any
	var authDifferences []map[string]any
	var undocumentedStatuses []map[string]any
	seenOps := map[string]bool{}

	for _, tr := range trafficRows {
		if filterHost != "" && !strings.EqualFold(strings.TrimSpace(tr.Host), filterHost) {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(tr.Method))
		reqPath, rawQuery := extractPathAndQueryFromTraffic(tr)

		matched := matchOpenAPIOperation(ops, method, reqPath)
		if matched == nil {
			undocumentedExchanges = append(undocumentedExchanges, map[string]any{
				"traffic_id":  tr.ID,
				"method":      method,
				"path":        reqPath,
				"status_code": tr.StatusCode,
			})
			continue
		}
		opKey := matched.Method + " " + matched.FullTemplate
		seenOps[opKey] = true

		// 1) Undocumented query/header/body parameters
		var extraParams []string
		if rawQuery != "" {
			if qMap, qerr := url.ParseQuery(rawQuery); qerr == nil {
				for qk := range qMap {
					if !matched.QueryParams[qk] {
						extraParams = append(extraParams, "query:"+qk)
					}
				}
			}
		}
		hdrMap := headerTextToMap(tr.RequestHeaders)
		for hk := range hdrMap {
			lowerH := strings.ToLower(strings.TrimSpace(hk))
			if lowerH == "" || standardTransportHeaders[lowerH] {
				continue
			}
			if !matched.HeaderParams[lowerH] {
				extraParams = append(extraParams, "header:"+hk)
			}
		}
		if matched.HasBodySchema && !tr.IsBinary && strings.HasPrefix(strings.TrimSpace(tr.RequestBody), "{") {
			var bodyObj map[string]any
			if jerr := json.Unmarshal([]byte(tr.RequestBody), &bodyObj); jerr == nil {
				for bk := range bodyObj {
					if !matched.BodyProps[bk] {
						extraParams = append(extraParams, "body:"+bk)
					}
				}
			}
		}
		if len(extraParams) > 0 {
			sort.Strings(extraParams)
			undocumentedParams = append(undocumentedParams, map[string]any{
				"traffic_id": tr.ID,
				"operation":  opKey,
				"parameters": extraParams,
			})
		}

		// 2) Authentication differences
		isUnauthExchange := strings.EqualFold(tr.IdentityRole, "unauth") ||
			(strings.TrimSpace(tr.IdentityRole) == "" && !trafficHasAuthHeader(hdrMap))
		if matched.RequiresAuth && !matched.AllowsAnonymous && isUnauthExchange && tr.StatusCode >= 200 && tr.StatusCode < 300 {
			authDifferences = append(authDifferences, map[string]any{
				"traffic_id":  tr.ID,
				"operation":   opKey,
				"status_code": tr.StatusCode,
				"detail":      "operation declares required security scheme, but unauthenticated exchange received 2xx",
			})
		} else if !matched.RequiresAuth && isUnauthExchange && (tr.StatusCode == 401 || tr.StatusCode == 403) {
			authDifferences = append(authDifferences, map[string]any{
				"traffic_id":  tr.ID,
				"operation":   opKey,
				"status_code": tr.StatusCode,
				"detail":      "operation declares no authentication requirement, but unauthenticated exchange received 401/403",
			})
		}

		// 3) Undocumented response status
		if tr.StatusCode > 0 && !statusDeclaredInSpec(matched.StatusCodes, tr.StatusCode) {
			undocumentedStatuses = append(undocumentedStatuses, map[string]any{
				"traffic_id":  tr.ID,
				"operation":   opKey,
				"status_code": tr.StatusCode,
			})
		}
	}

	var missingOps []string
	for _, op := range ops {
		opKey := op.Method + " " + op.FullTemplate
		if !seenOps[opKey] {
			missingOps = append(missingOps, opKey)
		}
	}
	sort.Strings(missingOps)

	out := map[string]any{
		"task_id":                         task.ID,
		"difference_is_not_vulnerability": true,
		"note":                            "Specification drift indicates undocumented behavior or unexercised surface; verify any suspected security flaw deterministically before reporting a confirmed finding.",
		"declared_operations_count":       len(ops),
		"compared_traffic_count":          len(trafficRows),
		"undocumented_exchange":           nonNilMapSlice(undocumentedExchanges),
		"undocumented_parameter":          nonNilMapSlice(undocumentedParams),
		"authentication_difference":       nonNilMapSlice(authDifferences),
		"undocumented_response_status":    nonNilMapSlice(undocumentedStatuses),
		"missing_declared_operations":     nonNilStringSlice(missingOps),
	}
	return jsonToolResult(toolCtx, out)
}

func nonNilMapSlice(s []map[string]any) []map[string]any {
	if s == nil {
		return []map[string]any{}
	}
	return s
}

func nonNilStringSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func extractPathAndQueryFromTraffic(tr platform.Traffic) (string, string) {
	if u, err := url.Parse(tr.URL); err == nil && (u.Path != "" || u.RawQuery != "") {
		p := u.Path
		if p == "" {
			p = "/"
		}
		return p, u.RawQuery
	}
	p := strings.TrimSpace(tr.Path)
	if p == "" {
		return "/", ""
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		return p[:q], p[q+1:]
	}
	return p, ""
}

func trafficHasAuthHeader(hdrs map[string]string) bool {
	for k := range hdrs {
		if isUnauthCredentialHeader(k) {
			return true
		}
	}
	return false
}

func statusDeclaredInSpec(declared map[string]bool, code int) bool {
	exact := strconv.Itoa(code)
	if declared[exact] {
		return true
	}
	wildcard := fmt.Sprintf("%dXX", code/100)
	if declared[wildcard] || declared[strings.ToLower(wildcard)] {
		return true
	}
	return false
}

func matchOpenAPIOperation(ops []*openAPIDeclaredOp, method, reqPath string) *openAPIDeclaredOp {
	reqSegs := splitCleanPathSegments(reqPath)
	var best *openAPIDeclaredOp
	bestStaticScore := -1

	for _, op := range ops {
		if op.Method != method || len(op.Segments) != len(reqSegs) {
			continue
		}
		matched := true
		staticCount := 0
		for i, seg := range op.Segments {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				if reqSegs[i] == "" {
					matched = false
					break
				}
				continue
			}
			if seg != reqSegs[i] {
				matched = false
				break
			}
			staticCount++
		}
		if matched && staticCount > bestStaticScore {
			best = op
			bestStaticScore = staticCount
		}
	}
	return best
}

func splitCleanPathSegments(p string) []string {
	trimmed := strings.Trim(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// ---------------------------------------------------------------------------
// OpenAPI Parser with Cycle-Safe Internal #/... $ref Resolution (External Refused)

func parseOpenAPISpecWithInternalRefs(raw []byte) ([]*openAPIDeclaredOp, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\xef\xbb\xbf")))
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, fmt.Errorf("invalid OpenAPI JSON: %w", err)
	}
	if _, hasOA := root["openapi"]; !hasOA {
		if _, hasSw := root["swagger"]; !hasSw {
			return nil, fmt.Errorf("JSON document is missing 'openapi' or 'swagger' version field")
		}
	}
	// Pre-scan the entire specification tree to refuse external URL/file $refs before evaluation!
	if err := rejectExternalRefs(root); err != nil {
		return nil, err
	}

	basePath := extractSpecBasePath(root)
	globalReqAuth, globalAllowAnon, hasGlobalSec := parseSecurityRequirementNode(root["security"])

	pathsNode, ok := resolveNode(root, root["paths"], map[string]bool{}).(map[string]any)
	if !ok || len(pathsNode) == 0 {
		return nil, fmt.Errorf("OpenAPI specification has no paths object")
	}

	pathKeys := make([]string, 0, len(pathsNode))
	for k := range pathsNode {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)

	var ops []*openAPIDeclaredOp
	for _, rawPathKey := range pathKeys {
		pathItem, ok := resolveNode(root, pathsNode[rawPathKey], map[string]bool{}).(map[string]any)
		if !ok {
			continue
		}
		pathParams := collectSpecParameters(root, pathItem["parameters"])

		for _, mLower := range openAPIMethodOrder {
			opVal, exists := pathItem[mLower]
			if !exists {
				continue
			}
			opObj, ok := resolveNode(root, opVal, map[string]bool{}).(map[string]any)
			if !ok {
				continue
			}
			fullTemplate := basePath + "/" + strings.TrimLeft(rawPathKey, "/")
			if fullTemplate != "/" {
				fullTemplate = strings.TrimRight(fullTemplate, "/")
			}

			decl := &openAPIDeclaredOp{
				Method:       strings.ToUpper(mLower),
				FullTemplate: fullTemplate,
				Segments:     splitCleanPathSegments(fullTemplate),
				QueryParams:  map[string]bool{},
				HeaderParams: map[string]bool{},
				BodyProps:    map[string]bool{},
				StatusCodes:  map[string]bool{},
			}

			for k := range pathParams.query {
				decl.QueryParams[k] = true
			}
			for k := range pathParams.header {
				decl.HeaderParams[k] = true
			}
			for k := range pathParams.bodyProps {
				decl.BodyProps[k] = true
			}
			if pathParams.hasBody {
				decl.HasBodySchema = true
			}

			opParams := collectSpecParameters(root, opObj["parameters"])
			for k := range opParams.query {
				decl.QueryParams[k] = true
			}
			for k := range opParams.header {
				decl.HeaderParams[k] = true
			}
			for k := range opParams.bodyProps {
				decl.BodyProps[k] = true
			}
			if opParams.hasBody {
				decl.HasBodySchema = true
			}

			// OpenAPI 3.x requestBody
			if rb, ok := resolveNode(root, opObj["requestBody"], map[string]bool{}).(map[string]any); ok {
				if content, ok := rb["content"].(map[string]any); ok {
					for ct, mediaRaw := range content {
						if !strings.Contains(strings.ToLower(ct), "json") {
							continue
						}
						if mediaObj, ok := resolveNode(root, mediaRaw, map[string]bool{}).(map[string]any); ok {
							props, hasObj := collectObjectSchemaProperties(root, mediaObj["schema"], map[string]bool{})
							if hasObj {
								decl.HasBodySchema = true
								for pk := range props {
									decl.BodyProps[pk] = true
								}
							}
						}
					}
				}
			}

			// Security inheritance (operation overrides root security when present).
			if rawSec, hasOpSec := opObj["security"]; hasOpSec {
				reqAuth, allowAnon, _ := parseSecurityRequirementNode(rawSec)
				decl.RequiresAuth = reqAuth
				decl.AllowsAnonymous = allowAnon
			} else if hasGlobalSec {
				decl.RequiresAuth = globalReqAuth
				decl.AllowsAnonymous = globalAllowAnon
			}

			// Declared response status codes
			if resps, ok := resolveNode(root, opObj["responses"], map[string]bool{}).(map[string]any); ok {
				for statusKey := range resps {
					decl.StatusCodes[strings.TrimSpace(statusKey)] = true
				}
			}

			ops = append(ops, decl)
		}
	}
	return ops, nil
}

func rejectExternalRefs(node any) error {
	switch v := node.(type) {
	case map[string]any:
		if refRaw, ok := v["$ref"]; ok {
			if refStr, isStr := refRaw.(string); isStr {
				trimmed := strings.TrimSpace(refStr)
				if !strings.HasPrefix(trimmed, "#/") && trimmed != "#" {
					return fmt.Errorf("external $ref %q is refused (only internal #/... JSON Pointer references are permitted)", trimmed)
				}
			}
		}
		for _, child := range v {
			if err := rejectExternalRefs(child); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rejectExternalRefs(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveNode dereferences internal #/... JSON Pointers with active-stack cycle detection.
func resolveNode(root map[string]any, node any, visiting map[string]bool) any {
	m, ok := node.(map[string]any)
	if !ok {
		return node
	}
	refStr, hasRef := m["$ref"].(string)
	if !hasRef {
		return m
	}
	refStr = strings.TrimSpace(refStr)
	if !strings.HasPrefix(refStr, "#/") {
		return m
	}
	if visiting[refStr] {
		// Break cyclic $ref cleanly without infinite recursion.
		return map[string]any{}
	}
	target, ok := lookupJSONPointer(root, refStr)
	if !ok {
		return map[string]any{}
	}
	nextVisit := make(map[string]bool, len(visiting)+1)
	for k, v := range visiting {
		nextVisit[k] = v
	}
	nextVisit[refStr] = true
	return resolveNode(root, target, nextVisit)
}

func lookupJSONPointer(root map[string]any, ptr string) (any, bool) {
	if ptr == "#" {
		return root, true
	}
	if !strings.HasPrefix(ptr, "#/") {
		return nil, false
	}
	var cur any = root
	for _, rawSeg := range strings.Split(ptr[2:], "/") {
		seg := strings.ReplaceAll(strings.ReplaceAll(rawSeg, "~1", "/"), "~0", "~")
		switch typed := cur.(type) {
		case map[string]any:
			val, exists := typed[seg]
			if !exists {
				return nil, false
			}
			cur = val
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(typed) {
				return nil, false
			}
			cur = typed[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

type collectedSpecParams struct {
	query     map[string]bool
	header    map[string]bool
	bodyProps map[string]bool
	hasBody   bool
}

func collectSpecParameters(root map[string]any, rawParams any) collectedSpecParams {
	res := collectedSpecParams{
		query:     map[string]bool{},
		header:    map[string]bool{},
		bodyProps: map[string]bool{},
	}
	arr, ok := rawParams.([]any)
	if !ok {
		return res
	}
	for _, item := range arr {
		pObj, ok := resolveNode(root, item, map[string]bool{}).(map[string]any)
		if !ok {
			continue
		}
		loc, _ := pObj["in"].(string)
		name, _ := pObj["name"].(string)
		switch strings.ToLower(strings.TrimSpace(loc)) {
		case "query":
			if name != "" {
				res.query[name] = true
			}
		case "header":
			if name != "" {
				res.header[strings.ToLower(strings.TrimSpace(name))] = true
			}
		case "body":
			// Swagger 2.0 body parameter
			props, hasObj := collectObjectSchemaProperties(root, pObj["schema"], map[string]bool{})
			if hasObj {
				res.hasBody = true
				for pk := range props {
					res.bodyProps[pk] = true
				}
			}
		}
	}
	return res
}

func collectObjectSchemaProperties(root map[string]any, schemaNode any, visiting map[string]bool) (map[string]bool, bool) {
	props := map[string]bool{}
	sObj, ok := schemaNode.(map[string]any)
	if !ok {
		return props, false
	}
	if refStr, hasRef := sObj["$ref"].(string); hasRef {
		refStr = strings.TrimSpace(refStr)
		if visiting[refStr] {
			return props, false
		}
		target, exists := lookupJSONPointer(root, refStr)
		if !exists {
			return props, false
		}
		next := make(map[string]bool, len(visiting)+1)
		for k, v := range visiting {
			next[k] = v
		}
		next[refStr] = true
		return collectObjectSchemaProperties(root, target, next)
	}

	hasObject := false
	if typ, _ := sObj["type"].(string); typ == "object" {
		hasObject = true
	}
	if pMap, ok := sObj["properties"].(map[string]any); ok {
		hasObject = true
		for k := range pMap {
			props[k] = true
		}
	}
	for _, combKey := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := sObj[combKey].([]any); ok {
			for _, sub := range arr {
				subProps, subHas := collectObjectSchemaProperties(root, sub, visiting)
				if subHas {
					hasObject = true
				}
				for k := range subProps {
					props[k] = true
				}
			}
		}
	}
	return props, hasObject
}

func parseSecurityRequirementNode(raw any) (requiresAuth bool, allowsAnon bool, present bool) {
	if raw == nil {
		return false, false, false
	}
	arr, ok := raw.([]any)
	if !ok {
		return false, false, false
	}
	if len(arr) == 0 {
		// security: [] explicitly declares no auth required.
		return false, true, true
	}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if len(m) == 0 {
			// "{}" inside security array allows optional anonymous access alongside auth schemes.
			allowsAnon = true
			continue
		}
		requiresAuth = true
	}
	return requiresAuth, allowsAnon, true
}

func extractSpecBasePath(root map[string]any) string {
	if bp, ok := root["basePath"].(string); ok {
		return normalizeOpenAPIBasePath(bp)
	}
	if servers, ok := root["servers"].([]any); ok && len(servers) > 0 {
		if first, ok := servers[0].(map[string]any); ok {
			if rawURL, ok := first["url"].(string); ok {
				rawURL = strings.TrimSpace(rawURL)
				if strings.HasPrefix(rawURL, "/") {
					return normalizeOpenAPIBasePath(rawURL)
				}
				if u, err := url.Parse(rawURL); err == nil {
					return normalizeOpenAPIBasePath(u.Path)
				}
			}
		}
	}
	return ""
}
