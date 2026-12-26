package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolCodeRouteRecon = "code_route_recon"

	codeReconMaxFiles     = 800
	codeReconMaxFileBytes = 512 * 1024
)

type codeRouteReconTool struct {
	*BaseTool
	set *platformToolset
}

func newCodeRouteReconTool(set *platformToolset) *codeRouteReconTool {
	return &codeRouteReconTool{
		BaseTool: newPlatformBase(
			toolCodeRouteRecon,
			"Statically extract HTTP API routes, file:line source_loc anchors, and authentication-middleware presence from white-box or unpacked source trees (Go Gin/Echo/Chi/net-http, Python FastAPI/Flask, JS/TS Express/Next.js, Java Spring, PHP Laravel). "+
				"Optionally seeds endpoint assets into the endpoint×role coverage matrix and proposes SAST->DAST hypotheses for routes lacking explicit auth guards.",
			codeRouteReconSchema(),
		),
		set: set,
	}
}

func codeRouteReconSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{"type": "string", "description": "Optional task id (defaults to active task)"},
			"root_dir": map[string]any{
				"type":        "string",
				"description": "Local source directory or single file path to scan.",
			},
			"base_url": map[string]any{
				"type":        "string",
				"description": "Optional live target base URL (e.g. https://app.example.com) used when seeding endpoint assets and SAST->DAST hypotheses.",
			},
			"seed_assets": map[string]any{
				"type":        "boolean",
				"description": "When true (default true), upsert discovered routes as endpoint assets for endpoint×role coverage tracking.",
			},
			"propose_unprotected_hypotheses": map[string]any{
				"type":        "boolean",
				"description": "When true, automatically create web hypotheses with source_loc anchors for state-changing or sensitive routes without visible auth middleware.",
			},
			"max_routes": map[string]any{
				"type":        "integer",
				"description": "Maximum extracted routes returned in output JSON (default 150, max 500).",
			},
		},
		"required": []string{"root_dir"},
	}
}

// ExtractedCodeRoute represents one statically discovered framework route.
type ExtractedCodeRoute struct {
	Framework      string   `json:"framework"`
	Method         string   `json:"method"`
	PathTemplate   string   `json:"path_template"`
	SourceLoc      string   `json:"source_loc"`
	AuthGuarded    bool     `json:"auth_guarded"`
	AuthIndicators []string `json:"auth_indicators,omitempty"`
}

var (
	// Go Gin / Echo / Chi / Fiber: r.GET("/api/users/:id", authMiddleware, handler)
	reGoRouter = regexp.MustCompile(`\.\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any|Get|Post|Put|Patch|Delete|HandleFunc)\s*\(\s*["'\x60]([^"'\x60]+)["'\x60]([^)]*)\)`)
	reGoGroup  = regexp.MustCompile(`(\w+)\s*:?=\s*\w+\.\s*(?:Group|Route)\s*\(\s*["'\x60]([^"'\x60]+)["'\x60]([^)]*)\)`)

	// Python FastAPI / Flask: @app.get("/users/{id}") or @bp.route("/admin", methods=["GET", "POST"])
	rePyFastAPI  = regexp.MustCompile(`@\s*[\w.]+\.(get|post|put|patch|delete|options|head)\s*\(\s*["']([^"']+)["']([^)]*)\)`)
	rePyFlask    = regexp.MustCompile(`@\s*[\w.]+\.route\s*\(\s*["']([^"']+)["']([^)]*)\)`)
	rePyMethods  = regexp.MustCompile(`methods\s*=\s*\[([^\]]+)\]`)
	rePyAPIPrefx = regexp.MustCompile(`APIRouter\s*\([^)]*prefix\s*=\s*["']([^"']+)["']`)
	rePyBPPrefx  = regexp.MustCompile(`Blueprint\s*\([^)]*url_prefix\s*=\s*["']([^"']+)["']`)

	// JS / TS Express / Fastify / Hono: router.post('/api/v1/orders/:id', requireAuth, ...)
	reJSRouter = regexp.MustCompile(`\b(?:app|router|server|api|v1|v2)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*["'\x60]([^"'\x60]+)["'\x60]([^)]*)\)`)

	// Java Spring: @RequestMapping("/api"), @GetMapping("/users/{id}"), @PostMapping(value = "/pay")
	reSpringClass  = regexp.MustCompile(`@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["']`)
	reSpringMethod = regexp.MustCompile(`@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["'][^)]*\))?`)
	reSpringVerb   = regexp.MustCompile(`RequestMethod\.(GET|POST|PUT|PATCH|DELETE)`)

	// PHP Laravel: Route::post('/orders/{id}/refund', ...)
	reLaravelRoute = regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\s*\(\s*["']([^"']+)["']([^)]*)\)`)

	reColonParam = regexp.MustCompile(`:([A-Za-z_][A-Za-z0-9_]*)`)
	reFlaskParam = regexp.MustCompile(`<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>`)

	authKeywordRE = regexp.MustCompile(`(?i)\b(auth|jwt|login_required|require_auth|require_role|require_admin|is_authenticated|permission|preauthorize|secured|rolesallowed|depends\s*\(\s*[\w.]*(?:user|auth|token|admin)|middleware\s*\(\s*['"]auth|guard|bearer|csrf|rbac|acl|session_required)\b`)
)

func (t *codeRouteReconTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID                       string `json:"task_id"`
		RootDir                      string `json:"root_dir"`
		BaseURL                      string `json:"base_url"`
		SeedAssets                   *bool  `json:"seed_assets"`
		ProposeUnprotectedHypotheses bool   `json:"propose_unprotected_hypotheses"`
		MaxRoutes                    int    `json:"max_routes"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid code_route_recon input: %w", err)
	}
	root := strings.TrimSpace(in.RootDir)
	if root == "" {
		return nil, fmt.Errorf("root_dir is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("stat root_dir %q: %w", absRoot, err)
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()

	seedAssets := true
	if in.SeedAssets != nil {
		seedAssets = *in.SeedAssets
	}
	maxRoutes := in.MaxRoutes
	if maxRoutes <= 0 {
		maxRoutes = 150
	}
	if maxRoutes > 500 {
		maxRoutes = 500
	}

	routes, scannedFiles, err := ExtractRoutesFromSourcePath(absRoot, info)
	if err != nil {
		return nil, err
	}

	baseOrigin := ""
	if strings.TrimSpace(in.BaseURL) != "" {
		if u, uerr := url.Parse(strings.TrimSpace(in.BaseURL)); uerr == nil && u.Host != "" {
			baseOrigin = u.Scheme + "://" + u.Host
		}
	}

	seededAssets := 0
	proposedHyps := 0
	unprotectedCount := 0
	for _, rt := range routes {
		if !rt.AuthGuarded {
			unprotectedCount++
		}
		if seedAssets {
			tags := []string{"code_route", "framework:" + rt.Framework, "method:" + rt.Method, "source_loc:" + rt.SourceLoc}
			if rt.AuthGuarded {
				tags = append(tags, "security:guarded")
			} else {
				tags = append(tags, "security:none")
			}
			epURL, rootDomain, proto := openAPIURLMetadata(baseOrigin, rt.PathTemplate)
			if _, uerr := store.UpsertAsset(ctx, platform.Asset{
				TaskID:     taskID,
				Type:       platform.AssetEndpoint,
				Value:      rt.Method + " " + rt.PathTemplate,
				RootDomain: rootDomain,
				Protocol:   proto,
				URL:        epURL,
				Title:      fmt.Sprintf("[%s] %s %s (%s)", rt.Framework, rt.Method, rt.PathTemplate, rt.SourceLoc),
				Service:    rt.Framework,
				Tags:       tags,
				Source:     "code_route_recon",
			}); uerr == nil {
				seededAssets++
			}
		}
		if in.ProposeUnprotectedHypotheses && !rt.AuthGuarded && proposedHyps < 20 && shouldFlagUnprotectedRoute(rt) {
			targetVal := rt.Method + " " + rt.PathTemplate
			if baseOrigin != "" {
				targetVal = baseOrigin + rt.PathTemplate
			}
			if _, herr := store.CreateHypothesis(ctx, platform.Hypothesis{
				TaskID:      taskID,
				Domain:      "web",
				Title:       fmt.Sprintf("Verify missing auth guard on %s %s", rt.Method, rt.PathTemplate),
				TargetValue: targetVal,
				SourceLoc:   rt.SourceLoc,
				Priority:    75,
				RiskLevel:   "L1",
				Status:      platform.HypothesisPending,
				Rationale:   fmt.Sprintf("Static route analysis (%s at %s) found no explicit auth middleware/decorator on %s %s.", rt.Framework, rt.SourceLoc, rt.Method, rt.PathTemplate),
			}); herr == nil {
				proposedHyps++
			}
		}
	}

	shown := routes
	truncated := false
	if len(shown) > maxRoutes {
		shown = shown[:maxRoutes]
		truncated = true
	}

	return jsonToolResult(toolCtx, map[string]any{
		"root_dir":               absRoot,
		"scanned_files":          scannedFiles,
		"total_routes":           len(routes),
		"unprotected_routes":     unprotectedCount,
		"seeded_endpoint_assets": seededAssets,
		"proposed_hypotheses":    proposedHyps,
		"truncated":              truncated,
		"routes":                 shown,
	})
}

func shouldFlagUnprotectedRoute(rt ExtractedCodeRoute) bool {
	p := strings.ToLower(rt.PathTemplate)
	for _, pub := range []string{"/login", "/signin", "/signup", "/register", "/health", "/ping", "/ready", "/live", "/public/", "/static/", "/favicon"} {
		if strings.Contains(p, pub) {
			return false
		}
	}
	if rt.Method == "POST" || rt.Method == "PUT" || rt.Method == "PATCH" || rt.Method == "DELETE" {
		return true
	}
	for _, sens := range []string{"admin", "internal", "debug", "export", "backup", "config", "secret", "user", "account", "tenant", "order", "invoice", "token", "key"} {
		if strings.Contains(p, sens) {
			return true
		}
	}
	return false
}

// ExtractRoutesFromSourcePath walks a directory or single file and extracts
// canonicalized framework routes with relative file:line source_loc anchors.
func ExtractRoutesFromSourcePath(absRoot string, info os.FileInfo) ([]ExtractedCodeRoute, int, error) {
	baseDir := absRoot
	if !info.IsDir() {
		baseDir = filepath.Dir(absRoot)
	}

	var files []string
	if !info.IsDir() {
		files = append(files, absRoot)
	} else {
		_ = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "venv" || name == "dist" || name == "build" || name == "target" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			if len(files) >= codeReconMaxFiles {
				return fs.SkipAll
			}
			if isSupportedSourceExt(p) {
				files = append(files, p)
			}
			return nil
		})
	}

	seen := map[string]bool{}
	var out []ExtractedCodeRoute
	scanned := 0

	addRoute := func(rt ExtractedCodeRoute) {
		rt.Method = strings.ToUpper(strings.TrimSpace(rt.Method))
		rt.PathTemplate = canonicalRoutePathTemplate(rt.PathTemplate)
		if rt.Method == "" || rt.PathTemplate == "" {
			return
		}
		key := rt.Method + " " + rt.PathTemplate + " @" + rt.SourceLoc
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, rt)
	}

	for _, fpath := range files {
		fi, serr := os.Stat(fpath)
		if serr != nil || !fi.Mode().IsRegular() || fi.Size() > codeReconMaxFileBytes {
			continue
		}
		data, rerr := os.ReadFile(fpath)
		if rerr != nil {
			continue
		}
		scanned++
		rel, relErr := filepath.Rel(baseDir, fpath)
		if relErr != nil || rel == "." {
			rel = filepath.Base(fpath)
		}
		rel = filepath.ToSlash(rel)

		// Next.js App Router / Pages API file-convention route detection.
		if nextMethod, nextPath, ok := detectNextJSFileRoute(rel, string(data)); ok {
			guarded, inds := detectAuthIndicators(string(data))
			for _, m := range nextMethod {
				addRoute(ExtractedCodeRoute{
					Framework:      "nextjs",
					Method:         m,
					PathTemplate:   nextPath,
					SourceLoc:      fmt.Sprintf("%s:1", rel),
					AuthGuarded:    guarded,
					AuthIndicators: inds,
				})
			}
		}

		extractRegexRoutesFromFile(rel, string(data), addRoute)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].PathTemplate != out[j].PathTemplate {
			return out[i].PathTemplate < out[j].PathTemplate
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].SourceLoc < out[j].SourceLoc
	})
	return out, scanned, nil
}

func isSupportedSourceExt(p string) bool {
	lower := strings.ToLower(p)
	if strings.HasSuffix(lower, "_test.go") || strings.HasSuffix(lower, ".test.ts") || strings.HasSuffix(lower, ".test.js") || strings.HasSuffix(lower, ".spec.ts") || strings.HasSuffix(lower, ".d.ts") {
		return false
	}
	switch strings.ToLower(filepath.Ext(lower)) {
	case ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".java", ".kt", ".php":
		return true
	}
	return false
}

func detectNextJSFileRoute(relSlash string, content string) ([]string, string, bool) {
	// App Router: app/api/users/[id]/route.ts or src/app/api/users/[id]/route.ts
	for _, marker := range []string{"src/app/", "app/"} {
		if idx := strings.Index(relSlash, marker); idx == 0 || (idx > 0 && relSlash[idx-1] == '/') {
			sub := relSlash[idx+len(marker):]
			base := filepath.Base(sub)
			if strings.HasPrefix(base, "route.") {
				dir := strings.TrimSuffix(filepath.ToSlash(filepath.Dir(sub)), ".")
				apiPath := "/" + convertNextDynamicSegments(dir)
				var methods []string
				for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
					if strings.Contains(content, "function "+m) || strings.Contains(content, "const "+m) {
						methods = append(methods, m)
					}
				}
				if len(methods) == 0 {
					methods = []string{"GET"}
				}
				return methods, apiPath, true
			}
		}
	}
	// Pages Router: pages/api/orders/[id].ts
	for _, marker := range []string{"src/pages/api/", "pages/api/"} {
		if idx := strings.Index(relSlash, marker); idx == 0 || (idx > 0 && relSlash[idx-1] == '/') {
			sub := relSlash[idx+len(marker)-4:] // keep "api/..."
			ext := filepath.Ext(sub)
			withoutExt := strings.TrimSuffix(sub, ext)
			withoutExt = strings.TrimSuffix(withoutExt, "/index")
			return []string{"GET", "POST"}, "/" + convertNextDynamicSegments(withoutExt), true
		}
	}
	return nil, "", false
}

func convertNextDynamicSegments(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, seg := range parts {
		if strings.HasPrefix(seg, "[...") && strings.HasSuffix(seg, "]") {
			parts[i] = "{" + strings.TrimSuffix(strings.TrimPrefix(seg, "[..."), "]") + "}"
		} else if strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]") {
			parts[i] = "{" + strings.TrimSuffix(strings.TrimPrefix(seg, "["), "]") + "}"
		}
	}
	return strings.Join(parts, "/")
}

func extractRegexRoutesFromFile(rel string, content string, emit func(ExtractedCodeRoute)) {
	ext := strings.ToLower(filepath.Ext(rel))
	lines := strings.Split(content, "\n")

	fileAuthGuarded := false
	var fileAuthInds []string

	switch ext {
	case ".go":
		groupPrefix := map[string]string{}
		groupGuarded := map[string]bool{}
		for idx, line := range lines {
			if gm := reGoGroup.FindStringSubmatch(line); gm != nil {
				groupPrefix[gm[1]] = gm[2]
				g, _ := detectAuthIndicators(gm[3] + " " + contextWindow(lines, idx, 2))
				groupGuarded[gm[1]] = g
			}
			for _, m := range reGoRouter.FindAllStringSubmatch(line, -1) {
				verb := strings.ToUpper(m[1])
				if verb == "HANDLEFUNC" || verb == "ANY" {
					verb = "GET"
				}
				rawPath := m[2]
				if !strings.HasPrefix(rawPath, "/") {
					continue
				}
				prefix := ""
				guarded := false
				for gVar, gPref := range groupPrefix {
					if strings.Contains(line, gVar+".") {
						prefix = gPref
						if groupGuarded[gVar] {
							guarded = true
						}
						break
					}
				}
				winGuarded, inds := detectAuthIndicators(m[3] + " " + contextWindow(lines, idx, 3))
				if winGuarded {
					guarded = true
				}
				emit(ExtractedCodeRoute{
					Framework:      "go-http",
					Method:         verb,
					PathTemplate:   joinRoutePrefix(prefix, rawPath),
					SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
					AuthGuarded:    guarded,
					AuthIndicators: inds,
				})
			}
		}

	case ".py":
		prefix := ""
		if pm := rePyAPIPrefx.FindStringSubmatch(content); pm != nil {
			prefix = pm[1]
		} else if bm := rePyBPPrefx.FindStringSubmatch(content); bm != nil {
			prefix = bm[1]
		}
		if strings.Contains(content, "dependencies=[Depends(") {
			g, inds := detectAuthIndicators(content[:minInt(len(content), 1024)])
			if g {
				fileAuthGuarded = true
				fileAuthInds = inds
			}
		}
		for idx, line := range lines {
			if fm := rePyFastAPI.FindStringSubmatch(line); fm != nil {
				win := pythonRouteWindow(lines, idx)
				g, inds := detectAuthIndicators(fm[3] + " " + win)
				emit(ExtractedCodeRoute{
					Framework:      "python-fastapi",
					Method:         strings.ToUpper(fm[1]),
					PathTemplate:   joinRoutePrefix(prefix, fm[2]),
					SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
					AuthGuarded:    g || fileAuthGuarded,
					AuthIndicators: uniqueStrings(fileAuthInds, inds...),
				})
			}
			if flm := rePyFlask.FindStringSubmatch(line); flm != nil {
				methods := []string{"GET"}
				if mm := rePyMethods.FindStringSubmatch(flm[2]); mm != nil {
					var parsed []string
					for _, tok := range strings.Split(mm[1], ",") {
						v := strings.Trim(strings.TrimSpace(tok), `"'`)
						if v != "" {
							parsed = append(parsed, strings.ToUpper(v))
						}
					}
					if len(parsed) > 0 {
						methods = parsed
					}
				}
				win := pythonRouteWindow(lines, idx)
				g, inds := detectAuthIndicators(win)
				for _, m := range methods {
					emit(ExtractedCodeRoute{
						Framework:      "python-flask",
						Method:         m,
						PathTemplate:   joinRoutePrefix(prefix, flm[1]),
						SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
						AuthGuarded:    g || fileAuthGuarded,
						AuthIndicators: uniqueStrings(fileAuthInds, inds...),
					})
				}
			}
		}

	case ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx":
		for idx, line := range lines {
			if strings.Contains(line, ".use(") {
				if g, inds := detectAuthIndicators(line); g {
					fileAuthGuarded = true
					fileAuthInds = uniqueStrings(fileAuthInds, inds...)
				}
			}
			for _, m := range reJSRouter.FindAllStringSubmatch(line, -1) {
				rawPath := m[2]
				if !strings.HasPrefix(rawPath, "/") {
					continue
				}
				verb := strings.ToUpper(m[1])
				if verb == "ALL" {
					verb = "POST"
				}
				g, inds := detectAuthIndicators(m[3] + " " + contextWindow(lines, idx, 2))
				emit(ExtractedCodeRoute{
					Framework:      "js-express",
					Method:         verb,
					PathTemplate:   rawPath,
					SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
					AuthGuarded:    g || fileAuthGuarded,
					AuthIndicators: uniqueStrings(fileAuthInds, inds...),
				})
			}
		}

	case ".java", ".kt":
		classPrefix := ""
		for _, line := range lines {
			if strings.Contains(line, "class ") {
				break
			}
			if cm := reSpringClass.FindStringSubmatch(line); cm != nil {
				classPrefix = cm[1]
			}
			if g, inds := detectAuthIndicators(line); g {
				fileAuthGuarded = true
				fileAuthInds = uniqueStrings(fileAuthInds, inds...)
			}
		}
		classSeen := false
		for idx, line := range lines {
			if strings.Contains(line, "class ") {
				classSeen = true
			}
			if !classSeen {
				continue
			}
			if sm := reSpringMethod.FindStringSubmatch(line); sm != nil {
				kind := sm[1]
				subPath := sm[2]
				verb := strings.ToUpper(kind)
				if verb == "REQUEST" {
					verb = "GET"
					if vm := reSpringVerb.FindStringSubmatch(line); vm != nil {
						verb = strings.ToUpper(vm[1])
					}
				}
				fullPath := joinRoutePrefix(classPrefix, subPath)
				if fullPath == "" {
					continue
				}
				g, inds := detectAuthIndicators(contextWindow(lines, idx, 4))
				emit(ExtractedCodeRoute{
					Framework:      "java-spring",
					Method:         verb,
					PathTemplate:   fullPath,
					SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
					AuthGuarded:    g || fileAuthGuarded,
					AuthIndicators: uniqueStrings(fileAuthInds, inds...),
				})
			}
		}

	case ".php":
		for idx, line := range lines {
			if strings.Contains(line, "middleware(") && strings.Contains(line, "group(") {
				if g, inds := detectAuthIndicators(line); g {
					fileAuthGuarded = true
					fileAuthInds = uniqueStrings(fileAuthInds, inds...)
				}
			}
			for _, m := range reLaravelRoute.FindAllStringSubmatch(line, -1) {
				verb := strings.ToUpper(m[1])
				if verb == "ANY" {
					verb = "POST"
				}
				g, inds := detectAuthIndicators(line + " " + contextWindow(lines, idx, 2))
				emit(ExtractedCodeRoute{
					Framework:      "php-laravel",
					Method:         verb,
					PathTemplate:   m[2],
					SourceLoc:      fmt.Sprintf("%s:%d", rel, idx+1),
					AuthGuarded:    g || fileAuthGuarded,
					AuthIndicators: uniqueStrings(fileAuthInds, inds...),
				})
			}
		}
	}
}

func pythonRouteWindow(lines []string, decoratorIdx int) string {
	start := decoratorIdx
	for i := decoratorIdx - 1; i >= 0 && i >= decoratorIdx-4; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "@") {
			start = i
			continue
		}
		break
	}
	end := decoratorIdx + 1
	for i := decoratorIdx + 1; i < len(lines) && i <= decoratorIdx+7; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if i > decoratorIdx+1 && strings.HasPrefix(trimmed, "@") && (rePyFastAPI.MatchString(trimmed) || rePyFlask.MatchString(trimmed)) {
			break
		}
		end = i + 1
	}
	return strings.Join(lines[start:end], "\n")
}

func contextWindow(lines []string, center, radius int) string {
	start := center - radius
	if start < 0 {
		start = 0
	}
	end := center + radius + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

func detectAuthIndicators(snippet string) (bool, []string) {
	matches := authKeywordRE.FindAllString(snippet, -1)
	if len(matches) == 0 {
		return false, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		norm := strings.ToLower(strings.TrimSpace(m))
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return true, out
}

func joinRoutePrefix(prefix, sub string) string {
	p := strings.TrimSpace(prefix)
	s := strings.TrimSpace(sub)
	if p == "" && s == "" {
		return ""
	}
	if p == "" {
		if !strings.HasPrefix(s, "/") {
			return "/" + s
		}
		return s
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if s == "" || s == "/" {
		if p == "" {
			return "/"
		}
		return p
	}
	return p + "/" + strings.TrimLeft(s, "/")
}

func canonicalRoutePathTemplate(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if q := strings.IndexAny(p, "?#"); q >= 0 {
		p = p[:q]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = reColonParam.ReplaceAllString(p, "{$1}")
	p = reFlaskParam.ReplaceAllString(p, "{$1}")
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
