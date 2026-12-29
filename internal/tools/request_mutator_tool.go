package tools

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- legacy target API MD5 signature compatibility, not security hashing
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	mutatorKindHMACSHA256     = "hmac_sha256"
	mutatorKindHMACSHA1       = "hmac_sha1"
	mutatorKindSHA256KVSorted = "sha256_kv_sorted"
	mutatorKindMD5KVJoin      = "md5_kv_join"
	mutatorKindTimestampNonce = "timestamp_nonce"
	mutatorKindSandboxJS      = "sandbox_js"
	mutatorKindSandboxPython  = "sandbox_python"
	mutatorKindWAFBypass      = "waf_bypass"

	mutatorSandboxTimeout     = 8 * time.Second
	mutatorSandboxMaxOutBytes = 64 * 1024
	mutatorMaxScriptBytes     = 64 * 1024
)

var (
	wafMutatorTransforms = []string{"url_encode", "double_url_encode", "path_normalize", "json_unicode", "case_toggle"}
	wafMutatorTargets    = []string{"path", "query", "body", "all"}
)

type mutatorConfig struct {
	Secret          string            `json:"secret,omitempty"`
	TargetHeader    string            `json:"target_header,omitempty"`
	Encoding        string            `json:"encoding,omitempty"` // hex (default) | base64
	Prefix          string            `json:"prefix,omitempty"`
	TimestampHeader string            `json:"timestamp_header,omitempty"`
	NonceHeader     string            `json:"nonce_header,omitempty"`
	IncludeBodyKV   bool              `json:"include_body_kv,omitempty"`
	Script          string            `json:"script,omitempty"`
	Vars            map[string]string `json:"vars,omitempty"`
	WAFTransforms   []string          `json:"waf_transforms,omitempty"`
	WAFTarget       string            `json:"waf_target,omitempty"`
}

type mutatorRequestInput struct {
	Method  string            `json:"method"`
	URL     string            `json:"url,omitempty"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type mutatorRequestOutput struct {
	Path      string            `json:"path"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"`
	Canonical string            `json:"canonical,omitempty"`
}

type requestMutatorTool struct {
	*BaseTool
	set *platformToolset
}

func newRequestMutatorTool(set *platformToolset) *requestMutatorTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":    map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"action":     map[string]any{"type": "string", "enum": []string{"upsert", "list", "delete", "test_run"}, "description": "mutator operation"},
			"mutator_id": map[string]any{"type": "string", "description": "mutator id or name (for delete or test_run)"},
			"name":       map[string]any{"type": "string", "description": "unique task-scoped mutator name (required for upsert)"},
			"kind": map[string]any{
				"type": "string",
				"enum": []string{
					mutatorKindHMACSHA256,
					mutatorKindHMACSHA1,
					mutatorKindSHA256KVSorted,
					mutatorKindMD5KVJoin,
					mutatorKindTimestampNonce,
					mutatorKindSandboxJS,
					mutatorKindSandboxPython,
					mutatorKindWAFBypass,
				},
				"description": "mutator recipe kind",
			},
			"secret":           map[string]any{"type": "string", "description": "signing key/salt for declarative recipes (redacted in list/test_run output)"},
			"target_header":    map[string]any{"type": "string", "description": "header to write signature/digest into (default X-Signature)"},
			"encoding":         map[string]any{"type": "string", "enum": []string{"hex", "base64"}, "description": "signature output encoding (default hex)"},
			"prefix":           map[string]any{"type": "string", "description": "optional signature value prefix (e.g. 'sha256=')"},
			"timestamp_header": map[string]any{"type": "string", "description": "timestamp header for timestamp_nonce (default X-Timestamp)"},
			"nonce_header":     map[string]any{"type": "string", "description": "nonce header for timestamp_nonce (default X-Nonce)"},
			"include_body_kv":  map[string]any{"type": "boolean", "description": "include form/JSON flat body keys in SORTED_KV canonical string"},
			"script":           map[string]any{"type": "string", "description": "offline OS-sandboxed transform script for sandbox_js (function mutate(req){...}) or sandbox_python (def mutate(req): ...)"},
			"vars":             map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "non-secret static parameters passed to sandbox script as req.vars"},
			"waf_transforms": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string", "enum": wafMutatorTransforms},
				"description": "ordered WAF bypass transforms for waf_bypass: url_encode, double_url_encode, path_normalize, json_unicode, case_toggle",
			},
			"waf_target": map[string]any{
				"type":        "string",
				"enum":        wafMutatorTargets,
				"description": "request component mutated by waf_bypass: path, query, body, or all (default body)",
			},
			"sample_request": map[string]any{
				"type":        "object",
				"description": "sample request for action=test_run",
				"properties": map[string]any{
					"method":  map[string]any{"type": "string"},
					"url":     map[string]any{"type": "string"},
					"path":    map[string]any{"type": "string"},
					"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"body":    map[string]any{"type": "string"},
				},
			},
		},
		"required":             []string{"action"},
		"additionalProperties": false,
	}
	return &requestMutatorTool{
		BaseTool: newPlatformBase(toolRequestMutator,
			"Manage and dry-run task-scoped request signers and offline OS-sandboxed request transformers (hmac_sha256, hmac_sha1, sha256_kv_sorted, md5_kv_join, timestamp_nonce over canonical METHOD\\nPATH\\nSORTED_KV\\nBODY, plus network-isolated sandbox_js / sandbox_python), and built-in WAF bypass mutation variants (waf_bypass: url_encode, double_url_encode, path_normalize, json_unicode, case_toggle over path, query, body, or all). "+
				"Reference registered mutators via mutator_id in raw_http_request and http_race_probe.",
			schema),
		set: set,
	}
}

func (t *requestMutatorTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID          string               `json:"task_id"`
		Action          string               `json:"action"`
		MutatorID       string               `json:"mutator_id"`
		Name            string               `json:"name"`
		Kind            string               `json:"kind"`
		Secret          string               `json:"secret"`
		TargetHeader    string               `json:"target_header"`
		Encoding        string               `json:"encoding"`
		Prefix          string               `json:"prefix"`
		TimestampHeader string               `json:"timestamp_header"`
		NonceHeader     string               `json:"nonce_header"`
		IncludeBodyKV   bool                 `json:"include_body_kv"`
		Script          string               `json:"script"`
		Vars            map[string]string    `json:"vars"`
		WAFTransforms   []string             `json:"waf_transforms"`
		WAFTarget       string               `json:"waf_target"`
		SampleRequest   *mutatorRequestInput `json:"sample_request"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid request_mutator input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid request_mutator input: unexpected trailing content")
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	taskID = task.ID

	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "upsert":
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return nil, fmt.Errorf("name is required for action=upsert")
		}
		kind := strings.ToLower(strings.TrimSpace(in.Kind))
		cfg := mutatorConfig{
			Secret:          in.Secret,
			TargetHeader:    strings.TrimSpace(in.TargetHeader),
			Encoding:        strings.ToLower(strings.TrimSpace(in.Encoding)),
			Prefix:          in.Prefix,
			TimestampHeader: strings.TrimSpace(in.TimestampHeader),
			NonceHeader:     strings.TrimSpace(in.NonceHeader),
			IncludeBodyKV:   in.IncludeBodyKV,
			Script:          in.Script,
			Vars:            in.Vars,
			WAFTransforms:   in.WAFTransforms,
			WAFTarget:       in.WAFTarget,
		}
		normalizeMutatorConfig(kind, &cfg)
		if verr := validateMutatorConfig(kind, cfg); verr != nil {
			return nil, verr
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		saved, err := store.UpsertRequestMutator(ctx, platform.RequestMutatorRecord{
			TaskID:     taskID,
			Name:       name,
			Kind:       kind,
			ConfigJSON: string(cfgBytes),
		})
		if err != nil {
			return nil, err
		}
		return jsonToolResult(toolCtx, redactMutatorSummary(saved, cfg))

	case "list":
		items, err := store.ListRequestMutators(ctx, taskID)
		if err != nil {
			return nil, err
		}
		summaries := make([]map[string]any, 0, len(items))
		for _, item := range items {
			var cfg mutatorConfig
			_ = json.Unmarshal([]byte(item.ConfigJSON), &cfg)
			summaries = append(summaries, redactMutatorSummary(item, cfg))
		}
		return jsonToolResult(toolCtx, map[string]any{
			"task_id":  taskID,
			"count":    len(summaries),
			"mutators": summaries,
		})

	case "delete":
		ref := firstNonEmptyString(in.MutatorID, in.Name)
		if strings.TrimSpace(ref) == "" {
			return nil, fmt.Errorf("mutator_id or name is required for action=delete")
		}
		if err := store.DeleteRequestMutator(ctx, taskID, ref); err != nil {
			return nil, err
		}
		return jsonToolResult(toolCtx, map[string]any{
			"task_id": taskID,
			"deleted": ref,
		})

	case "test_run":
		ref := firstNonEmptyString(in.MutatorID, in.Name)
		if strings.TrimSpace(ref) == "" {
			return nil, fmt.Errorf("mutator_id or name is required for action=test_run")
		}
		rec, err := store.GetRequestMutator(ctx, taskID, ref)
		if err != nil {
			return nil, fmt.Errorf("load mutator %q: %w", ref, err)
		}
		var cfg mutatorConfig
		if err := json.Unmarshal([]byte(rec.ConfigJSON), &cfg); err != nil {
			return nil, fmt.Errorf("decode mutator config: %w", err)
		}
		sample := mutatorRequestInput{
			Method:  http.MethodPost,
			Path:    "/api/v1/test?b=2&a=1",
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    `{"ping":1}`,
		}
		if in.SampleRequest != nil {
			sample = *in.SampleRequest
			if strings.TrimSpace(sample.Method) == "" {
				sample.Method = http.MethodGet
			}
			if strings.TrimSpace(sample.Path) == "" && strings.TrimSpace(sample.URL) != "" {
				if parts, perr := extractRawHTTPURLParts(sample.URL, ""); perr == nil {
					sample.Path = parts.RequestTarget
				}
			}
			if strings.TrimSpace(sample.Path) == "" {
				sample.Path = "/"
			}
		}
		out, err := executeMutator(ctx, rec.Kind, cfg, sample)
		if err != nil {
			return nil, err
		}
		safeHeaders := make(map[string]string, len(out.Headers))
		for k, v := range out.Headers {
			val := platform.RedactHeaderValue(k, v)
			if cfg.Secret != "" {
				val = strings.ReplaceAll(val, cfg.Secret, "<redacted>")
			}
			safeHeaders[k] = val
		}
		safeBody := out.Body
		safeCanonical := out.Canonical
		if cfg.Secret != "" {
			safeBody = strings.ReplaceAll(safeBody, cfg.Secret, "<redacted>")
			safeCanonical = strings.ReplaceAll(safeCanonical, cfg.Secret, "<redacted>")
		}
		return jsonToolResult(toolCtx, map[string]any{
			"mutator_id":        rec.ID,
			"name":              rec.Name,
			"kind":              rec.Kind,
			"secret_redacted":   cfg.Secret != "",
			"canonical_preview": safeCanonical,
			"mutated_request": map[string]any{
				"method":  strings.ToUpper(strings.TrimSpace(sample.Method)),
				"path":    out.Path,
				"headers": safeHeaders,
				"body":    safeBody,
			},
		})

	default:
		return nil, fmt.Errorf("unsupported request_mutator action %q (expected upsert|list|delete|test_run)", in.Action)
	}
}

func jsonToolResult(toolCtx *types.ToolContext, payload any) (*types.ToolResult, error) {
	pretty, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func redactMutatorSummary(rec platform.RequestMutatorRecord, cfg mutatorConfig) map[string]any {
	targetHdr := cfg.TargetHeader
	if targetHdr == "" && rec.Kind != mutatorKindSandboxJS && rec.Kind != mutatorKindSandboxPython && rec.Kind != mutatorKindWAFBypass {
		targetHdr = "X-Signature"
	}
	out := map[string]any{
		"mutator_id":    rec.ID,
		"task_id":       rec.TaskID,
		"name":          rec.Name,
		"kind":          rec.Kind,
		"target_header": targetHdr,
		"has_secret":    cfg.Secret != "",
		"updated_at":    rec.UpdatedAt.Format(time.RFC3339),
	}
	if cfg.Secret != "" {
		out["secret"] = "<redacted>"
	}
	if cfg.Encoding != "" {
		out["encoding"] = cfg.Encoding
	}
	if rec.Kind == mutatorKindWAFBypass {
		target := cfg.WAFTarget
		if target == "" {
			target = "body"
		}
		out["waf_target"] = target
		out["waf_transforms"] = cfg.WAFTransforms
	}
	return out
}

func normalizeMutatorConfig(kind string, cfg *mutatorConfig) {
	if cfg == nil || kind != mutatorKindWAFBypass {
		return
	}
	cfg.WAFTarget = strings.ToLower(strings.TrimSpace(cfg.WAFTarget))
	if cfg.WAFTarget == "" {
		cfg.WAFTarget = "body"
	}
	for i := range cfg.WAFTransforms {
		cfg.WAFTransforms[i] = strings.ToLower(strings.TrimSpace(cfg.WAFTransforms[i]))
	}
}

func isWAFMutatorTransform(v string) bool {
	for _, allowed := range wafMutatorTransforms {
		if v == allowed {
			return true
		}
	}
	return false
}

func isWAFMutatorTarget(v string) bool {
	for _, allowed := range wafMutatorTargets {
		if v == allowed {
			return true
		}
	}
	return false
}

func validateMutatorConfig(kind string, cfg mutatorConfig) error {
	if cfg.Encoding != "" && cfg.Encoding != "hex" && cfg.Encoding != "base64" {
		return fmt.Errorf("encoding must be 'hex' or 'base64' (got %q)", cfg.Encoding)
	}
	for _, h := range []string{cfg.TargetHeader, cfg.TimestampHeader, cfg.NonceHeader} {
		if h != "" && !isHTTP1Token(h) {
			return fmt.Errorf("invalid HTTP header name %q", h)
		}
	}
	if strings.ContainsAny(cfg.Prefix, "\r\n\x00") {
		return fmt.Errorf("prefix must not contain CR/LF/NUL")
	}
	if kind != mutatorKindWAFBypass && (len(cfg.WAFTransforms) > 0 || cfg.WAFTarget != "") {
		return fmt.Errorf("waf_transforms/waf_target are only supported for waf_bypass mutators")
	}

	switch kind {
	case mutatorKindHMACSHA256, mutatorKindHMACSHA1:
		if cfg.Secret == "" {
			return fmt.Errorf("secret is required for %s mutator", kind)
		}
		if cfg.Script != "" {
			return fmt.Errorf("script is only supported for sandbox_js or sandbox_python")
		}
	case mutatorKindSHA256KVSorted, mutatorKindMD5KVJoin, mutatorKindTimestampNonce:
		if cfg.Script != "" {
			return fmt.Errorf("script is only supported for sandbox_js or sandbox_python")
		}
	case mutatorKindSandboxJS, mutatorKindSandboxPython:
		if strings.TrimSpace(cfg.Script) == "" {
			return fmt.Errorf("script is required for %s mutator", kind)
		}
		if len(cfg.Script) > mutatorMaxScriptBytes {
			return fmt.Errorf("script exceeds %d byte limit", mutatorMaxScriptBytes)
		}
	case mutatorKindWAFBypass:
		if cfg.Script != "" {
			return fmt.Errorf("script is only supported for sandbox_js or sandbox_python")
		}
		if len(cfg.WAFTransforms) == 0 {
			return fmt.Errorf("waf_transforms is required for %s mutator", kind)
		}
		seen := make(map[string]bool, len(cfg.WAFTransforms))
		for _, transform := range cfg.WAFTransforms {
			if !isWAFMutatorTransform(transform) {
				return fmt.Errorf("unsupported waf_transform %q (expected url_encode, double_url_encode, path_normalize, json_unicode, or case_toggle)", transform)
			}
			if seen[transform] {
				return fmt.Errorf("duplicate waf_transform %q", transform)
			}
			seen[transform] = true
		}
		target := cfg.WAFTarget
		if target == "" {
			target = "body"
		}
		if !isWAFMutatorTarget(target) {
			return fmt.Errorf("unsupported waf_target %q (expected path, query, body, or all)", cfg.WAFTarget)
		}
		if seen["path_normalize"] && target != "path" && target != "all" {
			return fmt.Errorf("waf_transform path_normalize requires waf_target path or all")
		}
		if seen["json_unicode"] && target != "body" && target != "all" {
			return fmt.Errorf("waf_transform json_unicode requires waf_target body or all")
		}
	default:
		return fmt.Errorf("unsupported mutator kind %q", kind)
	}
	return nil
}

// applyTaskRequestMutator loads and applies a task-scoped request mutator by ID or name.
func applyTaskRequestMutator(ctx context.Context, store *platform.Store, taskID, idOrName string, req mutatorRequestInput) (mutatorRequestOutput, error) {
	rec, err := store.GetRequestMutator(ctx, taskID, idOrName)
	if err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("load request_mutator %q: %w", idOrName, err)
	}
	var cfg mutatorConfig
	if err := json.Unmarshal([]byte(rec.ConfigJSON), &cfg); err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("decode request_mutator %q: %w", idOrName, err)
	}
	return executeMutator(ctx, rec.Kind, cfg, req)
}

func executeMutator(ctx context.Context, kind string, cfg mutatorConfig, req mutatorRequestInput) (mutatorRequestOutput, error) {
	hdrs := make(map[string]string, len(req.Headers)+4)
	for k, v := range req.Headers {
		hdrs[k] = v
	}
	reqPath := req.Path
	if strings.TrimSpace(reqPath) == "" {
		reqPath = "/"
	}

	if kind == mutatorKindSandboxJS || kind == mutatorKindSandboxPython {
		return executeSandboxedMutator(ctx, kind, cfg, mutatorRequestInput{
			Method:  strings.ToUpper(strings.TrimSpace(req.Method)),
			URL:     req.URL,
			Path:    reqPath,
			Headers: hdrs,
			Body:    req.Body,
		})
	}
	if kind == mutatorKindWAFBypass {
		return executeWAFMutator(cfg, mutatorRequestInput{
			Method:  strings.ToUpper(strings.TrimSpace(req.Method)),
			URL:     req.URL,
			Path:    reqPath,
			Headers: hdrs,
			Body:    req.Body,
		})
	}

	canonical := buildCanonicalSigningString(req.Method, reqPath, req.Body, cfg.IncludeBodyKV)
	targetHdr := cfg.TargetHeader
	if targetHdr == "" {
		targetHdr = "X-Signature"
	}
	encode := func(sum []byte) string {
		if cfg.Encoding == "base64" {
			return cfg.Prefix + base64.StdEncoding.EncodeToString(sum)
		}
		return cfg.Prefix + hex.EncodeToString(sum)
	}

	switch kind {
	case mutatorKindHMACSHA256:
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		_, _ = mac.Write([]byte(canonical))
		hdrs[targetHdr] = encode(mac.Sum(nil))

	case mutatorKindHMACSHA1:
		mac := hmac.New(sha1.New, []byte(cfg.Secret))
		_, _ = mac.Write([]byte(canonical))
		hdrs[targetHdr] = encode(mac.Sum(nil))

	case mutatorKindSHA256KVSorted:
		input := canonical
		if cfg.Secret != "" {
			input = canonical + "\n" + cfg.Secret
		}
		sum := sha256.Sum256([]byte(input))
		hdrs[targetHdr] = encode(sum[:])

	case mutatorKindMD5KVJoin:
		input := canonical
		if cfg.Secret != "" {
			input = canonical + "\n" + cfg.Secret
		}
		sum := md5.Sum([]byte(input))
		hdrs[targetHdr] = encode(sum[:])

	case mutatorKindTimestampNonce:
		tsHdr := cfg.TimestampHeader
		if tsHdr == "" {
			tsHdr = "X-Timestamp"
		}
		nonceHdr := cfg.NonceHeader
		if nonceHdr == "" {
			nonceHdr = "X-Nonce"
		}
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		var nonceBytes [16]byte
		_, _ = io.ReadFull(rand.Reader, nonceBytes[:])
		nonce := hex.EncodeToString(nonceBytes[:])
		hdrs[tsHdr] = ts
		hdrs[nonceHdr] = nonce

		sigCanonical := ts + "\n" + nonce + "\n" + canonical
		if cfg.Secret != "" {
			mac := hmac.New(sha256.New, []byte(cfg.Secret))
			_, _ = mac.Write([]byte(sigCanonical))
			hdrs[targetHdr] = encode(mac.Sum(nil))
		}
		canonical = sigCanonical

	default:
		return mutatorRequestOutput{}, fmt.Errorf("unsupported mutator kind %q", kind)
	}

	return mutatorRequestOutput{
		Path:      reqPath,
		Headers:   hdrs,
		Body:      req.Body,
		Canonical: canonical,
	}, nil
}

// executeWAFMutator produces a deterministic WAF bypass variant by applying
// the configured transforms, in order, to the selected request component(s).
// It only rewrites path/query/body; scheme, authority, and headers are left
// untouched so existing mutator scope and target-gate checks still apply.
func executeWAFMutator(cfg mutatorConfig, req mutatorRequestInput) (mutatorRequestOutput, error) {
	normalizeMutatorConfig(mutatorKindWAFBypass, &cfg)
	if err := validateMutatorConfig(mutatorKindWAFBypass, cfg); err != nil {
		return mutatorRequestOutput{}, err
	}
	hdrs := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		hdrs[k] = v
	}
	reqPath := req.Path
	if strings.TrimSpace(reqPath) == "" {
		reqPath = "/"
	}

	rawPath, rawQuery, hasQuery := strings.Cut(reqPath, "?")
	body := req.Body
	mutatePath := cfg.WAFTarget == "path" || cfg.WAFTarget == "all"
	mutateQuery := cfg.WAFTarget == "query" || cfg.WAFTarget == "all"
	mutateBody := cfg.WAFTarget == "body" || cfg.WAFTarget == "all"

	for _, transform := range cfg.WAFTransforms {
		switch transform {
		case "url_encode":
			if mutatePath {
				rawPath = wafPercentEncode(rawPath, true)
			}
			if mutateQuery {
				rawQuery = wafPercentEncodeQuery(rawQuery)
			}
			if mutateBody {
				body = wafPercentEncode(body, false)
			}
		case "double_url_encode":
			if mutatePath {
				rawPath = wafPercentEncode(wafPercentEncode(rawPath, true), true)
			}
			if mutateQuery {
				rawQuery = wafPercentEncodeQuery(wafPercentEncodeQuery(rawQuery))
			}
			if mutateBody {
				body = wafPercentEncode(wafPercentEncode(body, false), false)
			}
		case "path_normalize":
			if mutatePath {
				rawPath = wafNormalizePath(rawPath)
			}
		case "json_unicode":
			if mutateBody {
				escaped, err := wafJSONUnicodeEscape(body)
				if err != nil {
					return mutatorRequestOutput{}, err
				}
				body = escaped
			}
		case "case_toggle":
			if mutatePath {
				rawPath = wafToggleASCII(rawPath)
			}
			if mutateQuery {
				rawQuery = wafToggleASCII(rawQuery)
			}
			if mutateBody {
				body = wafToggleASCII(body)
			}
		}
	}

	outPath := rawPath
	if hasQuery {
		outPath += "?" + rawQuery
	}
	if hasControlOrWhitespace(outPath) {
		return mutatorRequestOutput{}, fmt.Errorf("waf_bypass transform emitted a path containing control/whitespace bytes")
	}
	if strings.Contains(outPath, "#") {
		return mutatorRequestOutput{}, fmt.Errorf("waf_bypass transform emitted a path containing URL fragment '#'")
	}
	if outPath != "*" && !strings.HasPrefix(outPath, "/") {
		return mutatorRequestOutput{}, fmt.Errorf("waf_bypass transform emitted invalid request-target path %q (must start with '/')", truncateForLog(outPath, 80))
	}
	return mutatorRequestOutput{
		Path:    outPath,
		Headers: hdrs,
		Body:    body,
	}, nil
}

func wafPercentEncode(s string, allowSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if wafIsUnreservedByte(c) || (allowSlash && c == '/') {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

func wafIsUnreservedByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// wafPercentEncodeQuery percent-encodes query keys and values while keeping
// the '&' and '=' separators intact so parameter structure is preserved.
func wafPercentEncodeQuery(raw string) string {
	if raw == "" {
		return raw
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key, value, hasValue := strings.Cut(part, "=")
		encoded := wafPercentEncode(key, false)
		if hasValue {
			encoded += "=" + wafPercentEncode(value, false)
		}
		parts[i] = encoded
	}
	return strings.Join(parts, "&")
}

func wafNormalizePath(raw string) string {
	if raw == "" {
		return "/"
	}
	cleaned := path.Clean(raw)
	if cleaned == "." {
		return "/"
	}
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func wafToggleASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - ('a' - 'A'))
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// wafJSONUnicodeEscape rewrites every JSON string literal so each rune is
// represented as a \uXXXX escape, leaving numbers, booleans, null, and
// structure intact. The body must already be valid JSON.
func wafJSONUnicodeEscape(body string) (string, error) {
	if strings.TrimSpace(body) == "" || !json.Valid([]byte(body)) {
		return "", fmt.Errorf("waf_transform json_unicode requires a valid JSON body")
	}
	var b strings.Builder
	b.Grow(len(body) * 4)
	for i := 0; i < len(body); {
		if body[i] != '"' {
			b.WriteByte(body[i])
			i++
			continue
		}
		j := i + 1
		for j < len(body) {
			if body[j] == '\\' {
				j += 2
				continue
			}
			if body[j] == '"' {
				j++
				break
			}
			j++
		}
		var literal string
		if err := json.Unmarshal([]byte(body[i:j]), &literal); err != nil {
			return "", fmt.Errorf("waf_transform json_unicode: %w", err)
		}
		b.WriteString(wafUnicodeJSONString(literal))
		i = j
	}
	return b.String(), nil
}

func wafUnicodeJSONString(s string) string {
	var b strings.Builder
	b.Grow(len(s)*6 + 2)
	b.WriteByte('"')
	for _, r := range s {
		if r > 0xFFFF {
			r -= 0x10000
			fmt.Fprintf(&b, "\\u%04x\\u%04x", 0xD800+(r>>10), 0xDC00+(r&0x3FF))
			continue
		}
		fmt.Fprintf(&b, "\\u%04x", r)
	}
	b.WriteByte('"')
	return b.String()
}

// buildCanonicalSigningString produces the deterministic canonical string:
// METHOD\nPATH\nSORTED_KV\nBODY
func buildCanonicalSigningString(method, rawTarget, body string, includeBodyKV bool) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	pathOnly := rawTarget
	rawQuery := ""
	if q := strings.IndexByte(rawTarget, '?'); q >= 0 {
		pathOnly = rawTarget[:q]
		rawQuery = rawTarget[q+1:]
	}
	if pathOnly == "" {
		pathOnly = "/"
	}

	type kvPair struct {
		k string
		v string
	}
	var pairs []kvPair
	if rawQuery != "" {
		if parsed, err := url.ParseQuery(rawQuery); err == nil {
			for k, vals := range parsed {
				if len(vals) == 0 {
					pairs = append(pairs, kvPair{k: k, v: ""})
					continue
				}
				for _, v := range vals {
					pairs = append(pairs, kvPair{k: k, v: v})
				}
			}
		}
	}
	if includeBodyKV && strings.TrimSpace(body) != "" {
		trimmed := strings.TrimSpace(body)
		if strings.HasPrefix(trimmed, "{") {
			var obj map[string]any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&obj); err == nil {
				for k, v := range obj {
					switch val := v.(type) {
					case string:
						pairs = append(pairs, kvPair{k: k, v: val})
					case json.Number:
						pairs = append(pairs, kvPair{k: k, v: val.String()})
					case bool:
						pairs = append(pairs, kvPair{k: k, v: strconv.FormatBool(val)})
					}
				}
			}
		} else if parsed, err := url.ParseQuery(trimmed); err == nil {
			for k, vals := range parsed {
				for _, v := range vals {
					pairs = append(pairs, kvPair{k: k, v: v})
				}
			}
		}
	}

	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	kvParts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		kvParts = append(kvParts, p.k+"="+p.v)
	}
	return m + "\n" + pathOnly + "\n" + strings.Join(kvParts, "&") + "\n" + body
}

// ---------------------------------------------------------------------------
// Offline OS-Sandboxed Script Mutator (sandbox_js / sandbox_python)

const jsMutatorRunnerSource = `const fs = require("fs");
const vm = require("vm");
const userScriptPath = process.argv[2];
const code = fs.readFileSync(userScriptPath, "utf8");
const rawIn = fs.readFileSync(0, "utf8");
const payload = JSON.parse(rawIn);
const req = {
  method: payload.method || "GET",
  url: payload.url || "",
  path: payload.path || "/",
  headers: Object.assign({}, payload.headers || {}),
  body: payload.body || "",
  vars: Object.assign({}, payload.vars || {})
};
const sandboxCtx = {
  req: req,
  Buffer: Buffer,
  URLSearchParams: URLSearchParams,
  encodeURIComponent: encodeURIComponent,
  decodeURIComponent: decodeURIComponent,
  JSON: JSON,
  Math: Math,
  Date: Date,
  crypto: require("crypto"),
  module: { exports: {} },
  exports: {}
};
vm.createContext(sandboxCtx);
vm.runInContext(code, sandboxCtx, { timeout: 1500 });
let fn = sandboxCtx.mutate || sandboxCtx.module.exports.mutate || (typeof sandboxCtx.module.exports === "function" ? sandboxCtx.module.exports : null);
let out = fn ? fn(req) : sandboxCtx.req;
if (!out || typeof out !== "object") {
  out = req;
}
process.stdout.write(JSON.stringify({
  path: typeof out.path === "string" ? out.path : req.path,
  headers: (out.headers && typeof out.headers === "object") ? out.headers : req.headers,
  body: typeof out.body === "string" ? out.body : req.body
}));
`

const pyMutatorRunnerSource = `import hashlib
import hmac
import json
import sys
import urllib.parse

script_path = sys.argv[1]
with open(script_path, "r", encoding="utf-8") as fh:
    code = fh.read()

payload = json.loads(sys.stdin.read())
req = {
    "method": payload.get("method") or "GET",
    "url": payload.get("url") or "",
    "path": payload.get("path") or "/",
    "headers": dict(payload.get("headers") or {}),
    "body": payload.get("body") or "",
    "vars": dict(payload.get("vars") or {}),
}
ns = {
    "req": req,
    "json": json,
    "hmac": hmac,
    "hashlib": hashlib,
    "urllib": urllib,
}
exec(compile(code, script_path, "exec"), ns, ns)
fn = ns.get("mutate")
out = fn(req) if callable(fn) else ns.get("req", req)
if not isinstance(out, dict):
    out = req
sys.stdout.write(json.dumps({
    "path": out.get("path") if isinstance(out.get("path"), str) else req["path"],
    "headers": out.get("headers") if isinstance(out.get("headers"), dict) else req["headers"],
    "body": out.get("body") if isinstance(out.get("body"), str) else req["body"],
}))
`

type mutatorOutputBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (c *mutatorOutputBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.limit {
		remain := c.limit - c.buf.Len()
		if remain > 0 {
			_, _ = c.buf.Write(p[:remain])
		}
		c.exceeded = true
		return 0, fmt.Errorf("sandbox transform output exceeded %d bytes cap", c.limit)
	}
	return c.buf.Write(p)
}

func executeSandboxedMutator(ctx context.Context, kind string, cfg mutatorConfig, req mutatorRequestInput) (mutatorRequestOutput, error) {
	// Fail closed immediately if OS sandbox (Seatbelt / Bubblewrap) is unavailable.
	if err := sandbox.Available(); err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("request_mutator %s refused (fail-closed): %w", kind, err)
	}

	exePath, roRoots, err := resolveSandboxInterpreter(kind)
	if err != nil {
		return mutatorRequestOutput{}, err
	}

	tempRoot, err := os.MkdirTemp("", "pwnterm-mutator-*")
	if err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("create mutator sandbox workspace: %w", err)
	}
	defer os.RemoveAll(tempRoot)

	if realRoot, rerr := filepath.EvalSymlinks(tempRoot); rerr == nil {
		tempRoot = realRoot
	}
	scriptDir := filepath.Join(tempRoot, "pkg")
	privDir := filepath.Join(tempRoot, "priv")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		return mutatorRequestOutput{}, err
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		return mutatorRequestOutput{}, err
	}

	var runnerPath, userPath string
	var argv []string
	if kind == mutatorKindSandboxJS {
		runnerPath = filepath.Join(scriptDir, "runner.js")
		userPath = filepath.Join(scriptDir, "user.js")
		if err := os.WriteFile(runnerPath, []byte(jsMutatorRunnerSource), 0o600); err != nil {
			return mutatorRequestOutput{}, err
		}
		if err := os.WriteFile(userPath, []byte(cfg.Script), 0o600); err != nil {
			return mutatorRequestOutput{}, err
		}
		argv = []string{exePath, runnerPath, userPath}
	} else {
		runnerPath = filepath.Join(scriptDir, "runner.py")
		userPath = filepath.Join(scriptDir, "user.py")
		if err := os.WriteFile(runnerPath, []byte(pyMutatorRunnerSource), 0o600); err != nil {
			return mutatorRequestOutput{}, err
		}
		if err := os.WriteFile(userPath, []byte(cfg.Script), 0o600); err != nil {
			return mutatorRequestOutput{}, err
		}
		argv = []string{exePath, "-I", "-B", runnerPath, userPath}
	}

	roPaths := append([]string{scriptDir}, roRoots...)
	wrappedArgv, err := sandbox.Wrap(sandbox.Spec{
		Argv:           argv,
		ReadOnlyPaths:  roPaths,
		ReadWritePaths: []string{privDir},
		Network:        false,
	})
	if err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("wrap %s in OS sandbox: %w", kind, err)
	}

	stdinPayload, err := json.Marshal(map[string]any{
		"method":  req.Method,
		"url":     req.URL,
		"path":    req.Path,
		"headers": req.Headers,
		"body":    req.Body,
		"vars":    cfg.Vars,
	})
	if err != nil {
		return mutatorRequestOutput{}, err
	}

	runCtx, cancel := context.WithTimeout(ctx, mutatorSandboxTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, wrappedArgv[0], wrappedArgv[1:]...)
	cmd.Dir = privDir
	cmd.Env = []string{
		"HOME=" + privDir,
		"TMPDIR=" + privDir,
		"PATH=/usr/bin:/bin",
		"PYTHONDONTWRITEBYTECODE=1",
		"NO_COLOR=1",
	}
	cmd.Stdin = bytes.NewReader(stdinPayload)
	stdoutCap := &mutatorOutputBuffer{limit: mutatorSandboxMaxOutBytes}
	stderrCap := &mutatorOutputBuffer{limit: mutatorSandboxMaxOutBytes}
	cmd.Stdout = stdoutCap
	cmd.Stderr = stderrCap

	runErr := cmd.Run()
	if stdoutCap.exceeded || stderrCap.exceeded {
		return mutatorRequestOutput{}, fmt.Errorf("%s transform output exceeded the %d byte limit", kind, mutatorSandboxMaxOutBytes)
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return mutatorRequestOutput{}, fmt.Errorf("%s transform timed out after %s", kind, mutatorSandboxTimeout)
	}
	if runErr != nil {
		errMsg := strings.TrimSpace(stderrCap.buf.String())
		if len(errMsg) > 300 {
			errMsg = errMsg[:300] + "…"
		}
		if errMsg != "" {
			return mutatorRequestOutput{}, fmt.Errorf("%s transform failed: %w (%s)", kind, runErr, errMsg)
		}
		return mutatorRequestOutput{}, fmt.Errorf("%s transform failed: %w", kind, runErr)
	}

	var parsed struct {
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.Unmarshal(stdoutCap.buf.Bytes(), &parsed); err != nil {
		return mutatorRequestOutput{}, fmt.Errorf("%s transform returned invalid JSON: %w", kind, err)
	}

	cleanHdrs := make(map[string]string, len(parsed.Headers))
	for k, v := range parsed.Headers {
		name := strings.TrimSpace(k)
		if name == "" {
			continue
		}
		if !isHTTP1Token(name) || strings.ContainsAny(v, "\r\n\x00") {
			return mutatorRequestOutput{}, fmt.Errorf("%s transform emitted unsafe header %q", kind, truncateForLog(name, 40))
		}
		cleanHdrs[name] = v
	}
	outPath := parsed.Path
	if strings.TrimSpace(outPath) == "" {
		outPath = req.Path
	}
	if hasControlOrWhitespace(outPath) {
		return mutatorRequestOutput{}, fmt.Errorf("%s transform emitted unsafe path containing control/whitespace bytes", kind)
	}
	if strings.Contains(outPath, "#") {
		return mutatorRequestOutput{}, fmt.Errorf("%s transform emitted invalid path containing URL fragment '#'", kind)
	}
	isOptionsAsterisk := outPath == "*" && strings.EqualFold(strings.TrimSpace(req.Method), http.MethodOptions)
	if !isOptionsAsterisk {
		if !strings.HasPrefix(outPath, "/") || strings.HasPrefix(outPath, "//") {
			return mutatorRequestOutput{}, fmt.Errorf("%s transform emitted invalid request-target path %q (must start with a single '/')", kind, truncateForLog(outPath, 80))
		}
	}

	return mutatorRequestOutput{
		Path:    outPath,
		Headers: cleanHdrs,
		Body:    parsed.Body,
	}, nil
}

// errSecOpsPolicyBlocked marks security policy rejections (mutator scope/authority
// violations, non-loopback proxy_url overrides, or DNS-rebinding IP guard blocks)
// that must abort multi-role matrix probes immediately rather than being recorded
// as ordinary per-attempt network errors.
var errSecOpsPolicyBlocked = errors.New("secops security policy blocked")

type dialTargetURLKey struct{}

func withDialTargetURL(ctx context.Context, targetURL string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, dialTargetURLKey{}, targetURL)
}

func dialTargetURLFrom(ctx context.Context, fallback string) string {
	if ctx != nil {
		if v, ok := ctx.Value(dialTargetURLKey{}).(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fallback
}

func hasControlOrWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// validateMutatedTargetURL enforces that a mutator-emitted request-target path
// cannot smuggle userinfo/authority, change scheme or host, escape into an
// excluded scope path (including via dot-segments like /public/../admin), or
// bypass active RoE and target approval gates. When preserveEndpointPath is
// true (oracle probes and proof capsule replay), only query parameters may
// vary; the normalized and escaped endpoint path must remain identical.
func validateMutatedTargetURL(
	ctx context.Context,
	store *platform.Store,
	task platform.Task,
	origParsed *url.URL,
	origRawPath, newRawPath string,
	preserveEndpointPath bool,
) (string, *url.URL, rawURLParts, error) {
	if origParsed == nil || origParsed.Scheme == "" || origParsed.Host == "" {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: original target URL is invalid", errSecOpsPolicyBlocked)
	}
	if newRawPath == "" || hasControlOrWhitespace(newRawPath) {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator emitted empty or control/whitespace path", errSecOpsPolicyBlocked)
	}
	if strings.Contains(newRawPath, "#") {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator path must not contain URL fragment '#'", errSecOpsPolicyBlocked)
	}
	if strings.HasPrefix(newRawPath, "//") || !strings.HasPrefix(newRawPath, "/") {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator path %q must start with a single '/'", errSecOpsPolicyBlocked, truncateForLog(newRawPath, 80))
	}

	candidateURL := origParsed.Scheme + "://" + origParsed.Host + newRawPath
	reparsed, err := url.Parse(candidateURL)
	if err != nil {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator produced invalid URL: %w", errSecOpsPolicyBlocked, err)
	}
	if reparsed == nil {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator produced nil URL", errSecOpsPolicyBlocked)
	}
	parts, err := extractRawHTTPURLParts(candidateURL, "")
	if err != nil {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator produced invalid raw URL parts: %w", errSecOpsPolicyBlocked, err)
	}
	if reparsed.User != nil ||
		!strings.EqualFold(reparsed.Scheme, origParsed.Scheme) ||
		!strings.EqualFold(reparsed.Host, origParsed.Host) ||
		!strings.EqualFold(parts.Scheme, origParsed.Scheme) ||
		!strings.EqualFold(parts.Authority, origParsed.Host) {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator attempted to alter target authority or scheme", errSecOpsPolicyBlocked)
	}

	if preserveEndpointPath {
		origClean := path.Clean("/" + strings.TrimPrefix(origParsed.Path, "/"))
		newClean := path.Clean("/" + strings.TrimPrefix(reparsed.Path, "/"))
		origEsc := origParsed.EscapedPath()
		if origEsc == "" {
			origEsc = "/"
		}
		newEsc := reparsed.EscapedPath()
		if newEsc == "" {
			newEsc = "/"
		}
		if newClean != origClean || newEsc != origEsc {
			return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator cannot alter endpoint path during oracle/proof verification (got %q, want %q)", errSecOpsPolicyBlocked, newEsc, origEsc)
		}
		if origRawPath != "" {
			origCandidate := origParsed.Scheme + "://" + origParsed.Host + origRawPath
			if origParts, oerr := extractRawHTTPURLParts(origCandidate, ""); oerr == nil && parts.PathOnly != origParts.PathOnly {
				return "", nil, rawURLParts{}, fmt.Errorf("%w: mutator cannot alter raw endpoint path during oracle/proof verification (got %q, want %q)", errSecOpsPolicyBlocked, parts.PathOnly, origParts.PathOnly)
			}
		}
	}

	if err := validateRawScopeAndGate(ctx, store, task, parts); err != nil {
		return "", nil, rawURLParts{}, fmt.Errorf("%w: %w", errSecOpsPolicyBlocked, err)
	}
	return candidateURL, reparsed, parts, nil
}

// ApplyTaskRequestMutatorForReplay signs/transforms an oracle replay probe while
// strictly preserving scheme, host, and normalized endpoint path (query/headers/body only).
func ApplyTaskRequestMutatorForReplay(
	ctx context.Context,
	store *platform.Store,
	task platform.Task,
	mutatorID, method, rawURL string,
	headers map[string]string,
	body string,
) (newURL string, newHeaders map[string]string, newBody string, err error) {
	trimmedURL := strings.TrimSpace(rawURL)
	origParsed, perr := url.Parse(trimmedURL)
	if perr != nil || origParsed.Host == "" || (origParsed.Scheme != "http" && origParsed.Scheme != "https") {
		return "", nil, "", fmt.Errorf("replay target url must be an absolute http(s) URL")
	}
	hdrs := make(map[string]string, len(headers)+4)
	for k, v := range headers {
		hdrs[k] = v
	}
	if strings.TrimSpace(mutatorID) == "" {
		return trimmedURL, hdrs, body, nil
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	reqPath := origParsed.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	mutOut, merr := applyTaskRequestMutator(ctx, store, task.ID, strings.TrimSpace(mutatorID), mutatorRequestInput{
		Method:  m,
		URL:     trimmedURL,
		Path:    reqPath,
		Headers: hdrs,
		Body:    body,
	})
	if merr != nil {
		return "", nil, "", merr
	}
	outPath := mutOut.Path
	if outPath == "" {
		outPath = reqPath
	}
	validatedURL, _, _, verr := validateMutatedTargetURL(ctx, store, task, origParsed, reqPath, outPath, true)
	if verr != nil {
		return "", nil, "", verr
	}
	return validatedURL, mutOut.Headers, mutOut.Body, nil
}

// resolveSandboxInterpreter locates a direct, non-shim interpreter binary for
// sandbox_js (node) or sandbox_python (python3) and returns the read-only
// runtime directories required under Seatbelt/Bubblewrap without overlapping /tmp.
func resolveSandboxInterpreter(kind string) (string, []string, error) {
	var candidates []string
	var binaryName string

	if kind == mutatorKindSandboxJS {
		binaryName = "node"
		candidates = append(candidates, "/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node")
	} else {
		binaryName = "python3"
		candidates = append(candidates,
			"/opt/homebrew/bin/python3",
			"/usr/local/bin/python3",
			"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/Current/Resources/Python.app/Contents/MacOS/Python",
			"/usr/bin/python3",
		)
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir != "" {
			candidates = append(candidates, filepath.Join(dir, binaryName))
		}
	}

	var fallback string
	var chosen string
	for _, cand := range candidates {
		if !filepath.IsAbs(cand) {
			continue
		}
		realPath, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		fi, err := os.Stat(realPath)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			continue
		}
		// On macOS, /usr/bin/python3 and Homebrew bin/python3 are Mach-O wrapper stubs
		// that posix_spawn Python.app/Contents/MacOS/Python; Seatbelt only allows
		// process-exec on the target literal, so resolve directly to Python.app when present.
		if kind == mutatorKindSandboxPython && runtime.GOOS == "darwin" {
			if realPath == "/usr/bin/python3" {
				continue
			}
			if appBin := resolveDarwinPythonFrameworkBinary(realPath); appBin != "" {
				realPath = appBin
			}
		}
		base := strings.ToLower(filepath.Base(realPath))
		if kind == mutatorKindSandboxJS && !strings.HasPrefix(base, "node") {
			// Skip wrapper shims such as vite-plus 'vp' or asdf/volta shims when looking for real node.
			if fallback == "" {
				fallback = realPath
			}
			continue
		}
		chosen = realPath
		break
	}
	if chosen == "" {
		chosen = fallback
	}
	if chosen == "" {
		return "", nil, fmt.Errorf("%s interpreter (%s) not found on host", kind, binaryName)
	}

	roSet := map[string]bool{}
	addRO := func(p string) {
		if p == "" {
			return
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return
		}
		if real == "/" || real == "/tmp" || real == "/private/tmp" || real == "/var" || real == "/private/var" {
			return
		}
		if fi, serr := os.Stat(real); serr == nil && fi.IsDir() {
			roSet[real] = true
		}
	}

	// Include the interpreter's installation prefix and shared runtime directories.
	addRO(filepath.Dir(chosen))
	addRO(filepath.Dir(filepath.Dir(chosen)))
	for _, prefix := range []string{
		"/opt/homebrew",
		"/usr/local",
		"/usr/lib",
		"/usr/share",
		"/lib",
		"/lib64",
		"/bin",
		"/usr/bin",
		"/Library/Developer/CommandLineTools",
		"/Library/Frameworks",
	} {
		if strings.HasPrefix(chosen, prefix+"/") || runtime.GOOS == "linux" {
			addRO(prefix)
		}
	}
	if strings.HasPrefix(chosen, "/opt/homebrew/") {
		addRO("/opt/homebrew")
	}

	roList := make([]string, 0, len(roSet))
	for p := range roSet {
		roList = append(roList, p)
	}
	sort.Strings(roList)
	return chosen, roList, nil
}

func resolveDarwinPythonFrameworkBinary(realPy string) string {
	// Homebrew layout: <cellar>/python@3.x/<ver>/Frameworks/Python.framework/Versions/<maj.min>/bin/python3.x
	// or <cellar>/python@3.x/<ver>/bin/python3.x
	dir := filepath.Dir(realPy)
	patterns := []string{
		filepath.Join(dir, "..", "Resources", "Python.app", "Contents", "MacOS", "Python"),
		filepath.Join(dir, "..", "Frameworks", "Python.framework", "Versions", "*", "Resources", "Python.app", "Contents", "MacOS", "Python"),
	}
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			if resolved, err := filepath.EvalSymlinks(m); err == nil {
				if fi, serr := os.Stat(resolved); serr == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
					return resolved
				}
			}
		}
	}
	return ""
}
