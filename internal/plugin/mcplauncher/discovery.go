package mcplauncher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

// buildDiscoveredTools applies the manifest allowlist to the server's
// tools/list response.
//
//   - Only tools declared in manifest.tools with readOnly=true and risk=read
//     are candidates. Server-side readOnlyHint/annotations are never decoded.
//   - Undeclared server tools are dropped (the reference adapter deliberately
//     advertises a write tool to prove this).
//   - Declared tools the server does not offer are skipped (unavailable).
//   - Names are normalized to mcp__<plugin-id>__<tool>; invalid names or names
//     exceeding the 64-char MCP tool-name convention are rejected with an
//     error and not exposed.
//   - Descriptions are sanitized (control chars/bidi stripped, whitespace
//     collapsed, rune-bounded), prefixed with the untrusted marker, and the
//     server input schema is sanitized and size-capped.
func buildDiscoveredTools(policy plugin.LaunchPolicy, offered []rawMCPTool) ([]DiscoveredTool, error) {
	offeredByName := make(map[string]rawMCPTool, len(offered))
	dupes := make(map[string]bool)
	for _, t := range offered {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		if _, exists := offeredByName[name]; exists {
			dupes[name] = true
			continue
		}
		offeredByName[name] = t
	}

	var out []DiscoveredTool
	var errs []error
	for _, spec := range ToolSpecsSorted(policy.Tools) {
		// Defense in depth: the install-time validator already rejects
		// non-read-only tools, but the launcher never exposes one even if a
		// future manifest somehow carries it.
		if !spec.ReadOnly || (spec.Risk != "" && spec.Risk != "read") {
			continue
		}
		if spec.Risk == "" {
			spec.Risk = "read"
		}
		name, nerr := ValidateNamespacedToolName(policy.PluginID, spec.Name)
		if nerr != nil {
			errs = append(errs, fmt.Errorf("tool %q: %w", spec.Name, nerr))
			continue
		}
		if dupes[spec.Name] {
			errs = append(errs, fmt.Errorf("tool %q: server listed duplicate entries; refusing to expose", spec.Name))
			continue
		}
		raw, ok := offeredByName[spec.Name]
		if !ok {
			// Declared but not offered by this server build: stay hidden.
			continue
		}
		desc := sanitizeInlineText(raw.Description, MaxDescriptionRunes)
		if desc == "" {
			desc = sanitizeInlineText(spec.Description, MaxDescriptionRunes)
		}
		out = append(out, DiscoveredTool{
			PluginID:      policy.PluginID,
			PluginVersion: policy.Version,
			Name:          name,
			ToolName:      spec.Name,
			Description:   UntrustedToolDescriptionPrefix + desc,
			InputSchema:   sanitizeInputSchema(raw.InputSchema),
			ReadOnly:      true,
			ScopeArgs:     append([]string(nil), spec.ScopeArgs...),
			Spec:          spec,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, errors.Join(errs...)
}

// defaultInputSchema is used when the server schema is missing, malformed,
// not an object or exceeds the schema cap. It still requires a JSON object but
// leaves argument validation to the server (and the launcher's scopeArgs gate).
func defaultInputSchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": map[string]any{},
	}
}

// sanitizeInputSchema bounds and sanitizes the server-provided input schema so
// a malicious server cannot smuggle control characters or unbounded text into
// the model's tool schema. The root must remain an object schema.
func sanitizeInputSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return defaultInputSchema()
	}
	cleanVal, ok := sanitizeSchemaValue(schema, 0)
	if !ok {
		return defaultInputSchema()
	}
	clean, ok := cleanVal.(map[string]any)
	if !ok {
		return defaultInputSchema()
	}
	if typ, _ := clean["type"].(string); typ != "object" {
		return defaultInputSchema()
	}
	if _, ok := clean["properties"].(map[string]any); !ok {
		clean["properties"] = map[string]any{}
	}
	encoded, err := json.Marshal(clean)
	if err != nil || len(encoded) > MaxSchemaBytes {
		return defaultInputSchema()
	}
	return clean
}

func sanitizeSchemaValue(v any, depth int) (any, bool) {
	if depth > 12 {
		return nil, false
	}
	switch x := v.(type) {
	case nil, bool, float64, int, int64, json.Number:
		return x, true
	case string:
		return sanitizeInlineText(x, 500), true
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			key := sanitizeInlineText(k, 128)
			if key == "" {
				continue
			}
			sv, ok := sanitizeSchemaValue(val, depth+1)
			if !ok {
				continue
			}
			out[key] = sv
		}
		return out, true
	case []any:
		if len(x) > 128 {
			x = x[:128]
		}
		out := make([]any, 0, len(x))
		for _, item := range x {
			sv, ok := sanitizeSchemaValue(item, depth+1)
			if !ok {
				continue
			}
			out = append(out, sv)
		}
		return out, true
	case []string:
		if len(x) > 128 {
			x = x[:128]
		}
		out := make([]any, 0, len(x))
		for _, item := range x {
			out = append(out, sanitizeInlineText(item, 500))
		}
		return out, true
	default:
		return nil, false
	}
}

// parseArgumentObject validates that tool arguments are a JSON object (or
// empty/null, which is treated as an empty object). Arrays and scalars are
// rejected instead of being coerced.
func parseArgumentObject(args json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: got a non-object JSON value", ErrInvalidArguments)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidArguments, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%w: null is not an object", ErrInvalidArguments)
	}
	return obj, nil
}

// checkScopeArgs enforces manifest `scopeArgs` against the active task's
// ScopePolicy. When a tool declares scope arguments, at least one non-empty
// string value must be supplied for those keys and every value must fall
// inside the task's authorized scope (exclusions win).
func checkScopeArgs(task platform.Task, spec plugin.ToolSpec, args map[string]any) error {
	if len(spec.ScopeArgs) == 0 {
		return nil
	}
	values := ScopeTargetValues(spec, args)
	checked := 0
	for _, target := range values {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		ok, reason := platform.EvaluateScope(task.ScopePolicy, target)
		if !ok {
			return fmt.Errorf("%w: %s", ErrScopeDenied, reason)
		}
		checked++
	}
	if checked == 0 {
		return fmt.Errorf("%w: tool %q declares scopeArgs %v and requires at least one non-empty target value", ErrScopeDenied, spec.Name, spec.ScopeArgs)
	}
	return nil
}

// ScopeTargetValues returns the flattened string values supplied for a tool's
// manifest-declared scopeArgs keys. It is shared by the scope gate and the host
// RoE classification so both see the same target set.
func ScopeTargetValues(spec plugin.ToolSpec, args map[string]any) []string {
	if len(spec.ScopeArgs) == 0 || len(args) == 0 {
		return nil
	}
	values := make([]string, 0, len(spec.ScopeArgs))
	for _, key := range spec.ScopeArgs {
		v, ok := args[key]
		if !ok || v == nil {
			continue
		}
		values = append(values, stringValues(v)...)
	}
	return values
}

func stringValues(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			out = append(out, stringValues(item)...)
		}
		return out
	case []string:
		return append([]string(nil), x...)
	default:
		return nil
	}
}
