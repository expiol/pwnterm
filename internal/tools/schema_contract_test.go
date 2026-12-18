package tools

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/types"
)

// This file is a documentation-to-schema contract test for the built-in
// pwnterm-settings skill. It parses the fenced JSON examples in the reference
// docs and checks every documented field, enum value and action against the
// live configure_runtime / configure_engagement schemas and their request
// structs, plus the MCP and settings JSON config structs. It also guards
// against known stale field names and broken SKILL.md reference links.

type contractRuntimeController struct{}

func (contractRuntimeController) ConfigureRuntime(context.Context, RuntimeConfigRequest, types.CanUseToolFunc) (string, error) {
	return "", nil
}

type contractEngagementController struct{}

func (contractEngagementController) ConfigureEngagement(context.Context, EngagementConfigRequest, types.CanUseToolFunc) (string, error) {
	return "", nil
}

func contractToolSchemas(t *testing.T) map[string]types.ToolInputJSONSchema {
	t.Helper()
	runtimeTool := NewConfigureRuntimeTool(contractRuntimeController{})
	if runtimeTool == nil {
		t.Fatal("NewConfigureRuntimeTool() returned nil")
	}
	engagementTool := NewConfigureEngagementTool(contractEngagementController{}, nil)
	if engagementTool == nil {
		t.Fatal("NewConfigureEngagementTool() returned nil")
	}
	return map[string]types.ToolInputJSONSchema{
		toolConfigureRuntime:    runtimeTool.InputSchema(),
		toolConfigureEngagement: engagementTool.InputSchema(),
	}
}

func jsonTagNames(typ reflect.Type) map[string]bool {
	out := make(map[string]bool)
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		out[tag] = true
	}
	return out
}

type docJSONBlock struct {
	line int
	lang string
	body string
}

// extractDocJSONBlocks returns all ```json fenced code blocks in content.
func extractDocJSONBlocks(content string) ([]docJSONBlock, error) {
	lines := strings.Split(content, "\n")
	var blocks []docJSONBlock
	inBlock := false
	lang := ""
	startLine := 0
	var body []string
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if !inBlock {
			if strings.HasPrefix(trimmed, "```") {
				inBlock = true
				lang = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
				startLine = i + 1
				body = nil
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") {
			if lang == "json" {
				blocks = append(blocks, docJSONBlock{line: startLine, lang: lang, body: strings.Join(body, "\n")})
			}
			inBlock = false
			continue
		}
		body = append(body, raw)
	}
	if inBlock {
		return nil, fmt.Errorf("unterminated code fence started at line %d", startLine)
	}
	return blocks, nil
}

func decodeDocJSONObject(t *testing.T, path string, block docJSONBlock) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(block.body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("%s:%d: fenced json block is not valid JSON: %v\n%s", path, block.line, err, block.body)
	}
	if obj == nil {
		t.Fatalf("%s:%d: fenced json block must be a JSON object", path, block.line)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("%s:%d: fenced json block has trailing content after the object", path, block.line)
	}
	return obj
}

type docContract struct {
	path        string
	tool        string
	requestType reflect.Type
}

var contractDocs = []docContract{
	{
		path:        "builtin/pwnterm-settings/references/remote-and-hub.md",
		tool:        toolConfigureRuntime,
		requestType: reflect.TypeOf(RuntimeConfigRequest{}),
	},
	{
		path:        "builtin/pwnterm-settings/references/proxy-and-runtime.md",
		tool:        toolConfigureRuntime,
		requestType: reflect.TypeOf(RuntimeConfigRequest{}),
	},
	{
		path:        "builtin/pwnterm-settings/references/kanban-and-reports.md",
		tool:        toolConfigureEngagement,
		requestType: reflect.TypeOf(EngagementConfigRequest{}),
	},
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func enumValues(t *testing.T, path string, raw any) []string {
	t.Helper()
	switch values := raw.(type) {
	case []string:
		return values
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			s, ok := value.(string)
			if !ok {
				t.Fatalf("%s: schema enum contains non-string value %#v", path, value)
			}
			out = append(out, s)
		}
		return out
	default:
		t.Fatalf("%s: schema enum has unexpected type %T", path, raw)
		return nil
	}
}

func validateSchemaValue(t *testing.T, path string, prop map[string]any, value any) {
	t.Helper()
	if enumRaw, ok := prop["enum"]; ok {
		allowed := enumValues(t, path, enumRaw)
		s, ok := value.(string)
		if !ok {
			t.Fatalf("%s: expected string enum value, got %T", path, value)
		}
		found := false
		for _, candidate := range allowed {
			if candidate == s {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s: documented value %q is not in schema enum %v", path, s, allowed)
		}
	}
	typ, _ := prop["type"].(string)
	switch typ {
	case "", "object":
		if typ == "object" {
			if _, ok := value.(map[string]any); !ok {
				t.Fatalf("%s: expected object, got %T", path, value)
			}
		}
	case "string":
		if _, ok := value.(string); !ok {
			t.Fatalf("%s: expected string, got %T (%v)", path, value, value)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			t.Fatalf("%s: expected boolean, got %T (%v)", path, value, value)
		}
	case "integer":
		n, ok := value.(json.Number)
		if !ok {
			t.Fatalf("%s: expected integer, got %T (%v)", path, value, value)
		}
		if strings.ContainsAny(n.String(), ".eE") {
			t.Fatalf("%s: expected integer, got %q", path, n.String())
		}
		if _, err := strconv.ParseInt(n.String(), 10, 64); err != nil {
			t.Fatalf("%s: expected integer, got %q", path, n.String())
		}
	case "number":
		n, ok := value.(json.Number)
		if !ok {
			t.Fatalf("%s: expected number, got %T (%v)", path, value, value)
		}
		if _, err := strconv.ParseFloat(n.String(), 64); err != nil {
			t.Fatalf("%s: expected number, got %q", path, n.String())
		}
	case "array":
		arr, ok := value.([]any)
		if !ok {
			t.Fatalf("%s: expected array, got %T (%v)", path, value, value)
		}
		items, _ := prop["items"].(map[string]any)
		for i, item := range arr {
			validateSchemaValue(t, fmt.Sprintf("%s[%d]", path, i), items, item)
		}
	default:
		t.Fatalf("%s: unsupported schema type %q", path, typ)
	}
}

func docString(obj map[string]any, key string) (string, bool) {
	raw, ok := obj[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}

var (
	docProxySchemes          = map[string]bool{"socks5": true, "socks5h": true, "http": true, "https": true}
	docCloudAdminPassPattern = regexp.MustCompile(`^[-A-Za-z0-9_.@+=:,/]{8,128}$`)
	docCloudAdminUserPattern = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

func validateDocProxyURL(t *testing.T, path, raw string) {
	t.Helper()
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		t.Fatalf("%s: invalid proxy_url %q: %v", path, raw, err)
	}
	if !docProxySchemes[strings.ToLower(u.Scheme)] {
		t.Fatalf("%s: proxy_url %q uses unsupported scheme %q", path, raw, u.Scheme)
	}
	if u.Host == "" {
		t.Fatalf("%s: proxy_url %q has no host", path, raw)
	}
}

func validateDocHubURL(t *testing.T, path, raw string) {
	t.Helper()
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		t.Fatalf("%s: invalid remote_hub_url %q: %v", path, raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
	case "http", "ws":
		t.Fatalf("%s: remote_hub_url %q should use TLS (https/wss) in documentation examples", path, raw)
	default:
		t.Fatalf("%s: remote_hub_url %q has unsupported scheme %q", path, raw, u.Scheme)
	}
	if u.Host == "" {
		t.Fatalf("%s: remote_hub_url %q has no host", path, raw)
	}
}

func validateDocTLSFingerprint(t *testing.T, path, raw string) {
	t.Helper()
	pin := strings.ToLower(strings.TrimSpace(raw))
	pin = strings.TrimPrefix(pin, "sha256:")
	pin = strings.ReplaceAll(pin, ":", "")
	if pin == "" {
		return
	}
	if len(pin) != 64 {
		t.Fatalf("%s: remote_hub_pin %q is not a 64-hex SHA-256 fingerprint", path, raw)
	}
	if _, err := hex.DecodeString(pin); err != nil {
		t.Fatalf("%s: remote_hub_pin %q is not hex: %v", path, raw, err)
	}
}

func validateDocCloudHost(t *testing.T, path, raw string) {
	t.Helper()
	host := strings.TrimSpace(raw)
	if host == "" {
		t.Fatalf("%s: cloud_ssh_host must not be empty", path)
	}
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\n;&|`$()") {
		t.Fatalf("%s: cloud_ssh_host %q would be rejected by deploy validation", path, raw)
	}
}

func validateDocPublicHost(t *testing.T, path, raw string) {
	t.Helper()
	host := strings.TrimSpace(raw)
	if host == "" {
		t.Fatalf("%s: cloud_domain must not be empty", path)
	}
	if net.ParseIP(host) != nil {
		return
	}
	if strings.Contains(host, ":") || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		t.Fatalf("%s: cloud_domain %q is not a valid host", path, raw)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			t.Fatalf("%s: cloud_domain %q has an invalid label", path, raw)
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			t.Fatalf("%s: cloud_domain %q has invalid character %q", path, raw, r)
		}
	}
}

func validateDocNotifyEvents(t *testing.T, path string, raw any) {
	t.Helper()
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("%s: notify_events must be an array", path)
	}
	allowed := map[string]bool{
		"all":                        true,
		"*":                          true,
		platform.NotifyEventFinding:  true,
		platform.NotifyEventApproval: true,
		platform.NotifyEventReport:   true,
		platform.NotifyEventTask:     true,
	}
	for i, item := range arr {
		event, ok := item.(string)
		if !ok {
			t.Fatalf("%s[%d]: notify event must be a string", path, i)
		}
		if !allowed[strings.ToLower(strings.TrimSpace(event))] {
			t.Fatalf("%s[%d]: unknown notify event %q", path, i, event)
		}
	}
}

func validateDocToolRequestBlock(t *testing.T, dc docContract, block docJSONBlock, obj map[string]any, schema types.ToolInputJSONSchema, requestTags map[string]bool) {
	t.Helper()
	path := fmt.Sprintf("%s:%d", dc.path, block.line)
	for _, key := range sortedKeys(obj) {
		prop, ok := schema.Properties[key]
		if !ok {
			t.Fatalf("%s: documented field %q does not exist in %s input schema", path, key, dc.tool)
		}
		if !requestTags[key] {
			t.Fatalf("%s: documented field %q is missing from %s request struct JSON tags", path, key, dc.requestType)
		}
		validateSchemaValue(t, path+"."+key, prop, obj[key])
		switch key {
		case "proxy_url":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				validateDocProxyURL(t, path+".proxy_url", s)
			}
		case "notify_events":
			validateDocNotifyEvents(t, path+".notify_events", obj[key])
		case "notify_url":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				u, err := url.Parse(s)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					t.Fatalf("%s: notify_url %q must be an absolute http(s) URL", path, s)
				}
			}
		case "remote_hub_url":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				validateDocHubURL(t, path+".remote_hub_url", s)
			}
		case "remote_hub_pin":
			if s, ok := objString(obj, key); ok {
				validateDocTLSFingerprint(t, path+".remote_hub_pin", s)
			}
		case "remote_runtime_id":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				if err := platform.ValidateRuntimeID(s); err != nil {
					t.Fatalf("%s: remote_runtime_id %q is invalid: %v", path, s, err)
				}
			}
		case "cloud_ssh_host":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				validateDocCloudHost(t, path+".cloud_ssh_host", s)
			}
		case "cloud_admin_user":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				if !docCloudAdminUserPattern.MatchString(s) {
					t.Fatalf("%s: cloud_admin_user %q must match [a-z0-9_-]+", path, s)
				}
			}
		case "cloud_admin_pass":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				if !docCloudAdminPassPattern.MatchString(s) {
					t.Fatalf("%s: cloud_admin_pass %q violates deploy password rules", path, s)
				}
			}
		case "cloud_domain":
			if s, ok := objString(obj, key); ok && strings.TrimSpace(s) != "" {
				validateDocPublicHost(t, path+".cloud_domain", s)
			}
		}
	}

	// Action-specific required-field contracts mirroring the runtime dispatch.
	action, _ := docString(obj, "action")
	proxyAction, _ := docString(obj, "proxy_action")
	notifyAction, _ := docString(obj, "notify_action")
	remoteAction, _ := docString(obj, "remote_action")
	switch action {
	case "proxy":
		// proxy_action may be omitted when proxy_url is present.
		if proxyAction == "" && objStringMissing(obj, "proxy_url") {
			t.Fatalf("%s: action=proxy requires proxy_action or proxy_url", path)
		}
	case "notify":
		if notifyAction == "" {
			t.Fatalf("%s: action=notify requires notify_action", path)
		}
	case "remote":
		if remoteAction == "" {
			t.Fatalf("%s: action=remote requires remote_action", path)
		}
	case "switch":
		if objStringMissing(obj, "task_id") {
			t.Fatalf("%s: action=switch requires task_id", path)
		}
	case "subtask":
		if objStringMissing(obj, "goal") && objStringMissing(obj, "name") {
			t.Fatalf("%s: action=subtask requires goal or name", path)
		}
	case "comment":
		if objStringMissing(obj, "comment") {
			t.Fatalf("%s: action=comment requires comment", path)
		}
	}
	switch proxyAction {
	case "set", "probe":
		if objStringMissing(obj, "proxy_url") {
			t.Fatalf("%s: proxy_action=%s requires proxy_url", path, proxyAction)
		}
	}
	switch notifyAction {
	case "add":
		if objStringMissing(obj, "notify_name") || objStringMissing(obj, "notify_url") {
			t.Fatalf("%s: notify_action=add requires notify_name and notify_url", path)
		}
	case "remove":
		if objStringMissing(obj, "notify_id") {
			t.Fatalf("%s: notify_action=remove requires notify_id", path)
		}
	}
	switch remoteAction {
	case "connect":
		if objStringMissing(obj, "remote_hub_url") || objStringMissing(obj, "remote_hub_token") {
			t.Fatalf("%s: remote_action=connect requires remote_hub_url and remote_hub_token", path)
		}
	case "deploy":
		if objStringMissing(obj, "cloud_ssh_host") {
			t.Fatalf("%s: remote_action=deploy requires cloud_ssh_host", path)
		}
	}
	if raw, ok := obj["cloud_ssh_port"]; ok {
		validateDocPort(t, path+".cloud_ssh_port", raw)
	}
	if raw, ok := obj["cloud_listen_port"]; ok {
		validateDocPort(t, path+".cloud_listen_port", raw)
	}
	if raw, ok := obj["context_window"]; ok {
		if n, ok := raw.(json.Number); ok {
			v, err := strconv.ParseInt(n.String(), 10, 64)
			if err != nil || v < 0 || (v > 0 && v < 2048) {
				t.Fatalf("%s: context_window %q must be 0 or at least 2048", path, n.String())
			}
		}
	}
}

func objString(obj map[string]any, key string) (string, bool) {
	raw, ok := obj[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}

func objStringMissing(obj map[string]any, key string) bool {
	s, ok := objString(obj, key)
	return !ok || strings.TrimSpace(s) == ""
}

func validateDocPort(t *testing.T, path string, raw any) {
	t.Helper()
	n, ok := raw.(json.Number)
	if !ok {
		t.Fatalf("%s: port must be an integer, got %T", path, raw)
	}
	v, err := strconv.Atoi(n.String())
	if err != nil || v < 1 || v > 65535 {
		t.Fatalf("%s: port %q must be in 1..65535", path, n.String())
	}
}

var docMCPOAuthFields = jsonTagNames(reflect.TypeOf(mcp.McpOAuthConfig{}))

func docMCPTransportType(t *testing.T, path, transport string) reflect.Type {
	t.Helper()
	switch transport {
	case "", "stdio":
		return reflect.TypeOf(mcp.McpStdioServerConfig{})
	case "sse":
		return reflect.TypeOf(mcp.McpSSEServerConfig{})
	case "http":
		return reflect.TypeOf(mcp.McpHTTPServerConfig{})
	case "ws":
		return reflect.TypeOf(mcp.McpWebSocketServerConfig{})
	case "sse-ide":
		return reflect.TypeOf(mcp.McpSSEIDEServerConfig{})
	case "ws-ide":
		return reflect.TypeOf(mcp.McpWebSocketIDEServerConfig{})
	case "sdk":
		return reflect.TypeOf(mcp.McpSdkServerConfig{})
	case "claudeai-proxy":
		return reflect.TypeOf(mcp.McpClaudeAIProxyServerConfig{})
	default:
		t.Fatalf("%s: unknown MCP transport type %q", path, transport)
		return nil
	}
}

func validateDocMCPBlock(t *testing.T, path string, obj map[string]any) {
	t.Helper()
	topLevelTags := jsonTagNames(reflect.TypeOf(mcp.McpJsonConfig{}))
	if !topLevelTags["mcpServers"] {
		t.Fatal("mcp.McpJsonConfig no longer exposes mcpServers json tag")
	}
	for _, key := range sortedKeys(obj) {
		if !topLevelTags[key] {
			t.Fatalf("%s: top-level MCP config key %q is not in mcp.McpJsonConfig", path, key)
		}
	}
	serversRaw, ok := obj["mcpServers"]
	if !ok {
		t.Fatalf("%s: MCP config example must define mcpServers", path)
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok || len(servers) == 0 {
		t.Fatalf("%s: mcpServers must be a non-empty object", path)
	}
	for _, name := range sortedStrings(servers) {
		rawServer, ok := servers[name].(map[string]any)
		if !ok {
			t.Fatalf("%s: mcpServers.%s must be an object", path, name)
		}
		transport := ""
		if rawType, ok := rawServer["type"]; ok {
			s, ok := rawType.(string)
			if !ok {
				t.Fatalf("%s: mcpServers.%s.type must be a string", path, name)
			}
			transport = s
		}
		typ := docMCPTransportType(t, path, transport)
		allowedFields := jsonTagNames(typ)
		for _, key := range sortedKeys(rawServer) {
			if key == "oauth" {
				if !allowedFields["oauth"] {
					t.Fatalf("%s: mcpServers.%s: oauth is not valid for transport %q", path, name, transport)
				}
				oauth, ok := rawServer["oauth"].(map[string]any)
				if !ok {
					t.Fatalf("%s: mcpServers.%s.oauth must be an object", path, name)
				}
				for _, oauthKey := range sortedKeys(oauth) {
					if !docMCPOAuthFields[oauthKey] {
						t.Fatalf("%s: mcpServers.%s.oauth.%s is not in mcp.McpOAuthConfig", path, name, oauthKey)
					}
				}
				continue
			}
			if !allowedFields[key] {
				t.Fatalf("%s: mcpServers.%s.%s is not a field of %s", path, name, key, typ)
			}
		}
		rawBytes, err := json.Marshal(rawServer)
		if err != nil {
			t.Fatalf("%s: could not marshal mcpServers.%s: %v", path, name, err)
		}
		cfg, err := mcp.ParseServerConfig(rawBytes)
		if err != nil {
			t.Fatalf("%s: mcpServers.%s failed mcp.ParseServerConfig: %v", path, name, err)
		}
		if validationErrs := mcp.ValidateConfig(name, cfg); len(validationErrs) > 0 {
			t.Fatalf("%s: mcpServers.%s failed mcp.ValidateConfig: %+v", path, name, validationErrs)
		}
	}
}

func validateDocSettingsBlock(t *testing.T, path string, obj map[string]any) {
	t.Helper()
	validateSettingsStruct(t, path, obj, reflect.TypeOf(settings.Config{}))
}

func validateSettingsStruct(t *testing.T, path string, obj map[string]any, typ reflect.Type) {
	t.Helper()
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		t.Fatalf("%s: %s is not a struct", path, typ)
	}
	fields := make(map[string]reflect.Type)
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := strings.Split(field.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		fields[tag] = field.Type
	}
	for _, key := range sortedKeys(obj) {
		fieldType, ok := fields[key]
		if !ok {
			t.Fatalf("%s: documented config key %q is not a field of %s", path, key, typ)
		}
		value := obj[key]
		for fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		if fieldType.Kind() == reflect.Struct {
			nested, ok := value.(map[string]any)
			if !ok {
				t.Fatalf("%s.%s: expected object, got %T", path, key, value)
			}
			validateSettingsStruct(t, path+"."+key, nested, fieldType)
			continue
		}
		switch fieldType.Kind() {
		case reflect.String:
			if _, ok := value.(string); !ok {
				t.Fatalf("%s.%s: expected string, got %T", path, key, value)
			}
		case reflect.Bool:
			if _, ok := value.(bool); !ok {
				t.Fatalf("%s.%s: expected bool, got %T", path, key, value)
			}
		case reflect.Int, reflect.Int64:
			n, ok := value.(json.Number)
			if !ok || strings.ContainsAny(n.String(), ".eE") {
				t.Fatalf("%s.%s: expected integer, got %v", path, key, value)
			}
		case reflect.Slice:
			if _, ok := value.([]any); !ok {
				t.Fatalf("%s.%s: expected array, got %T", path, key, value)
			}
		default:
			t.Fatalf("%s.%s: unsupported config field kind %s", path, key, fieldType.Kind())
		}
	}
}

func sortedStrings(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestBuiltinReferenceJSONExamplesMatchSchemas(t *testing.T) {
	schemas := contractToolSchemas(t)
	for _, dc := range contractDocs {
		content, err := embeddedSkillsFS.ReadFile(dc.path)
		if err != nil {
			t.Fatalf("read embedded doc %s: %v", dc.path, err)
		}
		blocks, err := extractDocJSONBlocks(string(content))
		if err != nil {
			t.Fatalf("%s: %v", dc.path, err)
		}
		if len(blocks) == 0 {
			t.Fatalf("%s: no fenced json examples found", dc.path)
		}
		schema := schemas[dc.tool]
		requestTags := jsonTagNames(dc.requestType)
		for _, block := range blocks {
			obj := decodeDocJSONObject(t, dc.path, block)
			if len(obj) == 0 {
				t.Fatalf("%s:%d: empty JSON example object", dc.path, block.line)
			}
			// JSON examples may also document the MCP config file or the
			// persisted config.json shape; validate those against their own
			// config structs instead of the tool schemas.
			if _, isMCP := obj["mcpServers"]; isMCP {
				validateDocMCPBlock(t, fmt.Sprintf("%s:%d", dc.path, block.line), obj)
				continue
			}
			if _, isSettings := obj["proxy"]; isSettings {
				validateDocSettingsBlock(t, fmt.Sprintf("%s:%d", dc.path, block.line), obj)
				continue
			}
			validateDocToolRequestBlock(t, dc, block, obj, schema, requestTags)
		}
	}
}

func TestConfigureToolSchemasMatchRequestStructs(t *testing.T) {
	schemas := contractToolSchemas(t)
	cases := []struct {
		tool string
		typ  reflect.Type
	}{
		{toolConfigureRuntime, reflect.TypeOf(RuntimeConfigRequest{})},
		{toolConfigureEngagement, reflect.TypeOf(EngagementConfigRequest{})},
	}
	for _, tc := range cases {
		schema := schemas[tc.tool]
		tags := jsonTagNames(tc.typ)
		for tag := range tags {
			if _, ok := schema.Properties[tag]; !ok {
				t.Errorf("%s: request struct JSON tag %q is missing from input schema", tc.tool, tag)
			}
		}
		for field := range schema.Properties {
			if !tags[field] {
				t.Errorf("%s: input schema field %q is missing from %s JSON tags", tc.tool, field, tc.typ)
			}
		}
	}
}

// TestBuiltinReferenceJSONExamplesCoverAllToolSchemaFields ensures the
// reference docs demonstrate every field accepted by the configure tools. A
// new schema field therefore requires a documentation example update.
func TestBuiltinReferenceJSONExamplesCoverAllToolSchemaFields(t *testing.T) {
	schemas := contractToolSchemas(t)
	covered := map[string]map[string]bool{
		toolConfigureRuntime:    {},
		toolConfigureEngagement: {},
	}
	for _, dc := range contractDocs {
		content, err := embeddedSkillsFS.ReadFile(dc.path)
		if err != nil {
			t.Fatalf("read embedded doc %s: %v", dc.path, err)
		}
		blocks, err := extractDocJSONBlocks(string(content))
		if err != nil {
			t.Fatalf("%s: %v", dc.path, err)
		}
		for _, block := range blocks {
			obj := decodeDocJSONObject(t, dc.path, block)
			if _, isMCP := obj["mcpServers"]; isMCP {
				continue
			}
			if _, isSettings := obj["proxy"]; isSettings {
				// The persisted config.json example is not a tool request.
				continue
			}
			for key := range obj {
				covered[dc.tool][key] = true
			}
		}
	}
	for _, tool := range []string{toolConfigureRuntime, toolConfigureEngagement} {
		var missing []string
		for field := range schemas[tool].Properties {
			if !covered[tool][field] {
				missing = append(missing, field)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s schema fields are not documented in any fenced JSON example: %s", tool, strings.Join(missing, ", "))
		}
	}
}

func TestBuiltinSkillReferencesResolve(t *testing.T) {
	refPattern := regexp.MustCompile(`references/[A-Za-z0-9][A-Za-z0-9._/-]*\.md`)
	entries, err := embeddedSkillsFS.ReadDir("builtin")
	if err != nil {
		t.Fatalf("read builtin skills: %v", err)
	}
	skillCount := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		skillCount++
		skillDir := "builtin/" + entry.Name()
		skillPath := skillDir + "/SKILL.md"
		data, err := embeddedSkillsFS.ReadFile(skillPath)
		if err != nil {
			t.Fatalf("builtin skill %s has no readable SKILL.md: %v", skillDir, err)
		}
		matches := refPattern.FindAllString(string(data), -1)
		listed := make(map[string]bool)
		for _, ref := range matches {
			listed[ref] = true
			if _, err := embeddedSkillsFS.ReadFile(skillDir + "/" + ref); err != nil {
				t.Errorf("%s references %q, but that file does not exist: %v", skillPath, ref, err)
			}
		}
		// Every reference file shipped with a skill must be linked from its
		// SKILL.md so progressive loading never hides a reference.
		refDir := skillDir + "/references"
		refEntries, err := embeddedSkillsFS.ReadDir(refDir)
		if err != nil {
			continue
		}
		for _, refEntry := range refEntries {
			if refEntry.IsDir() || !strings.HasSuffix(refEntry.Name(), ".md") {
				continue
			}
			rel := "references/" + refEntry.Name()
			if !listed[rel] {
				t.Errorf("%s/%s exists but is not referenced from %s", skillDir, rel, skillPath)
			}
		}
	}
	if skillCount == 0 {
		t.Fatal("no builtin skills found under builtin/")
	}
}

func TestSettingsDocsDoNotContainStaleIdentifiers(t *testing.T) {
	docs := []string{
		"builtin/pwnterm-settings/SKILL.md",
		"builtin/pwnterm-settings/references/remote-and-hub.md",
		"builtin/pwnterm-settings/references/proxy-and-runtime.md",
		"builtin/pwnterm-settings/references/kanban-and-reports.md",
	}
	stale := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"old hub_url field", regexp.MustCompile(`(?i)\bhub_url\b`)},
		{"old hub_runtime_token field", regexp.MustCompile(`(?i)\bhub_runtime_token\b`)},
		{"old hub_tls_fingerprint field", regexp.MustCompile(`(?i)\bhub_tls_fingerprint\b`)},
		{"old runtime_name field", regexp.MustCompile(`(?i)\bruntime_name\b`)},
		{"old hub_save field", regexp.MustCompile(`(?i)\bhub_save\b`)},
		{"old cloud_ssh_key_path field", regexp.MustCompile(`(?i)\bcloud_ssh_key_path\b`)},
		{"old cloud_listen_addr field", regexp.MustCompile(`(?i)\bcloud_listen_addr\b`)},
		{"old cloud_public_url field", regexp.MustCompile(`(?i)\bcloud_public_url\b`)},
		{"old retry_enabled field", regexp.MustCompile(`(?i)\bretry_enabled\b`)},
		{"old fallbacks field on configure_runtime", regexp.MustCompile(`(?i)\bfallbacks\b`)},
		{"old notify_webhook_url field", regexp.MustCompile(`(?i)\bnotify_webhook_url\b`)},
		{"old notify_min_severity field", regexp.MustCompile(`(?i)\bnotify_min_severity\b`)},
		{"old notify_on_approval field", regexp.MustCompile(`(?i)\bnotify_on_approval\b`)},
		{"old mcp_action field", regexp.MustCompile(`(?i)\bmcp_action\b`)},
		{"old mcp_name field", regexp.MustCompile(`(?i)\bmcp_name\b`)},
		{"old mcp_type field", regexp.MustCompile(`(?i)\bmcp_type\b`)},
		{"old mcp_command field", regexp.MustCompile(`(?i)\bmcp_command\b`)},
		{"old mcp_args field", regexp.MustCompile(`(?i)\bmcp_args\b`)},
		{"old export_report action", regexp.MustCompile(`(?i)\bexport_report\b`)},
		{"old context_chars field", regexp.MustCompile(`(?i)\bcontext_chars\b`)},
		{"old recon_complete milestone", regexp.MustCompile(`(?i)\brecon_complete\b`)},
		{"old finding_verified milestone", regexp.MustCompile(`(?i)\bfinding_verified\b`)},
		{"old ready_for_review milestone", regexp.MustCompile(`(?i)\bready_for_review\b`)},
		{"old BatchMode SSH option", regexp.MustCompile(`(?i)\bBatchMode\b`)},
		{"old ~/.pwnterm-hub TLS path", regexp.MustCompile(`(?i)\.pwnterm-hub\b`)},
		{"old action=configure", regexp.MustCompile(`(?i)["']?action["']?\s*[:=]\s*["']configure["']`)},
	}
	for _, docPath := range docs {
		data, err := embeddedSkillsFS.ReadFile(docPath)
		if err != nil {
			t.Fatalf("read embedded doc %s: %v", docPath, err)
		}
		text := string(data)
		for _, staleItem := range stale {
			loc := staleItem.re.FindStringIndex(text)
			if loc == nil {
				continue
			}
			line := 1 + strings.Count(text[:loc[0]], "\n")
			t.Errorf("%s:%d still contains %s: %q", docPath, line, staleItem.name, staleItem.re.FindString(text))
		}
	}
}
