package mcplauncher

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// transport is the minimal MCP JSON-RPC transport both stdio and HTTP
// implementations satisfy. Implementations must never retry a request: every
// Call can result in at most one request reaching the server.
type transport interface {
	Call(ctx context.Context, method string, params any, result any) error
	Notify(ctx context.Context, method string, params any) error
	Dead() bool
	Close()
}

// rpcRequest is a JSON-RPC 2.0 request/notification envelope.
type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      *int64 `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// rpcErrorPayload is the JSON-RPC error object.
type rpcErrorPayload struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rpcEnvelope is a permissive inbound JSON-RPC 2.0 frame. Response ids are
// kept raw so both numeric ids and (for robustness) string ids can be matched.
type rpcEnvelope struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      json.RawMessage  `json:"id"`
	Method  string           `json:"method"`
	Params  json.RawMessage  `json:"params"`
	Result  json.RawMessage  `json:"result"`
	Error   *rpcErrorPayload `json:"error"`
}

// rpcResponse is delivered to the pending caller of one request.
type rpcResponse struct {
	result json.RawMessage
	err    error
}

// requestID parses a response id as an integer request id. It reports ok=false
// for null/missing/non-numeric ids (server notifications or unsolicited
// responses), which the transport ignores.
func requestID(raw json.RawMessage) (int64, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	var id int64
	if err := json.Unmarshal(raw, &id); err != nil {
		return 0, false
	}
	return id, true
}

// newRPCRequest builds a request with an explicit id or a notification (id nil).
func newRPCRequest(id *int64, method string, params any) rpcRequest {
	return rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}
}

// rawMCPTool is the subset of an MCP tools/list entry that the launcher reads.
// annotations/readOnlyHint are intentionally NOT decoded: server-side hints are
// never trusted; only the manifest `tools[].readOnly/risk` declaration decides
// exposure.
type rawMCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// rawToolsListResult is the tools/list result envelope.
type rawToolsListResult struct {
	Tools []rawMCPTool `json:"tools"`
}

// rawMCPContent is one content block of a tools/call result. Only text blocks
// are surfaced to the model; non-text blocks are represented by a stable
// placeholder so binary payloads never enter the context.
type rawMCPContent struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	MimeType string `json:"mimeType"`
	Data     string `json:"data"`
}

// rawToolCallResult is the tools/call result envelope.
type rawToolCallResult struct {
	Content           []rawMCPContent `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

// flattenToolCallResult turns the MCP tools/call result into plain text.
func flattenToolCallResult(raw json.RawMessage) (rawToolCallResult, error) {
	var res rawToolCallResult
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &res); err != nil {
			return rawToolCallResult{}, fmt.Errorf("%w: tools/call result is not an MCP content envelope", ErrProtocol)
		}
	}
	return res, nil
}

// toolCallText flattens the MCP content blocks into text, preserving every text
// block in order. Non-text blocks become a short placeholder (never raw data).
func toolCallText(res rawToolCallResult) string {
	parts := make([]string, 0, len(res.Content)+1)
	for _, block := range res.Content {
		switch block.Type {
		case "text":
			parts = append(parts, block.Text)
		case "":
			if block.Text != "" {
				parts = append(parts, block.Text)
			}
		default:
			mime := sanitizeInlineText(block.MimeType, 80)
			if mime == "" {
				mime = block.Type
			} else {
				mime = block.Type + "/" + mime
			}
			parts = append(parts, "[non-text MCP content omitted: "+sanitizeInlineText(mime, 80)+"]")
		}
	}
	if len(parts) == 0 && len(res.StructuredContent) > 0 {
		parts = append(parts, string(res.StructuredContent))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n")
}
