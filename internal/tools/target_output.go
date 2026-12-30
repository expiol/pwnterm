package tools

import "strings"

// IsTargetFacingToolName reports whether a tool can return content derived from
// a target (network response, browser DOM, session output, captured traffic,
// plugin/C2 callback, etc.). The engine fences these outputs before they enter
// the model context and the taint guard uses the same classification.
func IsTargetFacingToolName(name string) bool {
	switch strings.TrimSpace(name) {
	case "Bash", "WebFetch",
		"http_request", "raw_http_request", "http_race_probe", "request_mutator",
		"browser", "browser_agent", "traffic_search", "traffic_replay_matrix",
		"js_recon", "openapi_diff", "oast_allocate", "oast_poll",
		"session_open", "session_send", "session_read", "session_exec",
		"listener_open", "listener_list", "listener_close",
		"run_oracle", "sync_recon", "ws_probe", "identity_session", "id_flow_graph",
		"read_artifact_slice":
		return true
	}
	return strings.HasPrefix(name, "mcp__") || strings.HasPrefix(name, "c2_")
}
