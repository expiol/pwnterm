package c2ref

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// c2-caldera is a real, pure standard-library REST client for the MITRE
// Caldera API v2 (see https://github.com/apache/caldera, app/api/v2/handlers):
//
//	list_sessions   GET  /api/v2/agents
//	list_listeners  GET  /api/v2/contactlist           (Caldera "contacts" are
//	                                                    the closest analogue to
//	                                                    C2 listeners; the v2
//	                                                    API does not expose bind
//	                                                    addresses)
//	list_operations GET  /api/v2/operations
//	task_execute    commandKind "shell" (default): create an ad-hoc operation
//	                and add a potential link pinned to the exact agent paw:
//	                  POST /api/v2/operations
//	                  POST /api/v2/operations/{id}/potential-links
//	                commandKind "ability": validate GET /api/v2/abilities, find
//	                or create an adversary containing the ability (POST
//	                /api/v2/adversaries), then POST /api/v2/operations with
//	                adversary_id + the agent's group (group-scoped — Caldera
//	                operations target by group, not paw).
//	task_output     shell:   GET /api/v2/operations/{op}/links/{link} (+/result)
//	                ability: GET /api/v2/operations/{op} + POST .../report
//	task_stop       GET /api/v2/operations/{op}, then PATCH {"state":"finished"}
//
// Auth: the `KEY` header from CALDERA_API_KEY (an env: secret declared in
// permissions.secrets). Endpoint: CALDERA_URL, or http://<the single
// permissions.network entry>; any explicit URL must be inside the injected
// PWNTERM_C2_NETWORK allowlist. No credentials are ever put in URLs, frames,
// logs or error messages.
const (
	calderaAPIBase    = "/api/v2"
	calderaTimeLayout = "2006-01-02 15:04:05"
)

type calderaAdapter struct {
	id     string
	target *apiTarget
}

func newCalderaAdapter(pluginID string) (*calderaAdapter, error) {
	apiKey := envLookup("CALDERA_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("c2-caldera: CALDERA_API_KEY is not set; declare env:CALDERA_API_KEY in permissions.secrets")
	}
	target, err := newAPITarget("c2-caldera", "CALDERA_URL", map[string]string{"KEY": apiKey})
	if err != nil {
		return nil, err
	}
	return &calderaAdapter{id: pluginID, target: target}, nil
}

func (a *calderaAdapter) ID() string       { return a.id }
func (a *calderaAdapter) Provider() string { return "caldera" }
func (a *calderaAdapter) Version() string  { return AdapterVersion }
func (a *calderaAdapter) Operations() []string {
	return append([]string(nil), c2protocol.Operations()...)
}

type calderaAgent struct {
	Paw          string                     `json:"paw"`
	Host         string                     `json:"host"`
	Hostname     string                     `json:"hostname"`
	HostIPAddrs  []string                   `json:"host_ip_addrs"`
	Platform     string                     `json:"platform"`
	Architecture string                     `json:"architecture"`
	Username     string                     `json:"username"`
	Privilege    string                     `json:"privilege"`
	Group        string                     `json:"group"`
	LastSeen     string                     `json:"last_seen"`
	Trusted      *bool                      `json:"trusted"`
	Contact      string                     `json:"contact"`
	Executors    map[string]json.RawMessage `json:"executors"`
}

type calderaContact struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type calderaAdversary struct {
	AdversaryID    string   `json:"adversary_id"`
	Name           string   `json:"name"`
	AtomicOrdering []string `json:"atomic_ordering"`
}

type calderaAbility struct {
	AbilityID string `json:"ability_id"`
	Name      string `json:"name"`
}

type calderaLinksDisplay struct {
	ID      string `json:"id"`
	Paw     string `json:"paw"`
	Status  int    `json:"status"`
	Command string `json:"command"`
	Host    string `json:"host"`
	Output  string `json:"output"`
}

type calderaOperation struct {
	ID        string                `json:"id"`
	Name      string                `json:"name"`
	State     string                `json:"state"`
	Start     string                `json:"start"`
	Finish    string                `json:"finish"`
	Chain     []calderaLinksDisplay `json:"chain"`
	HostGroup []calderaAgent        `json:"host_group"`
}

func normalizeCalderaTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if t, err := time.Parse(calderaTimeLayout, raw); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return sanitizeTimestamp(raw)
}

func (a *calderaAdapter) Handle(ctx context.Context, method string, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	switch method {
	case c2protocol.MethodListSessions:
		return a.listSessions(ctx, params)
	case c2protocol.MethodListListeners:
		return a.listListeners(ctx, params)
	case c2protocol.MethodListOperations:
		return a.listOperations(ctx, params)
	case c2protocol.MethodTaskExecute:
		return a.taskExecute(ctx, params)
	case c2protocol.MethodTaskOutput:
		return a.taskOutput(ctx, params)
	case c2protocol.MethodTaskStop:
		return a.taskStop(ctx, params)
	default:
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeMethodNotFound, "method_not_found", "unknown method")
	}
}

func (a *calderaAdapter) listSessions(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.ListParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("list_sessions params are not valid JSON")
	}
	items, rpcErr := a.target.getList(ctx, calderaAPIBase+"/agents", p.Limit)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	sessions := make([]c2protocol.Session, 0, len(items))
	for _, raw := range items {
		var ag calderaAgent
		if err := json.Unmarshal(raw, &ag); err != nil || strings.TrimSpace(ag.Paw) == "" {
			continue
		}
		status := "untrusted"
		if ag.Trusted != nil && *ag.Trusted {
			status = "alive"
		}
		host := ag.Host
		if host == "" {
			host = ag.Hostname
		}
		provider := "caldera"
		sessions = append(sessions, c2protocol.SanitizeSession(c2protocol.Session{
			ID: ag.Paw, Target: host, Session: ag.Paw, Status: status,
			LastSeen: normalizeCalderaTime(ag.LastSeen), Provider: provider,
			Platform: ag.Platform, Hostname: host, Username: ag.Username, Group: ag.Group,
		}))
	}
	return listEnvelope(p, c2protocol.ListSessionsData{Sessions: sessions}), nil
}

func (a *calderaAdapter) listListeners(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.ListParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("list_listeners params are not valid JSON")
	}
	items, rpcErr := a.target.getList(ctx, calderaAPIBase+"/contactlist", p.Limit)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	listeners := make([]c2protocol.Listener, 0, len(items))
	for _, raw := range items {
		var c calderaContact
		if err := json.Unmarshal(raw, &c); err != nil || strings.TrimSpace(c.Name) == "" {
			continue
		}
		listeners = append(listeners, c2protocol.SanitizeListener(c2protocol.Listener{
			ID: "contact:" + c.Name, Target: a.target.base.Host, Address: a.target.base.Host,
			Protocol: c.Name, Status: "configured",
		}))
	}
	return listEnvelope(p, c2protocol.ListListenersData{Listeners: listeners}), nil
}

func (a *calderaAdapter) listOperations(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.ListParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("list_operations params are not valid JSON")
	}
	items, rpcErr := a.target.getList(ctx, calderaAPIBase+"/operations", p.Limit)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	ops := make([]c2protocol.Operation, 0, len(items))
	for _, raw := range items {
		var op calderaOperation
		if err := json.Unmarshal(raw, &op); err != nil || strings.TrimSpace(op.ID) == "" {
			continue
		}
		out := c2protocol.Operation{
			ID: op.ID, Name: op.Name, Status: op.State,
			StartedAt: normalizeCalderaTime(op.Start), CompletedAt: normalizeCalderaTime(op.Finish),
		}
		for _, ag := range op.HostGroup {
			if strings.TrimSpace(ag.Host) != "" {
				out.Target = ag.Host
			}
			if strings.TrimSpace(ag.Paw) != "" {
				out.SessionID = ag.Paw
			}
			if out.Target != "" || out.SessionID != "" {
				break
			}
		}
		ops = append(ops, c2protocol.SanitizeOperation(out))
	}
	return listEnvelope(p, c2protocol.ListOperationsData{Operations: ops}), nil
}

// calderaPathEscape escapes one provider id segment.
func calderaPathEscape(id string) string { return url.PathEscape(strings.TrimSpace(id)) }

func (a *calderaAdapter) getAgent(ctx context.Context, paw string) (calderaAgent, *c2protocol.RPCError) {
	paw = strings.TrimSpace(paw)
	if paw == "" {
		return calderaAgent{}, invalidParams("sessionId is required")
	}
	body, rpcErr := a.target.do(ctx, http.MethodGet, calderaAPIBase+"/agents/"+calderaPathEscape(paw), nil, nil)
	if rpcErr != nil {
		if rpcErr.Data != nil && rpcErr.Data.ErrorCode == "not_found" {
			return calderaAgent{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "session_not_found",
				"Caldera agent "+c2protocol.SanitizeSingleLine(paw, 80)+" does not exist")
		}
		return calderaAgent{}, rpcErr
	}
	var ag calderaAgent
	if err := json.Unmarshal(body, &ag); err != nil || strings.TrimSpace(ag.Paw) == "" {
		return calderaAgent{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: agent response was not a Caldera agent object")
	}
	return ag, nil
}

func (a *calderaAdapter) taskExecute(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskExecuteParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_execute params are not valid JSON")
	}
	if p.CommandHash == "" {
		p.CommandHash = c2protocol.CanonicalCommandHash(p.CommandKind, p.OperationID, p.Command, p.Args, p.TimeoutSec)
	}
	if err := c2protocol.ValidateExecute(&p); err != nil {
		return c2protocol.Envelope{}, invalidParams(err.Error())
	}
	kind := strings.ToLower(strings.TrimSpace(p.CommandKind))
	switch kind {
	case "", "shell", "sh", "cmd", "powershell", "psh":
		return a.executeShell(ctx, p, kind)
	case "ability", "abilities":
		return a.executeAbility(ctx, p)
	default:
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "unsupported_command_kind",
			"c2-caldera supports commandKind shell|ability; got "+c2protocol.SanitizeSingleLine(kind, 40))
	}
}

func calderaExecutorName(ag calderaAgent, kind string) (string, error) {
	has := func(name string) bool { _, ok := ag.Executors[name]; return ok }
	switch kind {
	case "sh", "cmd", "powershell", "psh":
		if has(kind) {
			return kind, nil
		}
		return "", fmt.Errorf("agent %s has no %q executor", c2protocol.SanitizeSingleLine(ag.Paw, 60), kind)
	case "shell", "":
		for _, cand := range []string{"sh", "bash", "zsh", "pwsh", "psh", "cmd"} {
			if has(cand) {
				return cand, nil
			}
		}
		if len(ag.Executors) == 1 {
			for name := range ag.Executors {
				return name, nil
			}
		}
	}
	return "", fmt.Errorf("agent %s has no usable shell executor (executors: %d)", c2protocol.SanitizeSingleLine(ag.Paw, 60), len(ag.Executors))
}

// calderaShellCommand builds the executor command line from command + args.
// Args are POSIX-single-quoted; PowerShell also accepts single-quoted strings.
func calderaShellCommand(command string, args []string) string {
	parts := []string{strings.TrimSpace(command)}
	for _, arg := range args {
		if arg == "" {
			parts = append(parts, "''")
			continue
		}
		parts = append(parts, "'"+strings.ReplaceAll(arg, "'", `'\''`)+"'")
	}
	return strings.Join(parts, " ")
}

func (a *calderaAdapter) executeShell(ctx context.Context, p c2protocol.TaskExecuteParams, kind string) (c2protocol.Envelope, *c2protocol.RPCError) {
	ag, rpcErr := a.getAgent(ctx, p.SessionID)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	executor, err := calderaExecutorName(ag, kind)
	if err != nil {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "executor_unavailable", "c2-caldera: "+err.Error())
	}
	timeout := c2protocol.ClampTimeout(p.TimeoutSec)

	opBody := map[string]any{
		"name":       "pwnterm-" + safeActionToken(p.ActionID),
		"group":      "",
		"auto_close": false,
		"state":      "running",
	}
	opRaw, rpcErr := a.target.do(ctx, http.MethodPost, calderaAPIBase+"/operations", nil, opBody)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	var op calderaOperation
	if err := json.Unmarshal(opRaw, &op); err != nil || strings.TrimSpace(op.ID) == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: create operation response had no id")
	}
	linkBody := map[string]any{
		"paw": p.SessionID,
		"executor": map[string]any{
			"name":    executor,
			"command": calderaShellCommand(p.Command, p.Args),
			"timeout": timeout,
		},
	}
	linkRaw, linkErr := a.target.do(ctx, http.MethodPost, calderaAPIBase+"/operations/"+calderaPathEscape(op.ID)+"/potential-links", nil, linkBody)
	if linkErr != nil {
		a.finishOperationBestEffort(ctx, op.ID)
		return c2protocol.Envelope{}, linkErr
	}
	var link calderaLinksDisplay
	if err := json.Unmarshal(linkRaw, &link); err != nil || strings.TrimSpace(link.ID) == "" {
		a.finishOperationBestEffort(ctx, op.ID)
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: potential-link response had no id")
	}
	acceptedAt := upstreamTimestampNow()
	providerTaskID := op.ID + "/" + link.ID
	data, _ := json.Marshal(c2protocol.TaskExecuteData{
		ProviderTaskID: providerTaskID,
		Status:         c2protocol.StatusAccepted,
		AcceptedAt:     acceptedAt,
		Retryable:      false,
		CommandHash:    p.CommandHash,
		SessionID:      ag.Paw,
		Target:         ag.Host,
	})
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusAccepted,
		AcceptedAt: acceptedAt, Data: data}, nil
}

func (a *calderaAdapter) executeAbility(ctx context.Context, p c2protocol.TaskExecuteParams) (c2protocol.Envelope, *c2protocol.RPCError) {
	ag, rpcErr := a.getAgent(ctx, p.SessionID)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	// Caldera operations target by group. Refuse when the agent has no group
	// so an ability run cannot silently fan out to every agent in Caldera.
	if strings.TrimSpace(ag.Group) == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "ability_mode_requires_group",
			"c2-caldera ability mode is group-scoped and the target agent has no group; use commandKind=shell (paw-pinned) or assign the agent to a group")
	}
	want := strings.TrimSpace(p.Command)
	abilitiesRaw, rpcErr := a.target.getList(ctx, calderaAPIBase+"/abilities", 0)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	abilityID := ""
	for _, raw := range abilitiesRaw {
		var ab calderaAbility
		if json.Unmarshal(raw, &ab) != nil {
			continue
		}
		if ab.AbilityID == want || strings.EqualFold(ab.Name, want) {
			abilityID = ab.AbilityID
			break
		}
	}
	if abilityID == "" {
		// Do not echo the requested ability/command text back: adapter error
		// messages may be persisted as c2_actions.error, and command text must
		// never be stored there (the command hash is the durable identity).
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "ability_not_found",
			"Caldera ability not found (requested ability id/name is not in the ability library)")
	}

	advID := ""
	advRaw, rpcErr := a.target.getList(ctx, calderaAPIBase+"/adversaries", 0)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	// Only reuse an existing adversary when its atomic ordering is EXACTLY the
	// single ability requested. Reusing any adversary that merely *contains*
	// the ability would execute its whole chain (other abilities the operator
	// never approved). Everything else gets a fresh single-ability ad-hoc
	// adversary.
	for _, raw := range advRaw {
		var adv calderaAdversary
		if json.Unmarshal(raw, &adv) != nil {
			continue
		}
		if len(adv.AtomicOrdering) == 1 && adv.AtomicOrdering[0] == abilityID && strings.TrimSpace(adv.AdversaryID) != "" {
			advID = adv.AdversaryID
			break
		}
	}
	if advID == "" {
		// Ad-hoc adversary: single ability only. The id carries the action id
		// plus a short digest of the ability so two different abilities can
		// never collide on the same adversary id.
		advID = "pwnterm-" + safeActionToken(p.ActionID) + "-" + safeActionToken(p.CommandHash)[:8]
		body := map[string]any{
			"adversary_id":    advID,
			"name":            "pwnterm " + safeActionToken(p.ActionID),
			"description":     "PwnTerm C2 reference adapter ad-hoc adversary (single ability)",
			"atomic_ordering": []string{abilityID},
		}
		if _, rpcErr := a.target.do(ctx, http.MethodPost, calderaAPIBase+"/adversaries", nil, body); rpcErr != nil {
			if rpcErr.Data == nil || rpcErr.Data.ErrorCode != "conflict" {
				return c2protocol.Envelope{}, rpcErr
			}
			// Conflict: only reuse it if it is exactly our single-ability
			// adversary; otherwise fail closed rather than run an unknown chain.
			ok := false
			if againRaw, gerr := a.target.getList(ctx, calderaAPIBase+"/adversaries", 0); gerr == nil {
				for _, raw := range againRaw {
					var adv calderaAdversary
					if json.Unmarshal(raw, &adv) == nil && adv.AdversaryID == advID &&
						len(adv.AtomicOrdering) == 1 && adv.AtomicOrdering[0] == abilityID {
						ok = true
						break
					}
				}
			}
			if !ok {
				return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "adversary_conflict",
					"c2-caldera: ad-hoc adversary id already exists with an unknown/multi-ability chain; refusing to reuse it")
			}
		}
	}
	opBody := map[string]any{
		"name":       "pwnterm-" + safeActionToken(p.ActionID),
		"adversary":  map[string]any{"adversary_id": advID},
		"group":      ag.Group,
		"auto_close": true,
		"state":      "running",
	}
	opRaw, rpcErr := a.target.do(ctx, http.MethodPost, calderaAPIBase+"/operations", nil, opBody)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	var op calderaOperation
	if err := json.Unmarshal(opRaw, &op); err != nil || strings.TrimSpace(op.ID) == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: create operation response had no id")
	}
	acceptedAt := upstreamTimestampNow()
	data, _ := json.Marshal(c2protocol.TaskExecuteData{
		ProviderTaskID: op.ID,
		Status:         c2protocol.StatusAccepted,
		AcceptedAt:     acceptedAt,
		Retryable:      false,
		CommandHash:    p.CommandHash,
		SessionID:      ag.Paw,
		Target:         ag.Host,
	})
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusAccepted,
		AcceptedAt: acceptedAt, Data: data}, nil
}

func calderaOperationFinished(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "finished", "out_of_time", "cleanup":
		return true
	}
	return false
}

func calderaLinkStatus(status int) string {
	switch {
	case status == 0:
		return c2protocol.StatusCompleted
	case status == 1 || status == 124:
		return c2protocol.StatusFailed
	case status < 0:
		return c2protocol.StatusRunning
	default:
		return c2protocol.StatusFailed
	}
}

func (a *calderaAdapter) taskOutput(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskOutputParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_output params are not valid JSON")
	}
	if strings.TrimSpace(p.PwntermTaskID) == "" || strings.TrimSpace(p.ActionID) == "" {
		return c2protocol.Envelope{}, invalidParams("pwntermTaskId and actionId are required")
	}
	providerTaskID := strings.TrimSpace(p.ProviderTaskID)
	if providerTaskID == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "provider_task_missing",
			"c2-caldera: no providerTaskId recorded for this action; reconcile the operation in Caldera (the adapter never resends an execute)")
	}
	if opID, linkID, ok := strings.Cut(providerTaskID, "/"); ok {
		return a.outputShell(ctx, p, opID, linkID)
	}
	return a.outputAbility(ctx, p, providerTaskID)
}

func (a *calderaAdapter) outputShell(ctx context.Context, p c2protocol.TaskOutputParams, opID, linkID string) (c2protocol.Envelope, *c2protocol.RPCError) {
	if opID == "" || linkID == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "provider_task_invalid",
			"c2-caldera: malformed provider task reference")
	}
	linkRaw, rpcErr := a.target.do(ctx, http.MethodGet, calderaAPIBase+"/operations/"+calderaPathEscape(opID)+"/links/"+calderaPathEscape(linkID), nil, nil)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	var link calderaLinksDisplay
	if err := json.Unmarshal(linkRaw, &link); err != nil {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: link response was not a Caldera link object")
	}
	status := calderaLinkStatus(link.Status)
	output := ""
	if status == c2protocol.StatusCompleted || status == c2protocol.StatusFailed {
		if resRaw, resErr := a.target.do(ctx, http.MethodGet, calderaAPIBase+"/operations/"+calderaPathEscape(opID)+"/links/"+calderaPathEscape(linkID)+"/result", nil, nil); resErr == nil {
			var res struct {
				Result string `json:"result"`
			}
			if json.Unmarshal(resRaw, &res) == nil {
				output = res.Result
			}
		}
		// The link is terminal: close the ad-hoc operation so it does not
		// linger in Caldera's running list.
		a.finishOperationBestEffort(ctx, opID)
	}
	if output == "" {
		output = link.Output
	}
	return outputEnvelope(p, opID+"/"+linkID, status, output), nil
}

func (a *calderaAdapter) outputAbility(ctx context.Context, p c2protocol.TaskOutputParams, opID string) (c2protocol.Envelope, *c2protocol.RPCError) {
	opRaw, rpcErr := a.target.do(ctx, http.MethodGet, calderaAPIBase+"/operations/"+calderaPathEscape(opID), nil, nil)
	if rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	var op calderaOperation
	if err := json.Unmarshal(opRaw, &op); err != nil {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response",
			"c2-caldera: operation response was not a Caldera operation object")
	}
	if !calderaOperationFinished(op.State) {
		return outputEnvelope(p, opID, c2protocol.StatusRunning, ""), nil
	}
	// Terminal: pull the operation report with agent output enabled.
	status := c2protocol.StatusCompleted
	if len(op.Chain) > 0 {
		anySuccess := false
		for _, lnk := range op.Chain {
			if lnk.Status == 0 {
				anySuccess = true
				break
			}
		}
		if !anySuccess {
			status = c2protocol.StatusFailed
		}
	}
	output := ""
	reportRaw, repErr := a.target.do(ctx, http.MethodPost, calderaAPIBase+"/operations/"+calderaPathEscape(opID)+"/report", nil,
		map[string]any{"enable_agent_output": true})
	if repErr == nil {
		output = calderaReportOutput(reportRaw)
	}
	if output == "" {
		// Fall back to link statuses/commands from the operation object.
		var b strings.Builder
		for _, lnk := range op.Chain {
			fmt.Fprintf(&b, "[%s %s] status=%d command=%s\n", c2protocol.SanitizeSingleLine(lnk.Paw, 40), lnk.ID, lnk.Status, c2protocol.SanitizeSingleLine(lnk.Command, 160))
		}
		output = b.String()
	}
	completedAt := normalizeCalderaTime(op.Finish)
	if completedAt == "" {
		completedAt = upstreamTimestampNow()
	}
	data, _ := json.Marshal(c2protocol.TaskOutputData{
		ProviderTaskID: opID,
		Status:         status,
		Output:         c2protocol.SanitizeOutput(output, c2protocol.MaxOutputBytes),
		CompletedAt:    completedAt,
		Retryable:      false,
	})
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: status, Data: data}, nil
}

// calderaReportOutput flattens the operation report's steps into a readable,
// bounded text block. Report outputs are provider-controlled JSON (often a
// list of {stdout, stderr, ...} objects); they are kept as text and sanitized
// by the caller/broker.
func calderaReportOutput(raw []byte) string {
	var report struct {
		Steps map[string]struct {
			Steps []struct {
				LinkID    string          `json:"link_id"`
				AbilityID string          `json:"ability_id"`
				Paw       string          `json:"paw"`
				Status    int             `json:"status"`
				Output    json.RawMessage `json:"output"`
			} `json:"steps"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return ""
	}
	paws := make([]string, 0, len(report.Steps))
	for paw := range report.Steps {
		paws = append(paws, paw)
	}
	sort.Strings(paws)
	var b strings.Builder
	for _, paw := range paws {
		for _, step := range report.Steps[paw].Steps {
			line := strings.TrimSpace(fmt.Sprintf("[%s ability=%s link=%s status=%d]", paw, step.AbilityID, step.LinkID, step.Status))
			b.WriteString(line)
			b.WriteString("\n")
			if out := rawJSONToText(step.Output); out != "" {
				b.WriteString(out)
				if !strings.HasSuffix(out, "\n") {
					b.WriteString("\n")
				}
			}
		}
	}
	return b.String()
}

func rawJSONToText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		if pretty, err := json.MarshalIndent(v, "", "  "); err == nil {
			return string(pretty)
		}
	}
	return trimmed
}

func outputEnvelope(p c2protocol.TaskOutputParams, providerTaskID, status, output string) c2protocol.Envelope {
	data, _ := json.Marshal(c2protocol.TaskOutputData{
		ProviderTaskID: providerTaskID,
		Status:         status,
		Output:         c2protocol.SanitizeOutput(output, c2protocol.MaxOutputBytes),
		Retryable:      false,
	})
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: status, Data: data}
}

func (a *calderaAdapter) taskStop(ctx context.Context, params json.RawMessage) (c2protocol.Envelope, *c2protocol.RPCError) {
	var p c2protocol.TaskStopParams
	if err := json.Unmarshal(params, &p); err != nil {
		return c2protocol.Envelope{}, invalidParams("task_stop params are not valid JSON")
	}
	if strings.TrimSpace(p.PwntermTaskID) == "" || strings.TrimSpace(p.ActionID) == "" {
		return c2protocol.Envelope{}, invalidParams("pwntermTaskId and actionId are required")
	}
	providerTaskID := strings.TrimSpace(p.ProviderTaskID)
	if providerTaskID == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "provider_task_missing",
			"c2-caldera: no providerTaskId recorded for this action; stop the operation in Caldera")
	}
	opID := providerTaskID
	if before, _, ok := strings.Cut(providerTaskID, "/"); ok {
		opID = before
	}
	if opID == "" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "provider_task_invalid",
			"c2-caldera: malformed provider task reference")
	}
	// Check the current state first so stopping an already-finished operation
	// is idempotent (Caldera rejects PATCH state on finished operations).
	if opRaw, rpcErr := a.target.do(ctx, http.MethodGet, calderaAPIBase+"/operations/"+calderaPathEscape(opID), nil, nil); rpcErr == nil {
		var op calderaOperation
		if json.Unmarshal(opRaw, &op) == nil && calderaOperationFinished(op.State) {
			return stopEnvelope(p, providerTaskID), nil
		}
	} else if rpcErr.Data != nil && rpcErr.Data.ErrorCode == "not_found" {
		return c2protocol.Envelope{}, c2protocol.NewRPCError(c2protocol.CodeAdapterError, "provider_task_not_found",
			"c2-caldera: operation not found")
	}
	if _, rpcErr := a.target.do(ctx, http.MethodPatch, calderaAPIBase+"/operations/"+calderaPathEscape(opID), nil,
		map[string]any{"state": "finished"}); rpcErr != nil {
		return c2protocol.Envelope{}, rpcErr
	}
	return stopEnvelope(p, providerTaskID), nil
}

func stopEnvelope(p c2protocol.TaskStopParams, providerTaskID string) c2protocol.Envelope {
	stoppedAt := upstreamTimestampNow()
	data, _ := json.Marshal(c2protocol.TaskStopData{ProviderTaskID: providerTaskID, Status: c2protocol.StatusStopped, StoppedAt: stoppedAt})
	return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusStopped, Data: data}
}

func (a *calderaAdapter) finishOperationBestEffort(ctx context.Context, opID string) {
	if strings.TrimSpace(opID) == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, _ = a.target.do(cctx, http.MethodPatch, calderaAPIBase+"/operations/"+calderaPathEscape(opID), nil, map[string]any{"state": "finished"})
}

// safeActionToken reduces a broker action id to a provider-safe identifier
// fragment: [A-Za-z0-9._-], max 48 chars.
func safeActionToken(actionID string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(actionID) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	if b.Len() == 0 {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return b.String()
}
