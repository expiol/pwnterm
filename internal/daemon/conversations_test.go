package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// conversationMockLiveCLI extends the shared mock LiveCLI with the optional
// ConversationController extension and records the call order so tests can
// assert that switching happens before prompt submission.
type conversationMockLiveCLI struct {
	*mockLiveCLI
	cmu       sync.Mutex
	current   string
	calls     []string
	openErr   error
	promptErr error
}

func newConversationMockLiveCLI() *conversationMockLiveCLI {
	return &conversationMockLiveCLI{mockLiveCLI: newMockLiveCLI()}
}

func (m *conversationMockLiveCLI) CurrentConversationID() string {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	return m.current
}

func (m *conversationMockLiveCLI) SetCurrentConversation(id string) {
	m.cmu.Lock()
	m.current = id
	m.cmu.Unlock()
}

func (m *conversationMockLiveCLI) OpenConversation(_ context.Context, conversationID string) error {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	m.calls = append(m.calls, "open:"+conversationID)
	if m.openErr != nil {
		return m.openErr
	}
	m.current = conversationID
	return nil
}

func (m *conversationMockLiveCLI) NewConversation(_ context.Context, taskRef, title string) (platform.Conversation, error) {
	m.cmu.Lock()
	m.calls = append(m.calls, "new:"+taskRef+":"+title)
	m.cmu.Unlock()
	return platform.Conversation{ID: "ses_mock_new", Title: title, TaskID: taskRef}, nil
}

func (m *conversationMockLiveCLI) SubmitPrompt(_ context.Context, taskRef, prompt string) (bool, error) {
	m.cmu.Lock()
	m.calls = append(m.calls, "prompt:"+taskRef+":"+prompt)
	err := m.promptErr
	m.cmu.Unlock()
	return false, err
}

func (m *conversationMockLiveCLI) Snapshot() CLISnapshot {
	snap := m.mockLiveCLI.Snapshot()
	m.cmu.Lock()
	snap.ConversationID = m.current
	m.cmu.Unlock()
	return snap
}

func (m *conversationMockLiveCLI) Calls() []string {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	return append([]string(nil), m.calls...)
}

func (m *conversationMockLiveCLI) ResetCalls() {
	m.cmu.Lock()
	m.calls = nil
	m.cmu.Unlock()
}

func decodeTestJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode JSON %q: %v", raw, err)
	}
	return out
}

func createConversationTestTask(t *testing.T, store *platform.Store, name string) platform.Task {
	t.Helper()
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  name,
		Goal:  "Verify conversation and run API",
		Scope: []string{"api.example.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task
}

func createConversationViaAPI(t *testing.T, client *http.Client, base, body string) platform.Conversation {
	t.Helper()
	resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/conversations", body, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/conversations = %d %s, want 201", resp.StatusCode, raw)
	}
	return decodeTestJSON[platform.Conversation](t, raw)
}

func TestConversationCRUDAndSubroutes(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, nil)
	base := srv.URL()
	// New conversation/run routes are authenticated like the rest of /api/v1.
	for _, path := range []string{"/api/v1/conversations", "/api/v1/runs"} {
		resp, raw := doJSON(t, client, http.MethodGet, base+path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d %s, want 401", path, resp.StatusCode, raw)
		}
	}
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	resp, raw := doJSON(t, client, http.MethodGet, base+"/api/v1/conversations", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(raw, `"items":[]`) {
		t.Fatalf("empty conversation list = %d %s, want items:[]", resp.StatusCode, raw)
	}
	task := createConversationTestTask(t, store, "Conversation CRUD engagement")
	otherTask := createConversationTestTask(t, store, "Other engagement")

	created := createConversationViaAPI(t, client, base,
		`{"title":"  Recon chat  ","taskId":"`+task.ID+`","runtimeId":"local"}`)
	if !strings.HasPrefix(created.ID, "ses_") {
		t.Fatalf("created conversation id = %q, want ses_ prefix", created.ID)
	}
	if created.Title != "Recon chat" {
		t.Fatalf("created title = %q, want trimmed title", created.Title)
	}
	if created.TaskID != task.ID || created.RuntimeID != "local" {
		t.Fatalf("created binding = task %q runtime %q", created.TaskID, created.RuntimeID)
	}

	// Collection list, filtered by engagement.
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/conversations?task_id="+task.ID+"&limit=10", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/conversations = %d %s", resp.StatusCode, raw)
	}
	list := decodeTestJSON[struct {
		Items []platform.Conversation `json:"items"`
	}](t, raw)
	if len(list.Items) != 1 || list.Items[0].ID != created.ID {
		t.Fatalf("conversation list = %+v, want the created conversation", list.Items)
	}
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/conversations?task_id="+otherTask.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET conversations for other task = %d %s", resp.StatusCode, raw)
	}
	otherList := decodeTestJSON[struct {
		Items []platform.Conversation `json:"items"`
	}](t, raw)
	if len(otherList.Items) != 0 {
		t.Fatalf("conversations for other task = %+v, want empty", otherList.Items)
	}

	// Single get.
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/conversations/"+created.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET conversation = %d %s", resp.StatusCode, raw)
	}
	got := decodeTestJSON[platform.Conversation](t, raw)
	if got.ID != created.ID || got.Title != "Recon chat" {
		t.Fatalf("GET conversation = %+v", got)
	}

	// Patch title.
	resp, raw = doJSON(t, client, http.MethodPatch, base+"/api/v1/conversations/"+created.ID, `{"title":"Renamed chat"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH conversation = %d %s", resp.StatusCode, raw)
	}
	patched := decodeTestJSON[platform.Conversation](t, raw)
	if patched.Title != "Renamed chat" {
		t.Fatalf("patched title = %q", patched.Title)
	}
	// PATCH without title returns the current conversation unchanged.
	resp, raw = doJSON(t, client, http.MethodPatch, base+"/api/v1/conversations/"+created.ID, `{}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH conversation without title = %d %s", resp.StatusCode, raw)
	}
	unchanged := decodeTestJSON[platform.Conversation](t, raw)
	if unchanged.Title != "Renamed chat" {
		t.Fatalf("unchanged title = %q", unchanged.Title)
	}

	// Unknown IDs are 404.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/conversations/ses_missing", ""},
		{http.MethodPatch, "/api/v1/conversations/ses_missing", `{"title":"x"}`},
		{http.MethodGet, "/api/v1/conversations/ses_missing/runs", ""},
		{http.MethodGet, "/api/v1/conversations/" + created.ID + "/bogus", ""},
	} {
		resp, raw := doJSON(t, client, tc.method, base+tc.path, tc.body, map[string]string{"Content-Type": "application/json"})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s = %d %s, want 404", tc.method, tc.path, resp.StatusCode, raw)
		}
	}

	// Invalid methods are 405.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodDelete, "/api/v1/conversations", ""},
		{http.MethodPut, "/api/v1/conversations", `{}`},
		{http.MethodPost, "/api/v1/conversations/" + created.ID, `{}`},
		{http.MethodDelete, "/api/v1/conversations/" + created.ID, ""},
		{http.MethodPost, "/api/v1/conversations/" + created.ID + "/runs", `{}`},
	} {
		resp, raw := doJSON(t, client, tc.method, base+tc.path, tc.body, map[string]string{"Content-Type": "application/json"})
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d %s, want 405", tc.method, tc.path, resp.StatusCode, raw)
		}
	}
}

func TestRunListFiltersAndTranscript(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, nil)
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	ctx := context.Background()
	task := createConversationTestTask(t, store, "Run list engagement")
	otherTask := createConversationTestTask(t, store, "Other run engagement")

	conv, err := store.CreateConversation(ctx, platform.Conversation{Title: "Run history", TaskID: task.ID})
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	otherConv, err := store.CreateConversation(ctx, platform.Conversation{Title: "Other history", TaskID: otherTask.ID})
	if err != nil {
		t.Fatalf("create other conversation: %v", err)
	}

	runDone, err := store.CreateRun(ctx, platform.Run{
		TaskID: task.ID, SessionID: conv.ID, RuntimeID: "local",
		Kind: platform.RunKindMain, Status: platform.RunStatusCompleted,
	})
	if err != nil {
		t.Fatalf("create completed run: %v", err)
	}
	runFailed, err := store.CreateRun(ctx, platform.Run{
		TaskID: task.ID, SessionID: conv.ID, RuntimeID: "local",
		Kind: platform.RunKindMain, Status: platform.RunStatusFailed,
	})
	if err != nil {
		t.Fatalf("create failed run: %v", err)
	}
	runOther, err := store.CreateRun(ctx, platform.Run{
		TaskID: otherTask.ID, SessionID: otherConv.ID, RuntimeID: "local",
		Kind: platform.RunKindMain, Status: platform.RunStatusCompleted,
	})
	if err != nil {
		t.Fatalf("create other run: %v", err)
	}

	for _, ev := range []platform.RunEvent{
		{RunID: runDone.ID, Type: platform.RunEventUserMessage, Data: `{"message":{"role":"user","content":"investigate api.example.test"}}`},
		{RunID: runDone.ID, Type: platform.RunEventAssistantMessage, Data: `{"message":{"role":"assistant","content":[{"type":"text","text":"starting recon"}]}}`},
		{RunID: runDone.ID, Type: platform.RunEventToolCall, Data: `{"tool_use_id":"tu_1","tool_name":"Bash","raw_input":"{\"cmd\":\"id\"}"}`},
		{RunID: runDone.ID, Type: platform.RunEventToolResult, Data: `{"tool_use_id":"tu_1","tool_name":"Bash","is_error":false,"duration_ms":12,"block":{"content":"uid=0"}}`},
	} {
		if _, err := store.AppendRunEvent(ctx, ev); err != nil {
			t.Fatalf("append %s: %v", ev.Type, err)
		}
	}

	// GET /api/v1/runs supports each filter and combinations.
	runIDs := func(query string) []string {
		t.Helper()
		resp, raw := doJSON(t, client, http.MethodGet, base+"/api/v1/runs"+query, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/runs%s = %d %s", query, resp.StatusCode, raw)
		}
		payload := decodeTestJSON[struct {
			Items []platform.Run `json:"items"`
		}](t, raw)
		out := make([]string, 0, len(payload.Items))
		for _, run := range payload.Items {
			out = append(out, run.ID)
		}
		return out
	}
	containsID := func(ids []string, want string) bool {
		for _, id := range ids {
			if id == want {
				return true
			}
		}
		return false
	}

	if ids := runIDs("?task_id=" + task.ID); len(ids) != 2 || !containsID(ids, runDone.ID) || !containsID(ids, runFailed.ID) {
		t.Fatalf("runs by task = %v, want completed+failed runs", ids)
	}
	if ids := runIDs("?session_id=" + conv.ID); len(ids) != 2 || containsID(ids, runOther.ID) {
		t.Fatalf("runs by session = %v, want only this conversation's runs", ids)
	}
	if ids := runIDs("?task_id=" + task.ID + "&session_id=" + conv.ID + "&status=" + platform.RunStatusCompleted); len(ids) != 1 || ids[0] != runDone.ID {
		t.Fatalf("runs by task+session+status = %v, want [%s]", ids, runDone.ID)
	}
	// task_id accepts an issue key (PWN-N) just like the task-scoped endpoints.
	if ids := runIDs("?task_id=" + task.IssueKey); len(ids) != 2 || !containsID(ids, runDone.ID) || !containsID(ids, runFailed.ID) {
		t.Fatalf("runs by issueKey = %v, want completed+failed runs", ids)
	}
	if ids := runIDs("?task_id=" + task.IssueKey + "&session_id=" + conv.ID + "&status=" + platform.RunStatusCompleted); len(ids) != 1 || ids[0] != runDone.ID {
		t.Fatalf("runs by issueKey+session+status = %v, want [%s]", ids, runDone.ID)
	}
	if ids := runIDs("?task_id=" + task.ID + "&limit=1"); len(ids) != 1 {
		t.Fatalf("runs with limit=1 = %v, want one item", ids)
	}
	if ids := runIDs("?session_id=ses_unknown"); len(ids) != 0 {
		t.Fatalf("runs for unknown session = %v, want empty", ids)
	}

	// Conversation run history.
	resp, raw := doJSON(t, client, http.MethodGet, base+"/api/v1/conversations/"+conv.ID+"/runs?limit=10", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET conversation runs = %d %s", resp.StatusCode, raw)
	}
	convRuns := decodeTestJSON[struct {
		Items []platform.Run `json:"items"`
	}](t, raw)
	if len(convRuns.Items) != 2 {
		t.Fatalf("conversation runs = %+v, want 2", convRuns.Items)
	}
	for _, run := range convRuns.Items {
		if run.SessionID != conv.ID {
			t.Fatalf("conversation run %s sessionId = %q, want %q", run.ID, run.SessionID, conv.ID)
		}
	}

	// Transcript projection from durable RunEvents.
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/runs/"+runDone.ID+"/transcript", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET run transcript = %d %s", resp.StatusCode, raw)
	}
	tr := decodeTestJSON[struct {
		Run        platform.Run    `json:"run"`
		Transcript []LiveTurnEntry `json:"transcript"`
	}](t, raw)
	if tr.Run.ID != runDone.ID || tr.Run.SessionID != conv.ID {
		t.Fatalf("transcript run = %+v", tr.Run)
	}
	if len(tr.Transcript) != 3 {
		t.Fatalf("transcript entries = %d (%+v), want 3 (tool call/result merge)", len(tr.Transcript), tr.Transcript)
	}
	wantKinds := []string{"user", "assistant", "tool"}
	for i, want := range wantKinds {
		if tr.Transcript[i].Kind != want {
			t.Fatalf("transcript[%d].kind = %q, want %q", i, tr.Transcript[i].Kind, want)
		}
		if tr.Transcript[i].RunID != runDone.ID {
			t.Fatalf("transcript[%d].runId = %q, want %q", i, tr.Transcript[i].RunID, runDone.ID)
		}
		if tr.Transcript[i].TaskID != task.ID || tr.Transcript[i].IssueKey != task.IssueKey {
			t.Fatalf("transcript[%d] task metadata = task %q issue %q, want %q/%q", i, tr.Transcript[i].TaskID, tr.Transcript[i].IssueKey, task.ID, task.IssueKey)
		}
	}
	if tr.Transcript[0].Text != "investigate api.example.test" || tr.Transcript[1].Text != "starting recon" {
		t.Fatalf("transcript text = %q / %q", tr.Transcript[0].Text, tr.Transcript[1].Text)
	}
	if tr.Transcript[2].ToolName != "Bash" || tr.Transcript[2].ToolInput != `{"cmd":"id"}` || tr.Transcript[2].ToolOutput != "uid=0" {
		t.Fatalf("transcript tool entry = %+v", tr.Transcript[2])
	}

	// A run with no events yields an empty array, never null.
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/runs/"+runFailed.ID+"/transcript", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET empty transcript = %d %s", resp.StatusCode, raw)
	}
	if !strings.Contains(raw, `"transcript":[]`) {
		t.Fatalf("empty transcript payload = %s, want []", raw)
	}

	// Unknown run and invalid methods.
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/runs/run_missing/transcript", "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown transcript = %d %s, want 404", resp.StatusCode, raw)
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/runs"},
		{http.MethodDelete, "/api/v1/runs"},
		{http.MethodPost, "/api/v1/runs/" + runDone.ID + "/transcript"},
		{http.MethodGet, "/api/v1/runs/" + runDone.ID + "/bogus"},
	} {
		resp, raw := doJSON(t, client, tc.method, base+tc.path, `{}`, map[string]string{"Content-Type": "application/json"})
		want := http.StatusMethodNotAllowed
		if tc.path == "/api/v1/runs/"+runDone.ID+"/bogus" {
			want = http.StatusNotFound
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, resp.StatusCode, raw, want)
		}
	}
}

func TestCLIPromptSwitchesConversationBeforeSubmit(t *testing.T) {
	live := newConversationMockLiveCLI()
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	conv1 := createConversationViaAPI(t, client, base, `{"title":"First conversation"}`)
	conv2 := createConversationViaAPI(t, client, base, `{"title":"Second conversation"}`)

	postPrompt := func(body string) (int, string) {
		t.Helper()
		resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/prompt", body, map[string]string{"Content-Type": "application/json"})
		return resp.StatusCode, raw
	}
	assertCalls := func(want ...string) {
		t.Helper()
		got := live.Calls()
		if len(got) != len(want) {
			t.Fatalf("controller calls = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("controller calls = %v, want %v", got, want)
			}
		}
	}

	// First prompt with a conversation ID opens it before submitting.
	live.ResetCalls()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"hello","conversationId":"` + conv1.ID + `"}`); code != http.StatusOK {
		t.Fatalf("prompt with conversationId = %d %s", code, raw)
	}
	assertCalls("open:"+conv1.ID, "prompt::hello")

	// Same conversation again: no redundant switch.
	live.ResetCalls()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"again","conversationId":"` + conv1.ID + `"}`); code != http.StatusOK {
		t.Fatalf("prompt same conversation = %d %s", code, raw)
	}
	assertCalls("prompt::again")

	// Different conversation: switch first, then submit.
	live.ResetCalls()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"switch","conversationId":"` + conv2.ID + `"}`); code != http.StatusOK {
		t.Fatalf("prompt other conversation = %d %s", code, raw)
	}
	assertCalls("open:"+conv2.ID, "prompt::switch")

	// Prompt without a conversation ID never switches.
	live.ResetCalls()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"plain"}`); code != http.StatusOK {
		t.Fatalf("prompt without conversationId = %d %s", code, raw)
	}
	assertCalls("prompt::plain")

	// Explicit switch endpoint.
	live.ResetCalls()
	resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/conversation", `{"conversationId":"`+conv1.ID+`"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/cli/conversation = %d %s", resp.StatusCode, raw)
	}
	assertCalls("open:" + conv1.ID)
	if live.CurrentConversationID() != conv1.ID {
		t.Fatalf("current conversation = %q, want %q", live.CurrentConversationID(), conv1.ID)
	}

	// Switch errors propagate and skip prompt submission.
	live.ResetCalls()
	live.cmu.Lock()
	live.openErr = errors.New("conversation not found")
	live.cmu.Unlock()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"should not submit","conversationId":"` + conv2.ID + `"}`); code != http.StatusBadRequest || !strings.Contains(raw, "conversation not found") {
		t.Fatalf("prompt with failing switch = %d %s, want 400", code, raw)
	}
	assertCalls("open:" + conv2.ID)
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/cli/conversation", `{"conversationId":"`+conv2.ID+`"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, "conversation not found") {
		t.Fatalf("switch with failing open = %d %s, want 400", resp.StatusCode, raw)
	}
	live.cmu.Lock()
	live.openErr = nil
	live.cmu.Unlock()

	// Prompt submission errors keep the existing 400 style.
	live.ResetCalls()
	live.cmu.Lock()
	live.promptErr = errors.New("prompt queue unavailable")
	live.cmu.Unlock()
	if code, raw := postPrompt(`{"runtimeId":"local","prompt":"fail"}`); code != http.StatusBadRequest || !strings.Contains(raw, "prompt queue unavailable") {
		t.Fatalf("prompt with submit error = %d %s, want 400", code, raw)
	}
	live.cmu.Lock()
	live.promptErr = nil
	live.cmu.Unlock()

	// Validation and method errors on the switch endpoint.
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/cli/conversation", `{}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, "conversationId") {
		t.Fatalf("switch without conversationId = %d %s, want 400", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/cli/conversation", "", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/v1/cli/conversation = %d %s, want 405", resp.StatusCode, raw)
	}
}

func TestCLIPromptConversationIDWithoutControllerExtension(t *testing.T) {
	// A plain LiveCLIController (no ConversationController) must reject an
	// explicit conversationId instead of silently prompting the wrong chat.
	live := newMockLiveCLI()
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/prompt",
		`{"runtimeId":"local","prompt":"hello","conversationId":"ses_any"}`,
		map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, "does not support conversation switching") {
		t.Fatalf("prompt with unsupported conversation switch = %d %s, want 400", resp.StatusCode, raw)
	}
	live.mu.Lock()
	prompts := append([]string(nil), live.prompts...)
	live.mu.Unlock()
	if len(prompts) != 0 {
		t.Fatalf("prompt was submitted despite unsupported switch: %v", prompts)
	}
}

func TestRemoteRuntimeCommandSwitchesConversation(t *testing.T) {
	live := newConversationMockLiveCLI()
	rc := &RuntimeClient{cfg: RuntimeClientConfig{Controller: live}, ctx: context.Background()}
	assertCalls := func(want ...string) {
		t.Helper()
		got := live.Calls()
		if len(got) != len(want) {
			t.Fatalf("controller calls = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("controller calls = %v, want %v", got, want)
			}
		}
	}

	live.ResetCalls()
	if err := rc.executeCommand(RuntimeCommand{Action: "prompt", Prompt: "remote hello", ConversationID: "ses_remote_1"}); err != nil {
		t.Fatalf("remote prompt with conversationId: %v", err)
	}
	assertCalls("open:ses_remote_1", "prompt::remote hello")

	live.ResetCalls()
	if err := rc.executeCommand(RuntimeCommand{Action: "prompt", Prompt: "remote again", ConversationID: "ses_remote_1"}); err != nil {
		t.Fatalf("remote prompt same conversation: %v", err)
	}
	assertCalls("prompt::remote again")

	live.ResetCalls()
	if err := rc.executeCommand(RuntimeCommand{Action: "conversation", ConversationID: "ses_remote_2"}); err != nil {
		t.Fatalf("remote conversation switch: %v", err)
	}
	assertCalls("open:ses_remote_2")

	if err := rc.executeCommand(RuntimeCommand{Action: "conversation"}); err == nil {
		t.Fatal("remote conversation switch without conversationId should fail")
	}

	// A controller without the optional extension must reject conversation IDs.
	plain := newMockLiveCLI()
	plainRC := &RuntimeClient{cfg: RuntimeClientConfig{Controller: plain}, ctx: context.Background()}
	if err := plainRC.executeCommand(RuntimeCommand{Action: "prompt", Prompt: "x", ConversationID: "ses_any"}); err == nil || !strings.Contains(err.Error(), "does not support conversation switching") {
		t.Fatalf("remote prompt with unsupported switch error = %v", err)
	}
}

func TestCLISnapshotIncludesConversationFields(t *testing.T) {
	live := newConversationMockLiveCLI()
	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if code := loginForTest(t, client, base, tok); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	ctx := context.Background()
	task := createConversationTestTask(t, store, "Snapshot engagement")
	conv, err := store.CreateConversation(ctx, platform.Conversation{Title: "Snapshot Chat", TaskID: task.ID})
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	live.SetCurrentConversation(conv.ID)

	check := func(label string, snap CLISnapshot) {
		t.Helper()
		if snap.ConversationID != conv.ID || snap.ConversationTitle != "Snapshot Chat" {
			t.Fatalf("%s snapshot conversation = %q / %q, want %q / Snapshot Chat", label, snap.ConversationID, snap.ConversationTitle, conv.ID)
		}
		if snap.RunID != "" {
			t.Fatalf("%s snapshot unexpectedly dropped/added RunID: %q", label, snap.RunID)
		}
	}

	resp, raw := doJSON(t, client, http.MethodGet, base+"/api/v1/cli/state", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/cli/state = %d %s", resp.StatusCode, raw)
	}
	stateSnap := decodeTestJSON[CLISnapshot](t, raw)
	check("state", stateSnap)
	if !strings.Contains(raw, `"conversationId"`) || !strings.Contains(raw, `"conversationTitle"`) {
		t.Fatalf("state payload missing conversation fields: %s", raw)
	}

	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/overview", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/overview = %d %s", resp.StatusCode, raw)
	}
	overview := decodeTestJSON[struct {
		CLISnapshots []CLISnapshot `json:"cliSnapshots"`
	}](t, raw)
	if len(overview.CLISnapshots) != 1 {
		t.Fatalf("overview cliSnapshots = %d, want 1", len(overview.CLISnapshots))
	}
	check("overview", overview.CLISnapshots[0])

	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/board", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/board = %d %s", resp.StatusCode, raw)
	}
	board := decodeTestJSON[struct {
		CLISnapshots []CLISnapshot `json:"cliSnapshots"`
	}](t, raw)
	if len(board.CLISnapshots) != 1 {
		t.Fatalf("board cliSnapshots = %d, want 1", len(board.CLISnapshots))
	}
	check("board", board.CLISnapshots[0])

	// No active conversation means no conversation fields.
	live.SetCurrentConversation("")
	resp, raw = doJSON(t, client, http.MethodGet, base+"/api/v1/cli/state", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/cli/state after clear = %d %s", resp.StatusCode, raw)
	}
	cleared := decodeTestJSON[CLISnapshot](t, raw)
	if cleared.ConversationID != "" || cleared.ConversationTitle != "" {
		t.Fatalf("cleared snapshot conversation = %q / %q, want empty", cleared.ConversationID, cleared.ConversationTitle)
	}
}
