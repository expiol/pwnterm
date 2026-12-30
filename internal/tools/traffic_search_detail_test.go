package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestTrafficSearchReadsRecordedExchangeDetail(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "Read prior traffic detail", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	tr, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "https://example.test/api/login",
		Host:            "example.test",
		StatusCode:      401,
		RequestHeaders:  "Host: example.test\nX-Test: request-header",
		RequestBody:     `{"username":"demo"}`,
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    `{"error":"captcha required"}`,
		DurationMS:      42,
		Source:          "tool",
		IdentityRole:    "unauth",
	})
	if err != nil {
		t.Fatalf("add traffic: %v", err)
	}

	set := &platformToolset{service: svc, boundTaskID: task.ID}
	byName := map[string]types.Tool{}
	for _, tool := range NewWorkbenchTools(set, nil) {
		byName[tool.Name()] = tool
	}
	search := byName[toolTrafficSearch]
	if search == nil {
		t.Fatal("traffic_search tool not registered")
	}

	rawDetail, _ := json.Marshal(map[string]any{"traffic_id": tr.ID})
	res, err := search.Call(ctx, rawDetail, &types.ToolContext{ToolUseId: "detail_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("traffic detail: %v", err)
	}
	out := res.Output.(string)
	for _, want := range []string{
		"Traffic " + tr.ID,
		"Method: POST",
		"URL: https://example.test/api/login",
		"Status: 401",
		"Source: tool",
		"Identity role: unauth",
		"Request headers:",
		"X-Test: request-header",
		`{"username":"demo"}`,
		"Response headers:",
		"Content-Type: application/json",
		`{"error":"captcha required"}`,
		"Captured:",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("traffic detail missing %q:\n%s", want, out)
		}
	}

	// A bounded detail read should state the original and returned sizes and
	// give an exact next offset instead of an unusable "raise max_chars" hint.
	rawShort, _ := json.Marshal(map[string]any{"traffic_id": tr.ID, "max_chars": 8})
	res, err = search.Call(ctx, rawShort, &types.ToolContext{ToolUseId: "detail_short"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("traffic detail capped: %v", err)
	}
	short := res.Output.(string)
	for _, want := range []string{
		"showing chars 0-8 of 19",
		"next traffic_search traffic_id=" + tr.ID + " part=request offset=8 max_chars=8",
		"showing chars 0-8 of 28",
		"next traffic_search traffic_id=" + tr.ID + " part=response offset=8 max_chars=8",
	} {
		if !strings.Contains(short, want) {
			t.Fatalf("capped traffic detail missing %q:\n%s", want, short)
		}
	}

	// Response-only paging should omit request details and advance by offset.
	rawPage, _ := json.Marshal(map[string]any{
		"traffic_id": tr.ID, "part": "response", "offset": 8, "max_chars": 8,
	})
	res, err = search.Call(ctx, rawPage, &types.ToolContext{ToolUseId: "detail_page"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("traffic detail page: %v", err)
	}
	page := res.Output.(string)
	if strings.Contains(page, "Request headers:") || !strings.Contains(page, "Response headers:") {
		t.Fatalf("part=response did not restrict output:\n%s", page)
	}
	if !strings.Contains(page, "showing chars 8-16 of 28") || !strings.Contains(page, "offset=16 max_chars=8") {
		t.Fatalf("paged detail did not report next offset:\n%s", page)
	}

	// Listing mode remains available and does not require detail mode.
	rawList, _ := json.Marshal(map[string]any{"host": "example.test"})
	res, err = search.Call(ctx, rawList, &types.ToolContext{ToolUseId: "list_1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("traffic list: %v", err)
	}
	if !strings.Contains(res.Output.(string), tr.ID) {
		t.Fatalf("traffic list missing %s:\n%s", tr.ID, res.Output)
	}

	// A record from another engagement must not be readable through this task.
	otherTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "Other engagement", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("create other task: %v", err)
	}
	otherTraffic, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: otherTask.ID, Method: "GET", URL: "https://example.test/other", StatusCode: 200,
		ResponseBody: "other-secret",
	})
	if err != nil {
		t.Fatalf("add other traffic: %v", err)
	}
	rawOther, _ := json.Marshal(map[string]any{"traffic_id": otherTraffic.ID})
	if _, err := search.Call(ctx, rawOther, &types.ToolContext{ToolUseId: "detail_other"}, nil, nil, nil); err == nil {
		t.Fatal("cross-engagement traffic detail should be rejected")
	} else if !strings.Contains(err.Error(), "not part of the active engagement") {
		t.Fatalf("unexpected cross-engagement error: %v", err)
	}

	// Passing a different hidden task_id must not escape the bound engagement,
	// even when the traffic record itself belongs to the bound task.
	rawHiddenOwn, _ := json.Marshal(map[string]any{"task_id": otherTask.ID, "traffic_id": tr.ID})
	if _, err := search.Call(ctx, rawHiddenOwn, &types.ToolContext{ToolUseId: "detail_hidden_own"}, nil, nil, nil); err == nil {
		t.Fatal("hidden task_id override should be rejected for own traffic detail")
	} else if !strings.Contains(err.Error(), "outside this session's bound task") {
		t.Fatalf("unexpected hidden task_id error: %v", err)
	}
	rawHiddenOther, _ := json.Marshal(map[string]any{"task_id": otherTask.ID, "traffic_id": otherTraffic.ID})
	if _, err := search.Call(ctx, rawHiddenOther, &types.ToolContext{ToolUseId: "detail_hidden_other"}, nil, nil, nil); err == nil {
		t.Fatal("hidden task_id override should be rejected for other traffic detail")
	}
	rawHiddenList, _ := json.Marshal(map[string]any{"task_id": otherTask.ID, "host": "example.test"})
	if _, err := search.Call(ctx, rawHiddenList, &types.ToolContext{ToolUseId: "list_hidden"}, nil, nil, nil); err == nil {
		t.Fatal("hidden task_id override should be rejected for traffic list")
	}

	// traffic_replay_matrix must not load a baseline from another engagement.
	if replay := byName[toolTrafficReplayMatrix]; replay != nil {
		rawReplay, _ := json.Marshal(map[string]any{"traffic_id": otherTraffic.ID, "roles": []string{"unauth"}})
		if _, err := replay.Call(ctx, rawReplay, &types.ToolContext{ToolUseId: "replay_other"}, nil, nil, nil); err == nil {
			t.Fatal("cross-engagement replay baseline should be rejected")
		} else if !strings.Contains(err.Error(), "not part of the active engagement") {
			t.Fatalf("unexpected replay isolation error: %v", err)
		}
	} else {
		t.Fatal("traffic_replay_matrix tool not registered")
	}

	// Cold artifacts are task-scoped too.
	art, err := store.SaveArtifact(ctx, platform.Artifact{
		TaskID: otherTask.ID, ToolName: "Bash", Kind: "scanner", ByteSize: int64(len("other-artifact-secret")),
	}, []byte("other-artifact-secret"))
	if err != nil {
		t.Fatalf("save artifact: %v", err)
	}
	if slice := byName[toolReadArtifactSlice]; slice != nil {
		rawArt, _ := json.Marshal(map[string]any{"artifact_id": art.ID})
		if _, err := slice.Call(ctx, rawArt, &types.ToolContext{ToolUseId: "artifact_other"}, nil, nil, nil); err == nil {
			t.Fatal("cross-engagement artifact slice should be rejected")
		} else if !strings.Contains(err.Error(), "not part of the active engagement") {
			t.Fatalf("unexpected artifact isolation error: %v", err)
		}
	} else {
		t.Fatal("read_artifact_slice tool not registered")
	}

	// Bodies spilled to cold blobs must hydrate from CAS and honor rune offsets.
	bigBody := "START-" + strings.Repeat("A", 300000) + "-END"
	bigTraffic, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://example.test/big", StatusCode: 200,
		ResponseBody: bigBody, Source: "tool",
	})
	if err != nil {
		t.Fatalf("add blob traffic: %v", err)
	}
	rawBlob, _ := json.Marshal(map[string]any{
		"traffic_id": bigTraffic.ID, "part": "response", "offset": len([]rune(bigBody)) - 4, "max_chars": 16,
	})
	res, err = search.Call(ctx, rawBlob, &types.ToolContext{ToolUseId: "detail_blob"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("blob traffic detail: %v", err)
	}
	blobOut := res.Output.(string)
	if !strings.Contains(blobOut, "-END") || !strings.Contains(blobOut, fmt.Sprintf("%d bytes", len(bigBody))) {
		t.Fatalf("blob traffic detail did not hydrate full body:\n%s", blobOut[:min(len(blobOut), 600)])
	}
}
