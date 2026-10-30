package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhookDelivery(t *testing.T) {
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	sender := NewSender()
	err := sender.Send(context.Background(), Channel{Kind: KindWebhook, URL: server.URL}, Event{
		Kind: EventFinding, Title: "发现 [high] XSS", Text: "api.example.com", TaskID: "tsk_1", TaskName: "评估", Severity: "high",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if received["event"] != EventFinding || received["severity"] != "high" || received["task"] != "评估" {
		t.Fatalf("payload wrong: %+v", received)
	}
	if !strings.Contains(received["title"].(string), "XSS") {
		t.Fatalf("title wrong: %+v", received)
	}
}

func TestFeishuDeliverySignsPayload(t *testing.T) {
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
	}))
	defer server.Close()

	sender := NewSender()
	err := sender.Send(context.Background(), Channel{Kind: KindFeishu, URL: server.URL, Secret: "s3cret"}, Event{
		Kind: EventApproval, Title: "待审批工具调用：Bash", Text: "nmap",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if received["msg_type"] != "text" || received["sign"] == "" || received["timestamp"] == "" {
		t.Fatalf("feishu payload incomplete: %+v", received)
	}
	content := received["content"].(map[string]any)
	if !strings.Contains(content["text"].(string), "Bash") {
		t.Fatalf("feishu text wrong: %+v", content)
	}
}

func TestDeliveryErrorsAndValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	sender := NewSender()
	if err := sender.Send(context.Background(), Channel{Kind: KindWebhook, URL: server.URL}, Event{Title: "x"}); err == nil {
		t.Fatal("500 should surface as error")
	}
	if err := sender.Send(context.Background(), Channel{Kind: KindWebhook, URL: "not-a-url"}, Event{}); err == nil {
		t.Fatal("invalid URL should fail")
	}
	if err := sender.Send(context.Background(), Channel{Kind: "sms", URL: server.URL}, Event{}); err == nil {
		t.Fatal("unsupported kind should fail")
	}
}

func TestSupports(t *testing.T) {
	all := Channel{Events: []string{EventAll}}
	if !Supports(all, EventFinding) {
		t.Fatal("all should match")
	}
	specific := Channel{Events: []string{EventApproval}}
	if !Supports(specific, EventApproval) || Supports(specific, EventFinding) {
		t.Fatal("specific matching wrong")
	}
}
