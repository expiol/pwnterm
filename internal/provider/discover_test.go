package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizeCustomBaseURLAndProfileSlug(t *testing.T) {
	if got := NormalizeCustomBaseURL("api.oneapi.example.com", "openai"); got != "https://api.oneapi.example.com/v1" {
		t.Fatalf("NormalizeCustomBaseURL remote = %q", got)
	}
	if got := NormalizeCustomBaseURL("127.0.0.1:8000", "openai"); got != "http://127.0.0.1:8000/v1" {
		t.Fatalf("NormalizeCustomBaseURL local = %q", got)
	}
	if got := NormalizeCustomBaseURL("https://open.bigmodel.cn/api/paas/v4/", "openai"); got != "https://open.bigmodel.cn/api/paas/v4" {
		t.Fatalf("NormalizeCustomBaseURL preserve path = %q", got)
	}
	taken := map[string]bool{"custom-oneapi": true}
	if name := SuggestCustomProfileName("https://api.oneapi.example.com/v1", func(s string) bool { return taken[s] }); name != "custom-oneapi-2" {
		t.Fatalf("SuggestCustomProfileName collision = %q, want custom-oneapi-2", name)
	}
	if name := SuggestCustomProfileName("http://127.0.0.1:8088/v1", nil); name != "local-8088" {
		t.Fatalf("SuggestCustomProfileName local = %q, want local-8088", name)
	}
}

func TestDiscoverRemoteModelsParsesOpenAIAndOllamaShapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-gw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"deepseek-r1-distill"},{"id":"qwen3-coder-plus"}]}`))
	}))
	defer srv.Close()

	models, err := DiscoverRemoteModels(context.Background(), srv.URL+"/v1", "sk-gw", "openai")
	if err != nil {
		t.Fatalf("DiscoverRemoteModels error = %v", err)
	}
	if len(models) != 2 || models[0] != "deepseek-r1-distill" || models[1] != "qwen3-coder-plus" {
		t.Fatalf("discovered models = %+v", models)
	}
}
