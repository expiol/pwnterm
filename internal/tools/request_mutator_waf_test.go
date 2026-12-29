package tools

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func wafTestConfig(transforms []string, target string) mutatorConfig {
	return mutatorConfig{WAFTransforms: transforms, WAFTarget: target}
}

func TestWAFBypassMutatorUpsertListAndTestRun(t *testing.T) {
	env := newSecOpsTestEnv(t, true, "127.0.0.1")

	// Upsert normalizes uppercase config values and exposes them in the summary.
	upOut := env.mustJSON(toolRequestMutator, map[string]any{
		"action":         "upsert",
		"name":           "waf-query",
		"kind":           "waf_bypass",
		"waf_transforms": []string{"URL_ENCODE"},
		"waf_target":     "QUERY",
	})
	if fmt.Sprint(upOut["kind"]) != "waf_bypass" {
		t.Fatalf("upsert kind = %v, want waf_bypass", upOut["kind"])
	}
	if fmt.Sprint(upOut["waf_target"]) != "query" {
		t.Fatalf("upsert waf_target = %v, want query", upOut["waf_target"])
	}
	if fmt.Sprint(upOut["waf_transforms"]) != "[url_encode]" {
		t.Fatalf("upsert waf_transforms = %v, want [url_encode]", upOut["waf_transforms"])
	}
	if fmt.Sprint(upOut["target_header"]) != "" {
		t.Fatalf("waf_bypass summary target_header = %q, want empty (not a signer)", upOut["target_header"])
	}
	if _, hasSecret := upOut["secret"]; hasSecret {
		t.Fatalf("waf_bypass summary must not include secret: %+v", upOut)
	}

	listOut := env.mustJSON(toolRequestMutator, map[string]any{"action": "list"})
	rawList, _ := json.Marshal(listOut)
	if !strings.Contains(string(rawList), `"waf_bypass"`) || !strings.Contains(string(rawList), `"waf_transforms":["url_encode"]`) {
		t.Fatalf("list output missing waf_bypass config: %s", rawList)
	}

	testRunOut := env.mustJSON(toolRequestMutator, map[string]any{
		"action": "test_run",
		"name":   "waf-query",
		"sample_request": map[string]any{
			"method":  "GET",
			"path":    "/api/v1/items?q=1 union select&x=2",
			"headers": map[string]any{"Authorization": "Bearer live_tok"},
			"body":    `{"keep":true}`,
		},
	})
	rawRun, _ := json.Marshal(testRunOut)
	if strings.Contains(string(rawRun), "live_tok") {
		t.Fatalf("test_run leaked Authorization token: %s", rawRun)
	}
	mutated := testRunOut["mutated_request"].(map[string]any)
	if fmt.Sprint(mutated["path"]) != "/api/v1/items?q=1%20union%20select&x=2" {
		t.Fatalf("mutated path = %q", mutated["path"])
	}
	if fmt.Sprint(mutated["body"]) != `{"keep":true}` {
		t.Fatalf("query-target mutation changed body: %q", mutated["body"])
	}
	if fmt.Sprint(testRunOut["canonical_preview"]) != "" {
		t.Fatalf("waf_bypass canonical_preview = %q, want empty", testRunOut["canonical_preview"])
	}
}

func TestWAFBypassMutatorTransformsAndTargets(t *testing.T) {
	cases := []struct {
		name       string
		transforms []string
		target     string
		inPath     string
		inBody     string
		wantPath   string
		wantBody   string
	}{
		{
			name:       "url_encode path preserves query and slashes",
			transforms: []string{"url_encode"},
			target:     "path",
			inPath:     "/api/v1/hello world/items?q=keep",
			inBody:     "body",
			wantPath:   "/api/v1/hello%20world/items?q=keep",
			wantBody:   "body",
		},
		{
			name:       "url_encode query keeps separators and path",
			transforms: []string{"url_encode"},
			target:     "query",
			inPath:     "/api/v1/items?q=1 union select&x=a/b",
			inBody:     "body",
			wantPath:   "/api/v1/items?q=1%20union%20select&x=a%2Fb",
			wantBody:   "body",
		},
		{
			name:       "double_url_encode body",
			transforms: []string{"double_url_encode"},
			target:     "body",
			inPath:     "/api",
			inBody:     "a b&c=d",
			wantPath:   "/api",
			wantBody:   "a%2520b%2526c%253Dd",
		},
		{
			name:       "path_normalize collapses dot and duplicate segments",
			transforms: []string{"path_normalize"},
			target:     "path",
			inPath:     "/api//v1/./users/../admin?x=1",
			inBody:     "body",
			wantPath:   "/api/v1/admin?x=1",
			wantBody:   "body",
		},
		{
			name:       "json_unicode escapes JSON string literals only",
			transforms: []string{"json_unicode"},
			target:     "body",
			inPath:     "/api",
			inBody:     `{"select":"1","note":"a b"}`,
			wantPath:   "/api",
			wantBody:   `{"\u0073\u0065\u006c\u0065\u0063\u0074":"\u0031","\u006e\u006f\u0074\u0065":"\u0061\u0020\u0062"}`,
		},
		{
			name:       "case_toggle body",
			transforms: []string{"case_toggle"},
			target:     "body",
			inPath:     "/api",
			inBody:     "SeLeCt * FrOm Users",
			wantPath:   "/api",
			wantBody:   "sElEcT * fRoM uSERS",
		},
		{
			name:       "case_toggle query leaves path and body",
			transforms: []string{"case_toggle"},
			target:     "query",
			inPath:     "/Api?q=AbC&x=1",
			inBody:     "Body",
			wantPath:   "/Api?Q=aBc&X=1",
			wantBody:   "Body",
		},
		{
			name:       "target path leaves query and body",
			transforms: []string{"case_toggle"},
			target:     "path",
			inPath:     "/Api/Items?Q=1",
			inBody:     "AbC",
			wantPath:   "/aPI/iTEMS?Q=1",
			wantBody:   "AbC",
		},
		{
			name:       "target body leaves path and query",
			transforms: []string{"case_toggle"},
			target:     "body",
			inPath:     "/Api?Q=1",
			inBody:     "AbC",
			wantPath:   "/Api?Q=1",
			wantBody:   "aBc",
		},
		{
			name:       "all target applies to path query and body",
			transforms: []string{"path_normalize", "case_toggle"},
			target:     "all",
			inPath:     "/Api//V1?Q=Ab",
			inBody:     `{"K":"V"}`,
			wantPath:   "/aPI/v1?q=aB",
			wantBody:   `{"k":"v"}`,
		},
		{
			name:       "transforms apply in configured order",
			transforms: []string{"url_encode", "case_toggle"},
			target:     "query",
			inPath:     "/api?q=Ab c",
			inBody:     "body",
			wantPath:   "/api?Q=aB%20C",
			wantBody:   "body",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"X-Test": "1"}
			out, err := executeMutator(context.Background(), mutatorKindWAFBypass, wafTestConfig(tc.transforms, tc.target), mutatorRequestInput{
				Method:  "POST",
				Path:    tc.inPath,
				Headers: headers,
				Body:    tc.inBody,
			})
			if err != nil {
				t.Fatalf("executeMutator(%v, %s): %v", tc.transforms, tc.target, err)
			}
			if out.Path != tc.wantPath {
				t.Fatalf("path = %q, want %q", out.Path, tc.wantPath)
			}
			if out.Body != tc.wantBody {
				t.Fatalf("body = %q, want %q", out.Body, tc.wantBody)
			}
			if out.Canonical != "" {
				t.Fatalf("canonical = %q, want empty for waf_bypass", out.Canonical)
			}
			if len(out.Headers) != 1 || out.Headers["X-Test"] != "1" {
				t.Fatalf("headers changed: %+v", out.Headers)
			}
		})
	}

	// json_unicode output must still decode to the original JSON document.
	in := `{"select":"1","nested":{"name":"a b"},"list":["x","y"],"num":7,"ok":true}`
	out, err := executeMutator(context.Background(), mutatorKindWAFBypass, wafTestConfig([]string{"json_unicode"}, "body"), mutatorRequestInput{
		Method: "POST", Path: "/api", Body: in,
	})
	if err != nil {
		t.Fatalf("json_unicode: %v", err)
	}
	if strings.Contains(out.Body, "select") {
		t.Fatalf("json_unicode left plaintext key: %s", out.Body)
	}
	var got, want any
	if err := json.Unmarshal([]byte(out.Body), &got); err != nil {
		t.Fatalf("json_unicode emitted invalid JSON: %v\n%s", err, out.Body)
	}
	if err := json.Unmarshal([]byte(in), &want); err != nil {
		t.Fatalf("unmarshal original: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("json_unicode changed JSON semantics: got %#v want %#v", got, want)
	}
}

func TestWAFBypassMutatorValidation(t *testing.T) {
	cases := []struct {
		name       string
		kind       string
		transforms []string
		target     string
		script     string
		secret     string
		wantErr    string
	}{
		{
			name:    "transforms required",
			kind:    "waf_bypass",
			target:  "body",
			wantErr: "waf_transforms is required",
		},
		{
			name:       "unknown transform",
			kind:       "waf_bypass",
			transforms: []string{"bogus"},
			target:     "body",
			wantErr:    "unsupported waf_transform",
		},
		{
			name:       "duplicate transform",
			kind:       "waf_bypass",
			transforms: []string{"url_encode", "url_encode"},
			target:     "body",
			wantErr:    "duplicate waf_transform",
		},
		{
			name:       "unknown target",
			kind:       "waf_bypass",
			transforms: []string{"url_encode"},
			target:     "headers",
			wantErr:    "unsupported waf_target",
		},
		{
			name:       "path_normalize requires path or all",
			kind:       "waf_bypass",
			transforms: []string{"path_normalize"},
			target:     "query",
			wantErr:    "requires waf_target path or all",
		},
		{
			name:       "json_unicode requires body or all",
			kind:       "waf_bypass",
			transforms: []string{"json_unicode"},
			target:     "path",
			wantErr:    "requires waf_target body or all",
		},
		{
			name:       "script rejected",
			kind:       "waf_bypass",
			transforms: []string{"url_encode"},
			target:     "body",
			script:     "function mutate(req){return req}",
			wantErr:    "script is only supported",
		},
		{
			name:       "waf fields rejected on signing kind",
			kind:       "hmac_sha256",
			transforms: []string{"url_encode"},
			target:     "body",
			secret:     "signing-secret",
			wantErr:    "only supported for waf_bypass",
		},
	}

	env := newSecOpsTestEnv(t, true, "127.0.0.1")
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{
				"action": "upsert",
				"name":   fmt.Sprintf("waf-invalid-%d", i),
				"kind":   tc.kind,
			}
			if tc.transforms != nil {
				args["waf_transforms"] = tc.transforms
			}
			if tc.target != "" {
				args["waf_target"] = tc.target
			}
			if tc.script != "" {
				args["script"] = tc.script
			}
			if tc.secret != "" {
				args["secret"] = tc.secret
			}
			_, err := env.callJSON(toolRequestMutator, args)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("upsert error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestWAFBypassMutatorJSONUnicodeRequiresValidJSON(t *testing.T) {
	for _, body := range []string{"", "not-json", `{"unterminated":`} {
		_, err := executeMutator(context.Background(), mutatorKindWAFBypass, wafTestConfig([]string{"json_unicode"}, "body"), mutatorRequestInput{
			Method: "POST", Path: "/api", Body: body,
		})
		if err == nil || !strings.Contains(err.Error(), "valid JSON body") {
			t.Fatalf("json_unicode with body %q error = %v, want valid JSON body error", body, err)
		}
	}
}

func TestWAFBypassMutatorPreservesScopeChecks(t *testing.T) {
	env := newSecOpsTestEnv(t, true, "127.0.0.1")

	// A task that authorizes the host but excludes /admin.
	task, err := env.store.CreateTask(env.ctx, platform.CreateTaskInput{
		Name: "WAF Scope Gate",
		Goal: "waf_bypass must not bypass scope checks",
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{"127.0.0.1"},
			Exclude:         []string{"/admin"},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		t.Fatalf("create scope task: %v", err)
	}

	// path_normalize turns /public/../admin into /admin; the existing scope
	// validator must reject the normalized target.
	out, err := executeMutatorForScopeTest(env, "/public/../admin")
	if err != nil {
		t.Fatalf("executeMutator path_normalize: %v", err)
	}
	if out.Path != "/admin" {
		t.Fatalf("path_normalize output = %q, want /admin", out.Path)
	}
	origParsed, _ := url.Parse("http://127.0.0.1/public/../admin")
	if _, _, _, verr := validateMutatedTargetURL(env.ctx, env.store, task, origParsed, "/public/../admin", out.Path, false); verr == nil || !strings.Contains(verr.Error(), "excluded scope rule") {
		t.Fatalf("validateMutatedTargetURL error = %v, want excluded scope rule", verr)
	}

	// Query-only WAF mutation stays within scope and is accepted by the replay gate.
	env.mustJSON(toolRequestMutator, map[string]any{
		"action":         "upsert",
		"name":           "waf-query-encode",
		"kind":           "waf_bypass",
		"waf_transforms": []string{"url_encode"},
		"waf_target":     "query",
	})
	replayedURL, _, _, err := ApplyTaskRequestMutatorForReplay(env.ctx, env.store, env.task, "waf-query-encode", "GET", "http://127.0.0.1/api/items?q=1%20union&x=2", nil, "")
	if err != nil {
		t.Fatalf("ApplyTaskRequestMutatorForReplay query mutation: %v", err)
	}
	if !strings.HasSuffix(replayedURL, "/api/items?q=1%2520union&x=2") {
		t.Fatalf("replayed URL = %q, want encoded query suffix", replayedURL)
	}
}

func executeMutatorForScopeTest(env *secOpsTestEnv, path string) (mutatorRequestOutput, error) {
	return executeMutator(env.ctx, mutatorKindWAFBypass, wafTestConfig([]string{"path_normalize"}, "path"), mutatorRequestInput{
		Method: "GET",
		Path:   path,
	})
}

func TestWAFBypassMutatorLeavesSigningKindsUnchanged(t *testing.T) {
	out, err := executeMutator(context.Background(), mutatorKindHMACSHA256, mutatorConfig{
		Secret:       "signing-secret",
		TargetHeader: "X-Sig",
	}, mutatorRequestInput{
		Method: "POST",
		Path:   "/p?a=1",
		Body:   "b",
	})
	if err != nil {
		t.Fatalf("hmac_sha256 executeMutator: %v", err)
	}
	canonical := buildCanonicalSigningString("POST", "/p?a=1", "b", false)
	mac := hmac.New(sha256.New, []byte("signing-secret"))
	_, _ = mac.Write([]byte(canonical))
	if want := hex.EncodeToString(mac.Sum(nil)); out.Headers["X-Sig"] != want {
		t.Fatalf("X-Sig = %q, want %q", out.Headers["X-Sig"], want)
	}
	if out.Path != "/p?a=1" || out.Body != "b" {
		t.Fatalf("signing mutator altered request: path=%q body=%q", out.Path, out.Body)
	}
}
