package verify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// bodyAwareLiveProber sends real HTTP requests including spec.Body and
// spec.ContentType so v2 mutation and POST differential probes execute end-to-end.
type bodyAwareLiveProber struct {
	client *http.Client
	mu     sync.Mutex
	calls  []ProbeSpec
}

func newBodyAwareLiveProber() *bodyAwareLiveProber {
	return &bodyAwareLiveProber{client: &http.Client{Timeout: 5 * time.Second}}
}

func (p *bodyAwareLiveProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	p.mu.Lock()
	p.calls = append(p.calls, spec)
	p.mu.Unlock()

	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(spec.Body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, spec.URL, bodyReader)
	if err != nil {
		return ProbeResult{}, err
	}
	if spec.ContentType != "" {
		req.Header.Set("Content-Type", spec.ContentType)
	}
	if spec.Role != "" && !isUnauthRole(spec.Role) {
		req.Header.Set("Authorization", "Bearer "+spec.Role)
	}
	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		return ProbeResult{Error: err.Error()}, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	elapsed := time.Since(start).Milliseconds()
	return ProbeResult{StatusCode: resp.StatusCode, Body: body, DurationMS: elapsed}, nil
}

func (p *bodyAwareLiveProber) specs() []ProbeSpec {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]ProbeSpec(nil), p.calls...)
}

type scriptedProber struct {
	mu    sync.Mutex
	calls []ProbeSpec
	fn    func(spec ProbeSpec) (ProbeResult, error)
}

func (p *scriptedProber) Probe(_ context.Context, spec ProbeSpec) (ProbeResult, error) {
	p.mu.Lock()
	p.calls = append(p.calls, spec)
	p.mu.Unlock()
	return p.fn(spec)
}

func (p *scriptedProber) specs() []ProbeSpec {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]ProbeSpec(nil), p.calls...)
}

func TestBflaWriteRESTAndGraphQL(t *testing.T) {
	t.Run("REST mutation positive vulnerable verdict with volatile fields and mutator_id", func(t *testing.T) {
		var seq atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodPut {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if string(raw) != `{"role":"editor"}` {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"route not found"}`)
				return
			}
			role := bearerRole(r)
			if role != "admin" && role != "member" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			n := seq.Add(1)
			_, _ = io.WriteString(w, `{"updated":true,"targetRole":"editor","requestId":"req-`+string(rune('0'+n))+`"}`)
		}))
		defer srv.Close()

		prober := newBodyAwareLiveProber()
		in := Input{
			TaskID:         "tsk_bfla",
			FindingID:      "fnd_bfla",
			Oracle:         OracleBflaWrite,
			URL:            srv.URL + "/api/v1/users/7/role",
			Method:         "PUT",
			Body:           `{"role":"editor"}`,
			MutatorID:      "mut_hmac_v1",
			Roles:          Roles{Admin: "admin", Attacker: "member"},
			VolatileFields: []string{"requestId"},
		}
		receipt, err := Run(context.Background(), in, prober, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(bfla-write): %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("verdict = %q, want vulnerable: %+v", receipt.Verdict, receipt.Assertions)
		}
		if !IsPositiveVerdict(OracleBflaWrite, receipt.Verdict) || NegativeControlRequestID(OracleBflaWrite) != "attacker_nc" {
			t.Fatalf("helper mismatch for bfla-write")
		}
		if TrustedMethod(OracleBflaWrite) != "oracle:bfla-write:v1" {
			t.Fatalf("TrustedMethod = %q", TrustedMethod(OracleBflaWrite))
		}
		if receipt.Params.MutatorID != "mut_hmac_v1" || receipt.Params.ContentType != "application/json" {
			t.Fatalf("params = %+v", receipt.Params)
		}
		if len(receipt.Requests) != 3 {
			t.Fatalf("requests = %d, want 3", len(receipt.Requests))
		}
		for _, id := range []string{"admin_2xx", "attacker_2xx_accepted", "volatile_field_safe:requestId", "negative_control_rejected"} {
			assertPass(t, receipt.Assertions, id)
		}
	})

	t.Run("GraphQL 200 with errors rejected on attacker and admin", func(t *testing.T) {
		var allowAttacker atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				// GraphQL router returning 200 soft-error envelope on unknown path.
				_, _ = io.WriteString(w, `{"errors":[{"message":"Unknown GraphQL endpoint"}]}`)
				return
			}
			role := bearerRole(r)
			if role == "admin" || (role == "member" && allowAttacker.Load()) {
				_, _ = io.WriteString(w, `{"data":{"promoteUser":{"id":"7","role":"EDITOR"}}}`)
				return
			}
			// Classic GraphQL HTTP 200 soft denial!
			_, _ = io.WriteString(w, `{"data":{"promoteUser":null},"errors":[{"message":"Forbidden: admin required"}]}`)
		}))
		defer srv.Close()

		in := Input{
			TaskID:    "tsk_gql",
			FindingID: "fnd_gql",
			Oracle:    OracleBflaWrite,
			URL:       srv.URL + "/graphql",
			Body:      `{"query":"mutation { promoteUser(id: \"7\", role: \"EDITOR\") { id role } }"}`,
			Roles:     Roles{Admin: "admin", Attacker: "member"},
		}
		// Patched: attacker gets 200 {"errors":[...]} -> insufficient!
		receipt, err := Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("GraphQL 200 with errors must be rejected, got %q: %+v", receipt.Verdict, receipt.Assertions)
		}
		assertPass(t, receipt.Assertions, "admin_2xx")
		assertFail(t, receipt.Assertions, "attacker_2xx_accepted")
		assertPass(t, receipt.Assertions, "negative_control_rejected")

		// Vulnerable: attacker succeeds without errors, NC returns 200 soft-error envelope -> vulnerable!
		allowAttacker.Store(true)
		receipt, err = Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(vulnerable gql): %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("vulnerable GraphQL BFLA should pass, got %q: %+v", receipt.Verdict, receipt.Assertions)
		}
	})

	t.Run("silent GraphQL null data and soft-200 catch-all negative control are rejected", func(t *testing.T) {
		nullDataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if bearerRole(r) == "admin" {
				_, _ = io.WriteString(w, `{"data":{"promoteUser":{"id":"7"}}}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"promoteUser":null}}`)
		}))
		defer nullDataSrv.Close()

		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBflaWrite,
			URL: nullDataSrv.URL + "/graphql", Body: `{"query":"mutation{promoteUser{id}}"}`,
			Roles: Roles{Admin: "admin", Attacker: "member"},
		}, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("silent null GraphQL data must be rejected: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "attacker_2xx_accepted")

		// Catch-all soft-200 server returning identical 200 OK JSON to every mutation path.
		soft200Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"app":"catchall"}`)
		}))
		defer soft200Srv.Close()

		receipt, err = Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBflaWrite,
			URL: soft200Srv.URL + "/api/v1/admin/reindex", Body: `{}`,
			Roles: Roles{Admin: "admin", Attacker: "member"},
		}, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("generic soft-200 NC must be rejected: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "negative_control_rejected")
	})

	t.Run("validation guards privileged attacker names and read methods", func(t *testing.T) {
		base := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBflaWrite,
			URL:   "http://127.0.0.1:8080/api/v1/admin/action",
			Roles: Roles{Admin: "platform_admin", Attacker: "analyst"},
		}
		norm, err := base.Normalize()
		if err != nil || norm.Method != http.MethodPost {
			t.Fatalf("default POST normalization failed: norm=%+v err=%v", norm, err)
		}
		for _, priv := range []string{"admin", "tenant_admin", "superadmin", "root", "superuser"} {
			bad := base
			bad.Roles.Attacker = priv
			if _, err := bad.Normalize(); err == nil || !strings.Contains(err.Error(), "privileged") {
				t.Fatalf("privileged attacker %q should be rejected, got %v", priv, err)
			}
		}
		badMethod := base
		badMethod.Method = http.MethodGet
		if _, err := badMethod.Normalize(); err == nil {
			t.Fatal("GET must be rejected for bfla-write")
		}
		// v1 read-only oracles still reject Body.
		v1WithBody := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: "http://127.0.0.1:8080/api/v1/invoices/1001", Body: `{"x":1}`,
			OwnerField: "owner", Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}
		if _, err := v1WithBody.Normalize(); err == nil {
			t.Fatal("bola-diff must reject non-empty body")
		}
	})
}

func TestBooleanDiffInterleavedAndRejections(t *testing.T) {
	t.Run("GET query differential passes and interleaves true/false pairs", func(t *testing.T) {
		var seq atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			n := seq.Add(1)
			if r.URL.Query().Get("q") == "1" {
				_, _ = io.WriteString(w, `{"matched":true,"count":1,"requestId":"r-`+string(rune('0'+n))+`"}`)
				return
			}
			_, _ = io.WriteString(w, `{"matched":false,"count":0,"requestId":"r-`+string(rune('0'+n))+`"}`)
		}))
		defer srv.Close()

		prober := newBodyAwareLiveProber()
		in := Input{
			TaskID:         "tsk_bool",
			FindingID:      "fnd_bool",
			Oracle:         OracleBooleanDiff,
			URL:            srv.URL + "/api/v1/items/search?q=1",
			FalseURL:       srv.URL + "/api/v1/items/search?q=0",
			SamplePairs:    1, // clamped to 3
			VolatileFields: []string{"requestId"},
		}
		receipt, err := Run(context.Background(), in, prober, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(boolean-diff): %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("verdict = %q, want vulnerable: %+v", receipt.Verdict, receipt.Assertions)
		}
		if receipt.Params.SamplePairs != 3 {
			t.Fatalf("sample_pairs = %d, want clamped 3", receipt.Params.SamplePairs)
		}
		specs := prober.specs()
		wantOrder := []string{"true_1", "false_1", "true_2", "false_2", "true_3", "false_3", "diff_nc"}
		if len(specs) != len(wantOrder) {
			t.Fatalf("planned probes = %d, want %d", len(specs), len(wantOrder))
		}
		for i, want := range wantOrder {
			if specs[i].ID != want {
				t.Fatalf("probe[%d].ID = %q, want %q", i, specs[i].ID, want)
			}
		}
		for _, id := range []string{"true_cluster_consistent", "false_cluster_disjoint", "negative_control_disjoint"} {
			assertPass(t, receipt.Assertions, id)
		}
	})

	t.Run("POST body differential and overlapping/soft-200 rejections", func(t *testing.T) {
		var mode atomic.Int32 // 0=disjoint, 1=overlapping false_2, 2=flaky true_3, 3=soft-200 NC
		var falseCalls, trueCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				if mode.Load() == 3 {
					_, _ = io.WriteString(w, `{"hit":true}`)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), `"cond":true`) {
				tc := trueCalls.Add(1)
				if mode.Load() == 2 && tc == 3 {
					_, _ = io.WriteString(w, `{"hit":false}`)
					return
				}
				_, _ = io.WriteString(w, `{"hit":true}`)
				return
			}
			fc := falseCalls.Add(1)
			if mode.Load() == 1 && fc == 2 {
				_, _ = io.WriteString(w, `{"hit":true}`)
				return
			}
			_, _ = io.WriteString(w, `{"hit":false}`)
		}))
		defer srv.Close()

		in := Input{
			TaskID:      "tsk_post_bool",
			FindingID:   "fnd_post_bool",
			Oracle:      OracleBooleanDiff,
			URL:         srv.URL + "/api/v1/filter",
			Body:        `{"cond":true}`,
			FalseBody:   `{"cond":false}`,
			SamplePairs: 9, // clamped to 5
		}
		// Mode 0: disjoint -> vulnerable (11 probes: 5 pairs + diff_nc).
		receipt, err := Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(mode 0): %v", err)
		}
		if receipt.Verdict != VerdictVulnerable || len(receipt.Requests) != 11 {
			t.Fatalf("mode 0: verdict=%q requests=%d assertions=%+v", receipt.Verdict, len(receipt.Requests), receipt.Assertions)
		}

		// Mode 1: single false probe overlaps true response -> insufficient!
		mode.Store(1)
		falseCalls.Store(0)
		trueCalls.Store(0)
		receipt, err = Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(mode 1): %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("overlapping boolean cluster must fail: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "false_cluster_disjoint")

		// Mode 2: flaky true cluster drifts on 3rd sample -> insufficient!
		mode.Store(2)
		falseCalls.Store(0)
		trueCalls.Store(0)
		receipt, err = Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(mode 2): %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("drifting true cluster must fail: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "true_cluster_consistent")

		// Mode 3: soft-200 NC matches true cluster -> insufficient!
		mode.Store(3)
		falseCalls.Store(0)
		trueCalls.Store(0)
		receipt, err = Run(context.Background(), in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(mode 3): %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("soft-200 NC matching true cluster must fail: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "negative_control_disjoint")
	})

	t.Run("false_url endpoint binding validation", func(t *testing.T) {
		badPath := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBooleanDiff,
			URL:      "http://127.0.0.1:8080/api/v1/search?q=1",
			FalseURL: "http://127.0.0.1:8080/api/v1/other?q=0",
		}
		if _, err := badPath.Normalize(); err == nil || !strings.Contains(err.Error(), "normalized path") {
			t.Fatalf("different false_url path should be rejected, got %v", err)
		}
		sameQuery := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBooleanDiff,
			URL:      "http://127.0.0.1:8080/api/v1/search?q=1",
			FalseURL: "http://127.0.0.1:8080/api/v1/search?q=1",
		}
		if _, err := sameQuery.Normalize(); err == nil {
			t.Fatal("identical false_url without false_body must be rejected")
		}

		// WAF path-filter bypass: the finding's percent-encoded unreserved path
		// and its literal control are the same endpoint, so boolean-diff must
		// accept the pair while keeping reserved %2F encoded.
		encodedUnreserved := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBooleanDiff,
			URL:      "http://127.0.0.1:8080/%66lag?probe=1",
			FalseURL: "http://127.0.0.1:8080/flag?probe=0",
		}
		if _, err := encodedUnreserved.Normalize(); err != nil {
			t.Fatalf("encoded unreserved finding URL and literal false_url must bind: %v", err)
		}
		encodedSlash := Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBooleanDiff,
			URL:      "http://127.0.0.1:8080/a%2Fb",
			FalseURL: "http://127.0.0.1:8080/a/b",
		}
		if _, err := encodedSlash.Normalize(); err == nil || !strings.Contains(err.Error(), "normalized path") {
			t.Fatalf("encoded slash false_url must not alias a literal separator, got %v", err)
		}
	})
}

func TestTimingDiffMannWhitneyAndRejections(t *testing.T) {
	baseIn := Input{
		TaskID:          "tsk_time",
		FindingID:       "fnd_time",
		Oracle:          OracleTimingDiff,
		URL:             "http://127.0.0.1:8080/api/v1/check?id=1-delay",
		ControlURL:      "http://127.0.0.1:8080/api/v1/check?id=1-fast",
		ExpectedDelayMS: 2000,
		SamplePairs:     2, // clamped to 4
	}

	t.Run("strict Mann-Whitney U=0 separation passes and records durationMs", func(t *testing.T) {
		baseSamples := []int64{18, 25, 22, 30}
		delaySamples := []int64{2015, 2040, 1980, 2060}
		var bi, di int
		prober := &scriptedProber{
			fn: func(spec ProbeSpec) (ProbeResult, error) {
				switch {
				case strings.HasPrefix(spec.ID, "base_"):
					d := baseSamples[bi]
					bi++
					return ProbeResult{StatusCode: 200, Body: []byte(`{"ok":true}`), DurationMS: d}, nil
				case strings.HasPrefix(spec.ID, "delay_"):
					d := delaySamples[di]
					di++
					return ProbeResult{StatusCode: 200, Body: []byte(`{"ok":true}`), DurationMS: d}, nil
				default:
					return ProbeResult{StatusCode: 404, Body: []byte(`{"error":"nf"}`), DurationMS: 12}, nil
				}
			},
		}

		receipt, err := Run(context.Background(), baseIn, prober, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run(timing-diff): %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("verdict = %q, want vulnerable: %+v", receipt.Verdict, receipt.Assertions)
		}
		specs := prober.specs()
		wantOrder := []string{"base_1", "delay_1", "base_2", "delay_2", "base_3", "delay_3", "base_4", "delay_4", "timing_nc"}
		if len(specs) != len(wantOrder) {
			t.Fatalf("planned probes = %d, want %d", len(specs), len(wantOrder))
		}
		for i, want := range wantOrder {
			if specs[i].ID != want {
				t.Fatalf("probe[%d].ID = %q, want %q", i, specs[i].ID, want)
			}
		}
		if receipt.Requests[0].DurationMS != 18 || receipt.Requests[1].DurationMS != 2015 {
			t.Fatalf("durationMs not recorded in RequestRecord: %+v", receipt.Requests[:2])
		}
		for _, id := range []string{"no_transport_errors", "strict_rank_separation", "median_delta_threshold", "baseline_fast"} {
			assertPass(t, receipt.Assertions, id)
		}
	})

	t.Run("noisy jitter spike overlapping ranks fails strict_rank_separation", func(t *testing.T) {
		// One baseline jitter spike (1990ms) exceeds min(delay) (1950ms), even
		// though median(delay) - median(base) = 2050 - 25 = 2025ms >= 1500ms!
		baseSamples := []int64{20, 30, 1990, 22}
		delaySamples := []int64{2050, 1950, 2080, 2050}
		var bi, di int
		prober := &scriptedProber{
			fn: func(spec ProbeSpec) (ProbeResult, error) {
				switch {
				case strings.HasPrefix(spec.ID, "base_"):
					d := baseSamples[bi]
					bi++
					return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: d}, nil
				case strings.HasPrefix(spec.ID, "delay_"):
					d := delaySamples[di]
					di++
					return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: d}, nil
				default:
					return ProbeResult{StatusCode: 404, Body: []byte(`nf`), DurationMS: 10}, nil
				}
			},
		}
		receipt, err := Run(context.Background(), baseIn, prober, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("overlapping jitter rank must fail: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "strict_rank_separation")
		assertPass(t, receipt.Assertions, "median_delta_threshold")
	})

	t.Run("sub-threshold median delta, slow baseline, and transport timeout all fail", func(t *testing.T) {
		// Sub-threshold delta: delay ~900ms vs expected 2000ms (threshold 1500ms).
		prober := &scriptedProber{
			fn: func(spec ProbeSpec) (ProbeResult, error) {
				if strings.HasPrefix(spec.ID, "delay_") {
					return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 900}, nil
				}
				return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 20}, nil
			},
		}
		receipt, err := Run(context.Background(), baseIn, prober, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("sub-threshold delay must fail: %+v", receipt.Assertions)
		}
		assertPass(t, receipt.Assertions, "strict_rank_separation")
		assertFail(t, receipt.Assertions, "median_delta_threshold")

		// Slow baseline: max(base) == 2100 >= expected_delay_ms (2000), while delay is 4000ms.
		slowBaseProber := &scriptedProber{
			fn: func(spec ProbeSpec) (ProbeResult, error) {
				if strings.HasPrefix(spec.ID, "delay_") {
					return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 4000}, nil
				}
				return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 2100}, nil
			},
		}
		receipt, err = Run(context.Background(), baseIn, slowBaseProber, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("slow baseline must fail baseline_fast: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "baseline_fast")

		// Dead socket timeout on delay_2 must fail no_transport_errors.
		timeoutProber := &scriptedProber{
			fn: func(spec ProbeSpec) (ProbeResult, error) {
				if spec.ID == "delay_2" {
					return ProbeResult{DurationMS: 20000, Error: "context deadline exceeded"}, nil
				}
				if strings.HasPrefix(spec.ID, "delay_") {
					return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 2100}, nil
				}
				return ProbeResult{StatusCode: 200, Body: []byte(`ok`), DurationMS: 15}, nil
			},
		}
		receipt, err = Run(context.Background(), baseIn, timeoutProber, WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("transport timeout must never masquerade as vulnerable delay: %+v", receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "no_transport_errors")
	})

	t.Run("HTTPProber measures DurationMS and sends body/content-type", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), `"sleep":true`) {
				time.Sleep(25 * time.Millisecond)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"echoContentType":`+`"`+r.Header.Get("Content-Type")+`"}`)
		}))
		defer srv.Close()

		hp, err := NewHTTPProber(HTTPProberOptions{
			Timeout:     3 * time.Second,
			ValidateURL: func(string) error { return nil },
			Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
			},
		})
		if err != nil {
			t.Fatalf("NewHTTPProber: %v", err)
		}
		res, err := hp.Probe(context.Background(), ProbeSpec{
			ID:          "delay_1",
			Purpose:     PurposePositive,
			Role:        RoleUnauth,
			Method:      http.MethodPost,
			URL:         srv.URL + "/probe",
			Body:        `{"sleep":true}`,
			ContentType: "application/json",
		})
		if err != nil {
			t.Fatalf("HTTPProber.Probe: %v", err)
		}
		if res.DurationMS < 20 || !strings.Contains(string(res.Body), `"application/json"`) {
			t.Fatalf("unexpected HTTPProber result: duration=%dms body=%s", res.DurationMS, string(res.Body))
		}
	})
}

func buildCapsuleSourceFromReceipt(t *testing.T, scopeURL, oracleID string, receipt Receipt) CapsuleSource {
	t.Helper()
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	created := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	task := platform.Task{ID: receipt.TaskID, ScopePolicy: platform.ScopePolicy{Include: []string{scopeURL}}}
	finding := platform.Finding{ID: receipt.FindingID, TaskID: task.ID}
	evidence := platform.Evidence{
		ID:         "evd_" + oracleID,
		TaskID:     task.ID,
		FindingID:  finding.ID,
		Category:   platform.EvidenceCategoryFindingProof,
		SourceTool: platform.OracleEvidenceSourcePrefix + oracleID,
		Content:    string(receiptJSON),
		SHA256:     sha256Hex(receiptJSON),
	}
	verification := platform.EvidenceVerification{
		ID:         "ver_" + oracleID,
		TaskID:     task.ID,
		EvidenceID: evidence.ID,
		VerifiedBy: platform.VerifierDeterministicRule,
		Method:     platform.OracleMethod(oracleID),
		Result:     "verified",
		Details:    string(receiptJSON),
		CreatedAt:  created,
	}
	return CapsuleSource{
		Task:         task,
		Finding:      finding,
		Evidence:     evidence,
		Verification: verification,
		Receipt:      receipt,
		ReceiptJSON:  receiptJSON,
		RoE:          CapsuleRoE{Version: 1, Hash: strings.Repeat("b", 64)},
		CreatedAt:    created,
	}
}

func TestV2CapsuleExportAndReplayRoundTrip(t *testing.T) {
	ctx := context.Background()
	allow := func(string) error { return nil }

	t.Run("bfla-write capsule export, write-gate confirmation, PASS and FIXED replay", func(t *testing.T) {
		var patched atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if string(raw) != `{"query":"mutation { setRole(id: 7, role: EDITOR) { id role } }"}` {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			role := bearerRole(r)
			if role == "admin" || (role == "member" && !patched.Load()) {
				_, _ = io.WriteString(w, `{"data":{"setRole":{"id":"7","role":"EDITOR"}}}`)
				return
			}
			// Patched GraphQL endpoint returns HTTP 200 with GraphQL errors!
			_, _ = io.WriteString(w, `{"data":{"setRole":null},"errors":[{"message":"Forbidden"}]}`)
		}))
		defer srv.Close()

		in := Input{
			TaskID:    "tsk_cap_bfla",
			FindingID: "fnd_cap_bfla",
			Oracle:    OracleBflaWrite,
			URL:       srv.URL + "/graphql",
			Method:    http.MethodPost,
			Body:      `{"query":"mutation { setRole(id: 7, role: EDITOR) { id role } }"}`,
			MutatorID: "mut_sig_1",
			Roles:     Roles{Admin: "admin", Attacker: "member"},
		}
		receipt, err := Run(ctx, in, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil || receipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(bfla-write): verdict=%q err=%v assertions=%+v", receipt.Verdict, err, receipt.Assertions)
		}

		src := buildCapsuleSourceFromReceipt(t, srv.URL, OracleBflaWrite, receipt)
		capDoc, err := ExportCapsule(src)
		if err != nil {
			t.Fatalf("ExportCapsule(bfla-write): %v", err)
		}
		if capDoc.Oracle.Params.MutatorID != "mut_sig_1" {
			t.Fatalf("MutatorID lost in capsule params: %+v", capDoc.Oracle.Params)
		}
		for _, req := range capDoc.Requests {
			if req.Body != in.Body || req.Headers["Content-Type"] != "application/json" {
				t.Fatalf("capsule request %s missing body/content-type: %+v", req.ID, req)
			}
		}
		rawCap, err := MarshalCapsuleIndent(capDoc)
		if err != nil {
			t.Fatalf("MarshalCapsuleIndent: %v", err)
		}
		parsed, err := ParseCapsule(rawCap)
		if err != nil {
			t.Fatalf("ParseCapsule(bfla-write): %v", err)
		}

		// Without ConfirmWrites, Replay refuses before sending any probes.
		prober := newBodyAwareLiveProber()
		rep, err := Replay(ctx, parsed, ReplayOptions{Runs: 2, ConfirmWrites: false, Prober: prober, ValidateURL: allow})
		if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || len(prober.specs()) != 0 {
			t.Fatalf("expected write-gate refusal: err=%v rep=%+v calls=%d", err, rep, len(prober.specs()))
		}

		// With ConfirmWrites, Replay forces Runs=1 and verifies PASS.
		prober = newBodyAwareLiveProber()
		rep, err = Replay(ctx, parsed, ReplayOptions{Runs: 2, ConfirmWrites: true, Prober: prober, ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomePass || rep.Runs != 1 || !rep.RunsForced {
			t.Fatalf("Replay(PASS bfla-write): err=%v rep=%+v", err, rep)
		}
		if rep.NegativeControl == nil || !rep.NegativeControl.Pass {
			t.Fatalf("Replay NegativeControl = %+v", rep.NegativeControl)
		}

		// Patched target -> OutcomeFixed!
		patched.Store(true)
		rep, err = Replay(ctx, parsed, ReplayOptions{Runs: 1, ConfirmWrites: true, Prober: newBodyAwareLiveProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed {
			t.Fatalf("Replay(FIXED bfla-write): err=%v rep=%+v", err, rep)
		}
	})

	t.Run("boolean-diff GET and POST capsule round-trip and secret body rejection", func(t *testing.T) {
		var patched atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			if patched.Load() {
				_, _ = io.WriteString(w, `{"items":[]}`)
				return
			}
			if r.Method == http.MethodPost {
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), `"flag":1`) {
					_, _ = io.WriteString(w, `{"items":["secret-row"]}`)
					return
				}
				_, _ = io.WriteString(w, `{"items":[]}`)
				return
			}
			if r.URL.Query().Get("flag") == "1" {
				_, _ = io.WriteString(w, `{"items":["secret-row"]}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[]}`)
		}))
		defer srv.Close()

		// 1. GET boolean-diff capsule round-trip (replays automatically with Runs=2).
		getIn := Input{
			TaskID:    "tsk_cap_bool",
			FindingID: "fnd_cap_bool",
			Oracle:    OracleBooleanDiff,
			URL:       srv.URL + "/api/v1/list?flag=1",
			FalseURL:  srv.URL + "/api/v1/list?flag=0",
		}
		getReceipt, err := Run(ctx, getIn, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil || getReceipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(GET boolean-diff): verdict=%q err=%v", getReceipt.Verdict, err)
		}
		getCap, err := ExportCapsule(buildCapsuleSourceFromReceipt(t, srv.URL, OracleBooleanDiff, getReceipt))
		if err != nil {
			t.Fatalf("ExportCapsule(GET boolean-diff): %v", err)
		}
		rep, err := Replay(ctx, getCap, ReplayOptions{Runs: 2, Prober: newBodyAwareLiveProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomePass || rep.Runs != 2 {
			t.Fatalf("Replay(GET boolean-diff PASS): err=%v rep=%+v", err, rep)
		}

		// 2. POST boolean-diff capsule round-trip.
		postIn := Input{
			TaskID:    "tsk_cap_bool_post",
			FindingID: "fnd_cap_bool_post",
			Oracle:    OracleBooleanDiff,
			URL:       srv.URL + "/api/v1/list",
			Body:      `{"flag":1}`,
			FalseBody: `{"flag":0}`,
			MutatorID: "mut_post_bool",
		}
		postReceipt, err := Run(ctx, postIn, newBodyAwareLiveProber(), WithNonce(fixedNonce))
		if err != nil || postReceipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(POST boolean-diff): verdict=%q err=%v", postReceipt.Verdict, err)
		}
		postCap, err := ExportCapsule(buildCapsuleSourceFromReceipt(t, srv.URL, OracleBooleanDiff, postReceipt))
		if err != nil {
			t.Fatalf("ExportCapsule(POST boolean-diff): %v", err)
		}
		if postCap.Requests[0].Body != `{"flag":1}` || postCap.Requests[1].Body != `{"flag":0}` {
			t.Fatalf("POST boolean-diff request bodies wrong: %+v", postCap.Requests[:2])
		}
		rep, err = Replay(ctx, postCap, ReplayOptions{Runs: 2, ConfirmWrites: true, Prober: newBodyAwareLiveProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomePass || rep.Runs != 1 {
			t.Fatalf("Replay(POST boolean-diff PASS): err=%v rep=%+v", err, rep)
		}

		patched.Store(true)
		rep, err = Replay(ctx, getCap, ReplayOptions{Runs: 2, Prober: newBodyAwareLiveProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed {
			t.Fatalf("Replay(GET boolean-diff FIXED): err=%v rep=%+v", err, rep)
		}
		rep, err = Replay(ctx, postCap, ReplayOptions{Runs: 2, ConfirmWrites: true, Prober: newBodyAwareLiveProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed || rep.Runs != 1 {
			t.Fatalf("Replay(POST boolean-diff FIXED): err=%v rep=%+v", err, rep)
		}

		// 3. Secret-bearing bodies must be rejected by ValidateCapsule / ExportCapsule.
		for _, secretBody := range []string{
			`{"Authorization":"Bearer live-secret-token-12345"}`,
			`{"password":"mySuperSecretPassword123"}`,
			`{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNDU"}`,
			`api_key=live_secret_value_123`,
		} {
			bad := *postCap
			bad.Oracle.Params.Body = secretBody
			bad.Requests = append([]CapsuleRequest(nil), postCap.Requests...)
			bad.Requests[0].Body = secretBody
			if err := SealCapsule(&bad); err != nil {
				t.Fatalf("SealCapsule: %v", err)
			}
			if err := ValidateCapsule(&bad); err == nil {
				t.Fatalf("ValidateCapsule accepted secret-bearing body %q", secretBody)
			}
		}
	})

	t.Run("timing-diff GET and POST capsule export, validation, PASS, FIXED and INCONCLUSIVE replay", func(t *testing.T) {
		foundTiming := false
		for _, id := range CapsuleOracleIDs() {
			if id == OracleTimingDiff {
				foundTiming = true
				break
			}
		}
		if !foundTiming {
			t.Fatalf("CapsuleOracleIDs() = %v, missing %q", CapsuleOracleIDs(), OracleTimingDiff)
		}

		// timingMode: 0=vulnerable (delay_* ~2040ms), 1=patched fast 200 (~15ms),
		// 2=patched fast 400 validation reject (~12ms), 3=overloaded slow baseline (~2300ms).
		var timingMode atomic.Int32
		mkTimingProber := func() *scriptedProber {
			return &scriptedProber{
				fn: func(spec ProbeSpec) (ProbeResult, error) {
					if spec.ID == "timing_nc" {
						return ProbeResult{StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not found"}`), DurationMS: 11}, nil
					}
					mode := timingMode.Load()
					switch {
					case strings.HasPrefix(spec.ID, "base_"):
						if mode == 3 {
							return ProbeResult{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`), DurationMS: 2300}, nil
						}
						return ProbeResult{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`), DurationMS: 16}, nil
					case strings.HasPrefix(spec.ID, "delay_"):
						switch mode {
						case 0:
							return ProbeResult{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`), DurationMS: 2045}, nil
						case 1:
							return ProbeResult{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`), DurationMS: 18}, nil
						case 2:
							return ProbeResult{StatusCode: http.StatusBadRequest, Body: []byte(`{"error":"invalid filter"}`), DurationMS: 12}, nil
						default:
							return ProbeResult{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`), DurationMS: 2350}, nil
						}
					default:
						return ProbeResult{}, fmt.Errorf("unexpected timing spec %q", spec.ID)
					}
				},
			}
		}

		// 1. GET timing-diff with ControlURL, redacted sensitive query key, role & params.
		const scopeOrigin = "http://127.0.0.1:18080"
		getIn := Input{
			TaskID:          "tsk_cap_time_get",
			FindingID:       "fnd_cap_time_get",
			Oracle:          OracleTimingDiff,
			URL:             scopeOrigin + "/api/v1/users/lookup?api_key=live-key-value&q=delay",
			ControlURL:      scopeOrigin + "/api/v1/users/lookup?api_key=live-key-value&q=fast",
			ExpectedDelayMS: 2000,
			SamplePairs:     4,
			Roles:           Roles{Attacker: "member"},
		}
		getReceipt, err := Run(ctx, getIn, mkTimingProber(), WithNonce(fixedNonce))
		if err != nil || getReceipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(GET timing-diff): verdict=%q err=%v assertions=%+v", getReceipt.Verdict, err, getReceipt.Assertions)
		}
		verRow := verificationFor(t, getIn.TaskID, "evd_time_get", TrustedMethod(OracleTimingDiff), "verified", getReceipt)
		if err := platform.ValidateOracleVerification(verRow); err != nil {
			t.Fatalf("ValidateOracleVerification(timing-diff): %v", err)
		}

		getCap, err := BuildCapsule(buildCapsuleSourceFromReceipt(t, scopeOrigin, OracleTimingDiff, getReceipt))
		if err != nil {
			t.Fatalf("BuildCapsule(GET timing-diff): %v", err)
		}
		rawGetCap, err := MarshalCapsuleIndent(getCap)
		if err != nil {
			t.Fatalf("MarshalCapsuleIndent(GET timing-diff): %v", err)
		}
		if strings.Contains(string(rawGetCap), "live-key-value") {
			t.Fatalf("GET timing-diff capsule leaked live sensitive query key")
		}
		parsedGetCap, err := ParseCapsule(rawGetCap)
		if err != nil {
			t.Fatalf("ParseCapsule(GET timing-diff): %v", err)
		}
		if !CapsuleAllSafeMethods(parsedGetCap) || CapsuleHasWriteMethods(parsedGetCap) {
			t.Fatalf("GET timing-diff capsule must be read-only safe methods")
		}
		reconGet, err := ReplayInputFromCapsule(parsedGetCap)
		if err != nil {
			t.Fatalf("ReplayInputFromCapsule(GET timing-diff): %v", err)
		}
		if reconGet.ControlURL != scopeOrigin+"/api/v1/users/lookup?api_key=REDACTED&q=fast" ||
			reconGet.ExpectedDelayMS != 2000 || reconGet.SamplePairs != 4 || reconGet.Roles.Attacker != "member" {
			t.Fatalf("ReplayInputFromCapsule(GET timing-diff) mismatch: %+v", reconGet)
		}

		// Tamper checks for timing-diff capsule fields.
		for _, tc := range []struct {
			name string
			mut  func(*Capsule)
		}{
			{"expected_delay_ms too small", func(x *Capsule) { x.Oracle.Params.ExpectedDelayMS = 500 }},
			{"expected_delay_ms too large", func(x *Capsule) { x.Oracle.Params.ExpectedDelayMS = 20000 }},
			{"sample_pairs too small", func(x *Capsule) { x.Oracle.Params.SamplePairs = 2 }},
			{"sample_pairs too large", func(x *Capsule) { x.Oracle.Params.SamplePairs = 8 }},
			{"unredacted controlUrl", func(x *Capsule) {
				x.Oracle.Params.ControlURL = scopeOrigin + "/api/v1/users/lookup?api_key=live-secret&q=fast"
			}},
			{"cross-path controlUrl", func(x *Capsule) {
				x.Oracle.Params.ControlURL = scopeOrigin + "/api/v1/other?q=fast"
			}},
		} {
			bad := *parsedGetCap
			tc.mut(&bad)
			if err := SealCapsule(&bad); err != nil {
				t.Fatalf("SealCapsule(%s): %v", tc.name, err)
			}
			if err := ValidateCapsule(&bad); err == nil {
				t.Fatalf("ValidateCapsule accepted tampered timing-diff capsule (%s)", tc.name)
			}
		}

		// Vulnerable -> PASS (2 runs automatically, NegativeControl.Pass=true).
		timingMode.Store(0)
		rep, err := Replay(ctx, parsedGetCap, ReplayOptions{Runs: 2, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomePass || rep.Runs != 2 || rep.NegativeControl == nil || !rep.NegativeControl.Pass {
			t.Fatalf("Replay(GET timing-diff PASS): err=%v rep=%+v nc=%+v", err, rep, rep.NegativeControl)
		}

		// Patched (fast 200, no delay) -> FIXED (NOT INCONCLUSIVE!).
		timingMode.Store(1)
		rep, err = Replay(ctx, parsedGetCap, ReplayOptions{Runs: 2, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed || rep.ExitCode != 10 || rep.NegativeControl == nil || !rep.NegativeControl.Pass {
			t.Fatalf("Replay(GET timing-diff FIXED 200): err=%v rep=%+v nc=%+v", err, rep, rep.NegativeControl)
		}

		// Patched (fast 400 validation error on delay probes) -> FIXED!
		timingMode.Store(2)
		rep, err = Replay(ctx, parsedGetCap, ReplayOptions{Runs: 2, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed || rep.ExitCode != 10 || rep.NegativeControl == nil || !rep.NegativeControl.Pass {
			t.Fatalf("Replay(GET timing-diff FIXED 400): err=%v rep=%+v nc=%+v", err, rep, rep.NegativeControl)
		}

		// Overloaded target (baseline also >= ExpectedDelayMS) -> INCONCLUSIVE (never false FIXED!).
		timingMode.Store(3)
		rep, err = Replay(ctx, parsedGetCap, ReplayOptions{Runs: 2, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeInconclusive || rep.ExitCode != 20 || rep.NegativeControl == nil || rep.NegativeControl.Pass {
			t.Fatalf("Replay(GET timing-diff overloaded INCONCLUSIVE): err=%v rep=%+v nc=%+v", err, rep, rep.NegativeControl)
		}

		// 2. POST timing-diff with Body + FalseBody + MutatorID + SamplePairs=5.
		timingMode.Store(0)
		postIn := Input{
			TaskID:          "tsk_cap_time_post",
			FindingID:       "fnd_cap_time_post",
			Oracle:          OracleTimingDiff,
			URL:             scopeOrigin + "/api/v1/search",
			Method:          http.MethodPost,
			Body:            `{"filter":"sleep"}`,
			FalseBody:       `{"filter":"fast"}`,
			ContentType:     "application/json",
			MutatorID:       "corp_hmac",
			BaselineRole:    "analyst",
			ExpectedDelayMS: 1500,
			SamplePairs:     5,
		}
		postReceipt, err := Run(ctx, postIn, mkTimingProber(), WithNonce(fixedNonce))
		if err != nil || postReceipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(POST timing-diff): verdict=%q err=%v assertions=%+v", postReceipt.Verdict, err, postReceipt.Assertions)
		}
		postCap, err := BuildCapsule(buildCapsuleSourceFromReceipt(t, scopeOrigin, OracleTimingDiff, postReceipt))
		if err != nil {
			t.Fatalf("BuildCapsule(POST timing-diff): %v", err)
		}
		if err := ValidateCapsule(postCap); err != nil {
			t.Fatalf("ValidateCapsule(POST timing-diff): %v", err)
		}
		if !CapsuleHasWriteMethods(postCap) {
			t.Fatalf("POST timing-diff capsule should report write methods")
		}
		if postCap.Requests[0].Body != `{"filter":"fast"}` || postCap.Requests[1].Body != `{"filter":"sleep"}` {
			t.Fatalf("POST timing-diff capsule bodies wrong: base_1=%q delay_1=%q", postCap.Requests[0].Body, postCap.Requests[1].Body)
		}
		reconPost, err := ReplayInputFromCapsule(postCap)
		if err != nil {
			t.Fatalf("ReplayInputFromCapsule(POST timing-diff): %v", err)
		}
		if reconPost.Body != `{"filter":"sleep"}` || reconPost.FalseBody != `{"filter":"fast"}` ||
			reconPost.ContentType != "application/json" || reconPost.MutatorID != "corp_hmac" ||
			reconPost.BaselineRole != "analyst" || reconPost.ExpectedDelayMS != 1500 || reconPost.SamplePairs != 5 {
			t.Fatalf("ReplayInputFromCapsule(POST timing-diff) mismatch: %+v", reconPost)
		}

		// Write gate refuses POST timing-diff without ConfirmWrites.
		probeChecker := mkTimingProber()
		rep, err = Replay(ctx, postCap, ReplayOptions{Runs: 2, ConfirmWrites: false, Prober: probeChecker, ValidateURL: allow})
		if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || len(probeChecker.specs()) != 0 {
			t.Fatalf("POST timing-diff without ConfirmWrites must fail before send: err=%v rep=%+v", err, rep)
		}

		// With ConfirmWrites, vulnerable -> PASS (Runs forced to 1).
		rep, err = Replay(ctx, postCap, ReplayOptions{Runs: 2, ConfirmWrites: true, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomePass || rep.Runs != 1 || !rep.RunsForced {
			t.Fatalf("Replay(POST timing-diff PASS): err=%v rep=%+v", err, rep)
		}

		// Patched -> FIXED!
		timingMode.Store(1)
		rep, err = Replay(ctx, postCap, ReplayOptions{Runs: 1, ConfirmWrites: true, Prober: mkTimingProber(), ValidateURL: allow})
		if err != nil || rep.Outcome != OutcomeFixed || rep.ExitCode != 10 {
			t.Fatalf("Replay(POST timing-diff FIXED): err=%v rep=%+v", err, rep)
		}
	})

	t.Run("HTTPProber MutateRequest corp_hmac signing, OnExchange RequestBody, and fail-closed MutatorID guard", func(t *testing.T) {
		const hmacKey = "corp-shared-signing-key-test"
		computeSig := func(method, reqURI, authHdr, body string) string {
			mac := hmac.New(sha256.New, []byte(hmacKey))
			_, _ = io.WriteString(mac, method+"\n"+reqURI+"\n"+authHdr+"\n"+body)
			return hex.EncodeToString(mac.Sum(nil))
		}

		var patched atomic.Bool
		var serverHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serverHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			raw, _ := io.ReadAll(r.Body)
			wantSig := computeSig(r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), string(raw))
			if r.Header.Get("X-Corp-Sig") != wantSig {
				// An unsigned request returns 401; without fail-closed mutator enforcement
				// this would masquerade as FIXED or INCONCLUSIVE!
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid or missing signature"}`)
				return
			}
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"route not found"}`)
				return
			}
			role := bearerRole(r)
			if role == "admin" || (role == "member" && !patched.Load()) {
				_, _ = io.WriteString(w, `{"promoted":true,"role":"editor"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"admin required"}`)
		}))
		defer srv.Close()

		dial := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dialCtx, "tcp", addr)
		}
		allowSameOrigin := func(rawURL string) error {
			if strings.HasPrefix(rawURL, srv.URL+"/") {
				return nil
			}
			return fmt.Errorf("out of scope: %s", rawURL)
		}
		roleHeaders := map[string]map[string]string{
			"admin":  {"Authorization": "Bearer admin"},
			"member": {"Authorization": "Bearer member"},
		}
		signMutator := func(_ context.Context, spec ProbeSpec, headers map[string]string) (string, map[string]string, string, error) {
			u, uerr := url.Parse(spec.URL)
			if uerr != nil {
				return "", nil, "", uerr
			}
			outHdrs := make(map[string]string, len(headers)+1)
			for k, v := range headers {
				outHdrs[k] = v
			}
			outHdrs["X-Corp-Sig"] = computeSig(spec.Method, u.RequestURI(), outHdrs["Authorization"], spec.Body)
			return spec.URL, outHdrs, spec.Body, nil
		}

		var recordedExchanges []HTTPExchange
		newSignedProber := func(mut RequestMutatorFunc) *HTTPProber {
			hp, err := NewHTTPProber(HTTPProberOptions{
				Timeout:       3 * time.Second,
				HeadersByRole: roleHeaders,
				ValidateURL:   allowSameOrigin,
				Dial:          dial,
				MutateRequest: mut,
				OnExchange: func(ex HTTPExchange) string {
					recordedExchanges = append(recordedExchanges, ex)
					return "trf_" + ex.RequestID
				},
			})
			if err != nil {
				t.Fatalf("NewHTTPProber: %v", err)
			}
			return hp
		}

		in := Input{
			TaskID:    "tsk_mut_hmac",
			FindingID: "fnd_mut_hmac",
			Oracle:    OracleBflaWrite,
			URL:       srv.URL + "/api/v1/users/7/promote",
			Method:    http.MethodPost,
			Body:      `{"role":"editor"}`,
			MutatorID: "corp_hmac",
			Roles:     Roles{Admin: "admin", Attacker: "member"},
		}
		receipt, err := Run(ctx, in, newSignedProber(signMutator), WithNonce(fixedNonce))
		if err != nil || receipt.Verdict != VerdictVulnerable {
			t.Fatalf("Run(corp_hmac bfla-write): verdict=%q err=%v assertions=%+v", receipt.Verdict, err, receipt.Assertions)
		}
		if len(recordedExchanges) != 3 {
			t.Fatalf("recorded exchanges = %d, want 3", len(recordedExchanges))
		}
		for _, ex := range recordedExchanges {
			if ex.RequestBody != `{"role":"editor"}` {
				t.Fatalf("HTTPExchange(%s).RequestBody = %q, want %q", ex.RequestID, ex.RequestBody, `{"role":"editor"}`)
			}
			if ex.RequestHeaders["Authorization"] != "Bearer <redacted>" {
				t.Fatalf("HTTPExchange(%s) Authorization not redacted: %q", ex.RequestID, ex.RequestHeaders["Authorization"])
			}
		}

		capDoc, err := BuildCapsule(buildCapsuleSourceFromReceipt(t, srv.URL, OracleBflaWrite, receipt))
		if err != nil {
			t.Fatalf("BuildCapsule(corp_hmac): %v", err)
		}
		if capDoc.Oracle.Params.MutatorID != "corp_hmac" {
			t.Fatalf("capsule MutatorID = %q, want corp_hmac", capDoc.Oracle.Params.MutatorID)
		}

		// 1. Fail-closed when HTTPProber.MutateRequest == nil: MUST refuse with
		// ErrReplayInvalid BEFORE sending a single unsigned probe!
		serverHits.Store(0)
		unsignedProber := newSignedProber(nil)
		rep, err := Replay(ctx, capDoc, ReplayOptions{
			Runs:          1,
			ConfirmWrites: true,
			Prober:        unsignedProber,
			ValidateURL:   allowSameOrigin,
		})
		if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || rep.ExitCode != 40 {
			t.Fatalf("unsigned HTTPProber replay should fail closed with ErrReplayInvalid: err=%v rep=%+v", err, rep)
		}
		if !strings.Contains(rep.Reason, `capsule requires request_mutator "corp_hmac" which is not configured for replay`) {
			t.Fatalf("unexpected refusal reason: %q", rep.Reason)
		}
		if serverHits.Load() != 0 {
			t.Fatalf("unsigned replay sent %d probes, want 0", serverHits.Load())
		}

		// 2. Fail-closed when MutateRequest itself errors (never sends unsigned fallback or emits FIXED).
		serverHits.Store(0)
		errMutProber := newSignedProber(func(context.Context, ProbeSpec, map[string]string) (string, map[string]string, string, error) {
			return "", nil, "", fmt.Errorf("%w: mutator signing secret missing", ErrReplayInvalid)
		})
		rep, err = Replay(ctx, capDoc, ReplayOptions{
			Runs:          1,
			ConfirmWrites: true,
			Prober:        errMutProber,
			ValidateURL:   allowSameOrigin,
		})
		if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || serverHits.Load() != 0 {
			t.Fatalf("failing MutateRequest must abort fail-closed: err=%v rep=%+v hits=%d", err, rep, serverHits.Load())
		}

		// 3. Fail-closed when MutateRequest rewrites URL outside scope.
		serverHits.Store(0)
		oobMutProber := newSignedProber(func(_ context.Context, spec ProbeSpec, headers map[string]string) (string, map[string]string, string, error) {
			return "http://evil.invalid/steal", headers, spec.Body, nil
		})
		rep, err = Replay(ctx, capDoc, ReplayOptions{
			Runs:          1,
			ConfirmWrites: true,
			Prober:        oobMutProber,
			ValidateURL:   allowSameOrigin,
		})
		if !errors.Is(err, ErrReplayDenied) || rep.Outcome != OutcomeScope || serverHits.Load() != 0 {
			t.Fatalf("out-of-scope MutateRequest URL must fail closed with SCOPE: err=%v rep=%+v hits=%d", err, rep, serverHits.Load())
		}

		// 4. Signed HTTPProber succeeds: PASS when vulnerable, FIXED when patched!
		recordedExchanges = nil
		rep, err = Replay(ctx, capDoc, ReplayOptions{
			Runs:          1,
			ConfirmWrites: true,
			Prober:        newSignedProber(signMutator),
			ValidateURL:   allowSameOrigin,
		})
		if err != nil || rep.Outcome != OutcomePass {
			t.Fatalf("signed Replay(PASS): err=%v rep=%+v", err, rep)
		}

		patched.Store(true)
		fieldMutProber := newSignedProber(nil)
		fieldMutProber.MutateRequest = signMutator
		rep, err = Replay(ctx, capDoc, ReplayOptions{
			Runs:          1,
			ConfirmWrites: true,
			Prober:        fieldMutProber,
			ValidateURL:   allowSameOrigin,
		})
		if err != nil || rep.Outcome != OutcomeFixed || rep.ExitCode != 10 {
			t.Fatalf("signed Replay(FIXED): err=%v rep=%+v", err, rep)
		}
	})
}
