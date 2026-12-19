package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// replayToggleHandler is a Kestrel-like fixture with the two lab switches:
// patched fixes both the BOLA and the backup exposure; soft200 makes unknown
// paths (including the random negative-control path) return a decoy page.
func replayToggleHandler(patched, soft *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := bearerRole(r)
		path := strings.TrimRight(r.URL.Path, "/")
		write := func(code int, body string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
		switch {
		case path == "/api/v1/invoices/1001":
			if role != "admin" && role != "analyst" {
				write(401, `{"error":"unauthorized"}`)
				return
			}
			if patched.Load() && role != "admin" {
				write(403, `{"error":"forbidden"}`)
				return
			}
			write(200, `{"invoiceId":"1001","owner":"admin","amount":184000}`)
		case path == "/api/v1/backup/users.json":
			if patched.Load() {
				if role == "unauth" || role == "" {
					write(401, `{"error":"legacy backup export disabled"}`)
				} else {
					write(403, `{"error":"legacy backup export disabled"}`)
				}
				return
			}
			write(200, `{"generatedAt":"2026-12-01","users":[{"id":1,"email":"admin@kestrel.local","passwordHash":"$2b$12$hash"}]}`)
		default:
			if soft.Load() {
				write(200, `{"page":"kestrel-crm-spa","email":"decoy@kestrel.local","note":"soft-200 decoy"}`)
				return
			}
			write(404, `{"error":"not found"}`)
		}
	})
}

type countingProber struct {
	inner Prober
	n     atomic.Int32
}

func (p *countingProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	p.n.Add(1)
	return p.inner.Probe(ctx, spec)
}

func (p *countingProber) count() int { return int(p.n.Load()) }

// flipAfterProber flips the lab switch once, exactly when the given probe call
// is about to run (used to make run 1 and run 2 see different targets).
type flipAfterProber struct {
	inner Prober
	after int
	flip  func()
	n     int
}

func (p *flipAfterProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	if p.n == p.after && p.flip != nil {
		p.flip()
	}
	p.n++
	return p.inner.Probe(ctx, spec)
}

func TestReplayOutcomesAndWriteGate(t *testing.T) {
	var patched, soft atomic.Bool
	handler := replayToggleHandler(&patched, &soft)
	allow := func(string) error { return nil }
	ctx := context.Background()

	// BOLA capsule from the unpatched target.
	f := newCapsuleFixtureWithHandler(t, OracleBolaDiff, false, handler)

	// --- PASS: 2 consistent vulnerable runs, recorded NC nonce reused.
	rep, err := Replay(ctx, f.capsule, ReplayOptions{Runs: 2, Prober: newLiveProber(), ValidateURL: allow})
	if err != nil {
		t.Fatalf("Replay(PASS): %v", err)
	}
	if rep.Outcome != OutcomePass || rep.ExitCode != 0 || !rep.Deterministic || rep.Runs != 2 {
		t.Fatalf("PASS report = %+v", rep)
	}
	if len(rep.Receipts) != 2 || len(rep.Matrix) != 4 || len(rep.BaselineDrift) != 0 {
		t.Fatalf("PASS report receipts/matrix/drift = %d/%d/%d", len(rep.Receipts), len(rep.Matrix), len(rep.BaselineDrift))
	}
	for i, rc := range rep.Receipts {
		if rc.NegativeControl == nil || rc.NegativeControl.Nonce != fixedNonce {
			t.Fatalf("run %d did not pin the recorded NC nonce: %+v", i+1, rc.NegativeControl)
		}
	}
	if rep.NegativeControl == nil || !rep.NegativeControl.Pass {
		t.Fatalf("PASS NC = %+v", rep.NegativeControl)
	}

	// --- FIXED: patched target, NC passes, positive assertions fail.
	patched.Store(true)
	rep, err = Replay(ctx, f.capsule, ReplayOptions{Runs: 2, Prober: newLiveProber(), ValidateURL: allow})
	if err != nil {
		t.Fatalf("Replay(FIXED): %v", err)
	}
	if rep.Outcome != OutcomeFixed || rep.ExitCode != 10 || !rep.Deterministic {
		t.Fatalf("FIXED report = %+v", rep)
	}
	for i, rc := range rep.Receipts {
		if rc.Verdict != VerdictInsufficient {
			t.Fatalf("FIXED run %d verdict = %q", i+1, rc.Verdict)
		}
	}
	if rep.NegativeControl == nil || !rep.NegativeControl.Pass {
		t.Fatalf("FIXED must keep NC passing: %+v", rep.NegativeControl)
	}
	if len(rep.BaselineDrift) == 0 {
		t.Fatalf("FIXED report should include baseline drift")
	}
	driftSeen := false
	for _, d := range rep.BaselineDrift {
		if d.RequestID == "attacker" && d.StatusBefore == 200 && d.StatusAfter == 403 {
			driftSeen = true
		}
	}
	if !driftSeen {
		t.Fatalf("FIXED drift missing attacker 200->403: %+v", rep.BaselineDrift)
	}

	// --- INCONCLUSIVE: runs disagree (run 1 vulnerable, run 2 patched).
	patched.Store(false)
	fp := &flipAfterProber{inner: newLiveProber(), after: 4, flip: func() { patched.Store(true) }}
	if len(f.capsule.Requests) != 4 {
		t.Fatalf("expected 4 probes per BOLA run, got %d", len(f.capsule.Requests))
	}
	rep, err = Replay(ctx, f.capsule, ReplayOptions{Runs: 2, Prober: fp, ValidateURL: allow})
	if err != nil {
		t.Fatalf("Replay(disagree): %v", err)
	}
	if rep.Outcome != OutcomeInconclusive || rep.ExitCode != 20 || rep.Deterministic {
		t.Fatalf("disagreement report = %+v", rep)
	}
	if rep.Receipts[0].Verdict == rep.Receipts[1].Verdict {
		t.Fatalf("test setup: expected different verdicts across runs: %q/%q", rep.Receipts[0].Verdict, rep.Receipts[1].Verdict)
	}

	// --- INCONCLUSIVE: soft-200 makes the exposure negative control fail.
	patched.Store(false)
	soft.Store(false)
	fe := newCapsuleFixtureWithHandler(t, OracleUnauthExposure, false, handler)
	soft.Store(true)
	rep, err = Replay(ctx, fe.capsule, ReplayOptions{Runs: 2, Prober: newLiveProber(), ValidateURL: allow})
	if err != nil {
		t.Fatalf("Replay(soft200): %v", err)
	}
	if rep.Outcome != OutcomeInconclusive || rep.ExitCode != 20 {
		t.Fatalf("soft-200 report = %+v", rep)
	}
	if rep.NegativeControl == nil || rep.NegativeControl.Pass {
		t.Fatalf("soft-200 NC must fail: %+v", rep.NegativeControl)
	}
	soft.Store(false)

	// --- Write gate: a structurally valid POST capsule is refused (INVALID,
	// zero probes) without --confirm-writes; with it, runs are forced to 1.
	wc := *f.capsule
	wc.Requests = append([]CapsuleRequest{}, f.capsule.Requests...)
	for i := range wc.Requests {
		wc.Requests[i].Method = "POST"
	}
	wc.Oracle.Method = "POST"
	if err := SealCapsule(&wc); err != nil {
		t.Fatalf("seal write capsule: %v", err)
	}
	cp := &countingProber{inner: newLiveProber()}
	rep, err = Replay(ctx, &wc, ReplayOptions{Runs: 2, Prober: cp, ValidateURL: allow})
	if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || cp.count() != 0 {
		t.Fatalf("write capsule without confirm: err=%v report=%+v probes=%d", err, rep, cp.count())
	}
	if !strings.Contains(rep.Reason, "--confirm-writes") {
		t.Fatalf("write gate reason = %q", rep.Reason)
	}
	cp = &countingProber{inner: newLiveProber()}
	rep, err = Replay(ctx, &wc, ReplayOptions{Runs: 2, ConfirmWrites: true, Prober: cp, ValidateURL: allow})
	if err != nil {
		t.Fatalf("confirmed write replay: %v", err)
	}
	if rep.Runs != 1 || !rep.RunsForced || len(rep.Receipts) != 1 || cp.count() != 4 {
		t.Fatalf("confirmed write replay must force runs=1: runs=%d forced=%t receipts=%d probes=%d", rep.Runs, rep.RunsForced, len(rep.Receipts), cp.count())
	}

	// --- Scope refusal before any request: ValidateURL denies => SCOPE, 0 probes.
	cp = &countingProber{inner: newLiveProber()}
	deny := func(string) error { return errors.New("denied by test policy") }
	rep, err = Replay(ctx, f.capsule, ReplayOptions{Runs: 2, Prober: cp, ValidateURL: deny})
	if !errors.Is(err, ErrReplayDenied) || rep.Outcome != OutcomeScope || rep.ExitCode != 30 || cp.count() != 0 {
		t.Fatalf("pre-send scope refusal: err=%v report=%+v probes=%d", err, rep, cp.count())
	}

	// --- Tampered capsule: digest mismatch => INVALID, 0 probes.
	bad := *f.capsule
	bad.CapsuleDigest = strings.Repeat("0", 64)
	cp = &countingProber{inner: newLiveProber()}
	rep, err = Replay(ctx, &bad, ReplayOptions{Runs: 2, Prober: cp, ValidateURL: allow})
	if !errors.Is(err, ErrReplayInvalid) || rep.Outcome != OutcomeInvalid || rep.ExitCode != 40 || cp.count() != 0 {
		t.Fatalf("tampered replay: err=%v report=%+v probes=%d", err, rep, cp.count())
	}
}

func TestHTTPProberScopesRedirectsAndScrubs(t *testing.T) {
	ctx := context.Background()
	var sawEvil atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "Bearer adm-secret-value" {
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
	})
	mux.HandleFunc("/in-scope-redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	mux.HandleFunc("/out-scope-redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
	})
	mux.HandleFunc("/evil-target", func(w http.ResponseWriter, r *http.Request) {
		sawEvil.Store(true)
		_, _ = io.WriteString(w, `{"evil":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var exchanges []HTTPExchange
	var dials atomic.Int32
	allowSameHost := func(raw string) error {
		if strings.HasPrefix(raw, srv.URL+"/") {
			return nil
		}
		return fmt.Errorf("out of scope: %s", raw)
	}
	dial := func(dialCtx context.Context, targetForScope, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dialCtx, "tcp", addr)
	}
	prober, err := NewHTTPProber(HTTPProberOptions{
		Timeout:       3 * time.Second,
		HeadersByRole: map[string]map[string]string{"admin": {"Authorization": "Bearer adm-secret-value"}},
		ValidateURL:   allowSameHost,
		Dial:          dial,
		Secrets:       &ResolvedIdentities{Secrets: []string{"adm-secret-value"}},
		OnExchange: func(ex HTTPExchange) string {
			exchanges = append(exchanges, ex)
			return "trf_test_" + ex.RequestID
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPProber: %v", err)
	}

	// Admin role gets its credential through the header map; the exchange record
	// is redacted. The token itself never appears in the redacted URL/headers.
	res, err := prober.Probe(ctx, ProbeSpec{ID: "owner", Purpose: PurposePositive, Role: "admin", Method: "GET", URL: srv.URL + "/ok"})
	if err != nil || res.StatusCode != 200 || res.TrafficID != "trf_test_owner" {
		t.Fatalf("admin probe: res=%+v err=%v", res, err)
	}
	if len(exchanges) != 1 {
		t.Fatalf("OnExchange calls = %d, want 1", len(exchanges))
	}
	if got := exchanges[0].RequestHeaders["Authorization"]; got != "Bearer <redacted>" {
		t.Fatalf("OnExchange Authorization not redacted: %q", got)
	}

	// unauth is implicit and must NOT receive the admin header.
	res, err = prober.Probe(ctx, ProbeSpec{ID: "unauth", Purpose: PurposePositive, Role: RoleUnauth, Method: "GET", URL: srv.URL + "/ok"})
	if err != nil || res.StatusCode != 401 {
		t.Fatalf("unauth probe should be credential-stripped (401): res=%+v err=%v", res, err)
	}

	// In-scope redirect: hop validated, 3xx returned as-is (NOT followed).
	res, err = prober.Probe(ctx, ProbeSpec{ID: "redir_ok", Purpose: PurposePositive, Role: "admin", Method: "GET", URL: srv.URL + "/in-scope-redirect"})
	if err != nil || res.StatusCode != 302 {
		t.Fatalf("in-scope redirect: res=%+v err=%v", res, err)
	}

	// Out-of-scope redirect: the hop is refused before dial; the evil target is
	// never requested and the probe aborts with ErrReplayDenied.
	_, err = prober.Probe(ctx, ProbeSpec{ID: "redir_bad", Purpose: PurposePositive, Role: "admin", Method: "GET", URL: srv.URL + "/out-scope-redirect"})
	if !errors.Is(err, ErrReplayDenied) {
		t.Fatalf("out-of-scope redirect error = %v, want ErrReplayDenied", err)
	}
	if sawEvil.Load() {
		t.Fatalf("out-of-scope redirect target was requested")
	}

	// ValidateURL runs before the dial: a denied URL never dials.
	beforeDials := dials.Load()
	denyProber, err := NewHTTPProber(HTTPProberOptions{
		HeadersByRole: map[string]map[string]string{"admin": {"Authorization": "Bearer adm-secret-value"}},
		ValidateURL:   func(string) error { return errors.New("denied") },
		Dial:          dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = denyProber.Probe(ctx, ProbeSpec{ID: "x", Role: "admin", Method: "GET", URL: srv.URL + "/ok"})
	if !errors.Is(err, ErrReplayDenied) {
		t.Fatalf("validate-before-dial error = %v", err)
	}
	if dials.Load() != beforeDials {
		t.Fatalf("denied URL was dialed")
	}

	// Transport errors must never echo the secret-bearing actual URL or the
	// secret itself.
	leakProber, err := NewHTTPProber(HTTPProberOptions{
		Timeout:     2 * time.Second,
		ValidateURL: func(string) error { return nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("simulated dial failure targeting the actual url")
		},
		Secrets: &ResolvedIdentities{Secrets: []string{"SUPERSECRETVALUE"}},
		URLByRequest: map[string]string{
			"leak": "http://127.0.0.1:1/secret?token=SUPERSECRETVALUE&view=full",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = leakProber.Probe(ctx, ProbeSpec{ID: "leak", Role: RoleUnauth, Method: "GET", URL: "http://127.0.0.1:1/secret?token=REDACTED&view=full"})
	if err != nil {
		t.Fatalf("transport error should be a ProbeResult.Error, not a fatal error: %v", err)
	}
	if res.Error == "" {
		t.Fatalf("expected a transport error result")
	}
	if strings.Contains(res.Error, "SUPERSECRETVALUE") {
		t.Fatalf("transport error echoed the injected secret: %q", res.Error)
	}
	if !strings.Contains(res.Error, "token=REDACTED") && !strings.Contains(res.Error, "<redacted>") {
		t.Fatalf("transport error should use the redacted url/marker: %q", res.Error)
	}

	// Fail closed without a scope validator or gateway dialer.
	if _, err := NewHTTPProber(HTTPProberOptions{Dial: dial}); err == nil {
		t.Fatalf("NewHTTPProber must require ValidateURL")
	}
	if _, err := NewHTTPProber(HTTPProberOptions{ValidateURL: allowSameHost}); err == nil {
		t.Fatalf("NewHTTPProber must require a Dial function (no direct-dial fallback)")
	}
}
