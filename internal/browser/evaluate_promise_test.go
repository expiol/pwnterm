package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionEvaluateAwaitsPromise(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":42}`))
	}))
	defer srv.Close()

	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}

	var got float64
	if err := sess.Evaluate(`fetch('/api/value').then(r => r.json()).then(j => j.value)`, &got); err != nil {
		t.Fatalf("Evaluate promise: %v", err)
	}
	if got != 42 {
		t.Fatalf("awaited promise result = %v, want 42", got)
	}
}
