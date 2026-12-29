package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionNavigateWithTimeout(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte("slow-ok"))
	}))
	defer srv.Close()

	mgrShort := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgrShort.CloseAll() }()
	short, err := mgrShort.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch short: %v", err)
	}
	if err := short.NavigateWithTimeout(srv.URL+"/", 200*time.Millisecond); err == nil {
		t.Fatal("NavigateWithTimeout(200ms) succeeded on a 2s response; timeout was not honored")
	}

	mgrLong := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgrLong.CloseAll() }()
	long, err := mgrLong.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch long: %v", err)
	}
	if err := long.NavigateWithTimeout(srv.URL+"/", 8*time.Second); err != nil {
		t.Fatalf("NavigateWithTimeout(8s) failed on a 2s response: %v", err)
	}
}
