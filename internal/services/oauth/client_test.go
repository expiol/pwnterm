package oauth

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireLockReleaseCycle(t *testing.T) {
	c := &OAuthClient{lockPath: filepath.Join(t.TempDir(), ".oauth.lock")}

	release, err := c.acquireLock()
	if err != nil {
		t.Fatalf("acquireLock() error = %v", err)
	}
	release()

	release2, err := c.acquireLock()
	if err != nil {
		t.Fatalf("re-acquire after release error = %v", err)
	}
	release2()
}

func TestAcquireLockFailsWhenFreshlyHeld(t *testing.T) {
	c := &OAuthClient{lockPath: filepath.Join(t.TempDir(), ".oauth.lock")}
	if err := os.WriteFile(c.lockPath, []byte("pid=1\n"), 0o600); err != nil {
		t.Fatalf("seed lock file: %v", err)
	}
	if _, err := c.acquireLock(); err == nil {
		t.Fatal("acquireLock() = nil error, want failure while a fresh lock is held")
	}
}

func TestAcquireLockReclaimsStaleLock(t *testing.T) {
	c := &OAuthClient{lockPath: filepath.Join(t.TempDir(), ".oauth.lock")}
	if err := os.WriteFile(c.lockPath, []byte("pid=1\n"), 0o600); err != nil {
		t.Fatalf("seed lock file: %v", err)
	}
	// Age the lock well past the stale threshold to simulate a crashed holder.
	old := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(c.lockPath, old, old); err != nil {
		t.Fatalf("age lock file: %v", err)
	}

	release, err := c.acquireLock()
	if err != nil {
		t.Fatalf("acquireLock() should reclaim a stale lock, got error = %v", err)
	}
	release()
}
