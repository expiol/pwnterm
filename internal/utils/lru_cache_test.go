package utils

import "testing"

func TestLRUCacheSetGetHasDelete(t *testing.T) {
	c := NewLRUCache[string, int](2)
	if _, ok := c.Get("missing"); ok {
		t.Fatal("empty cache should miss")
	}
	c.Set("a", 1)
	c.Set("b", 2)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("Get(a) = (%d,%v), want (1,true)", v, ok)
	}
	if !c.Has("b") {
		t.Fatal("Has(b) should be true")
	}
	if c.Size() != 2 {
		t.Fatalf("Size = %d, want 2", c.Size())
	}
	if !c.Delete("a") {
		t.Fatal("Delete(a) should report removal")
	}
	if c.Has("a") {
		t.Fatal("a should be gone after delete")
	}
}

func TestLRUCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := NewLRUCache[string, int](2)
	c.Set("a", 1)
	c.Set("b", 2)
	// Access "a" so "b" becomes least-recently-used.
	c.Get("a")
	c.Set("c", 3) // evicts "b"
	if c.Has("b") {
		t.Fatal("b should have been evicted")
	}
	if !c.Has("a") || !c.Has("c") {
		t.Fatal("a and c should remain")
	}
}

func TestLRUCachePeekDoesNotChangeRecency(t *testing.T) {
	c := NewLRUCache[string, int](2)
	c.Set("a", 1)
	c.Set("b", 2)
	// Peek "a" should NOT protect it from eviction.
	if v, ok := c.Peek("a"); !ok || v != 1 {
		t.Fatalf("Peek(a) = (%d,%v), want (1,true)", v, ok)
	}
	c.Set("c", 3) // with LRU order unchanged, "a" (oldest) is evicted
	if c.Has("a") {
		t.Fatal("a should be evicted since Peek did not refresh recency")
	}
}

func TestLRUCacheUpdateExistingKey(t *testing.T) {
	c := NewLRUCache[string, int](2)
	c.Set("a", 1)
	c.Set("a", 99)
	if v, _ := c.Get("a"); v != 99 {
		t.Fatalf("updated Get(a) = %d, want 99", v)
	}
	if c.Size() != 1 {
		t.Fatalf("Size = %d, want 1 after update", c.Size())
	}
}

func TestLRUCacheClear(t *testing.T) {
	c := NewLRUCache[string, int](3)
	c.Set("a", 1)
	c.Set("b", 2)
	c.Clear()
	if c.Size() != 0 {
		t.Fatalf("Size after Clear = %d, want 0", c.Size())
	}
}
