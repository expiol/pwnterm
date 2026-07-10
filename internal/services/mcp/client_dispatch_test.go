package mcp

import (
	"encoding/json"
	"testing"
	"time"
)

// TestDispatchMessageDeliversResponse verifies a normal response reaches the
// waiting handler channel.
func TestDispatchMessageDeliversResponse(t *testing.T) {
	c := NewClient("test", &McpStdioServerConfig{})
	ch := make(chan *Response, 1)
	c.handlers[7] = ch

	line, _ := json.Marshal(Response{JSONRPC: "2.0", ID: 7})
	c.dispatchMessage(line)

	select {
	case resp := <-ch:
		if resp.ID != 7 {
			t.Fatalf("resp.ID = %d, want 7", resp.ID)
		}
	case <-time.After(time.Second):
		t.Fatal("handler did not receive the response")
	}
}

// TestDispatchMessageDoesNotBlockOnFullHandler verifies a duplicate/late
// response for an id whose buffered channel is already full does not block the
// reader goroutine (it would otherwise stall all traffic for the server).
func TestDispatchMessageDoesNotBlockOnFullHandler(t *testing.T) {
	c := NewClient("test", &McpStdioServerConfig{})
	ch := make(chan *Response, 1)
	ch <- &Response{JSONRPC: "2.0", ID: 9} // pre-fill so the buffer is full
	c.handlers[9] = ch

	done := make(chan struct{})
	go func() {
		line, _ := json.Marshal(Response{JSONRPC: "2.0", ID: 9})
		c.dispatchMessage(line) // must not block
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dispatchMessage blocked on a full handler channel")
	}
}
