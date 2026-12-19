package daemon

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
)

func TestRelayAuditFinalizesSameRecordWithBytes(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("timing-sensitive in-process relay audit E2E; covered by the normal Build & Test gate (known -race flake)")
	}
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"*"})

	wireDroneNode(t, srv, "rt_audit_worker", "audit-worker", "worker")
	wireDroneNode(t, srv, "rt_audit_relay", "audit-relay", "relay")
	waitOnline(t, srv, "rt_audit_worker")
	waitOnline(t, srv, "rt_audit_relay")
	// Push RoE after both nodes are connected so the sync frame is queued
	// before the HTTP command; relying on the async hello broadcast raced
	// under CI coverage instrumentation.
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "audit-response")
	}))
	defer target.Close()

	resp, err := srv.Fleet().HTTPRequestOnNode(context.Background(), "rt_audit_worker", "rt_audit_relay", fleet.RemoteHTTPRequest{
		TaskID:     task.ID,
		Method:     http.MethodGet,
		URL:        target.URL + "/audit",
		TimeoutSec: 10,
	})
	if err != nil {
		t.Fatalf("HTTPRequestOnNode: %v", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(resp.Body, "audit-response") {
		t.Fatalf("unexpected remote response: %+v", resp)
	}

	// The drone's HTTP transport closes its idle relay connection after five
	// seconds, which is when the "allowed" audit row is finalized with byte
	// counts. Allow a little slack for that bounded idle timeout.
	deadline := time.Now().Add(10 * time.Second)
	for {
		records, err := store.ListRelayAudit(context.Background(), task.ID, "", 10)
		if err != nil {
			t.Fatalf("ListRelayAudit: %v", err)
		}
		if len(records) > 1 {
			t.Fatalf("relay audit duplicated its stream record: %+v", records)
		}
		if len(records) == 1 && records[0].Outcome == "closed" &&
			records[0].BytesTX > 0 && records[0].BytesRX > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay audit did not converge to one closed record with byte counts: %+v", records)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestDialViaNodeAuditFinalizesSameRecordWithBytes(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("timing-sensitive in-process relay audit E2E; covered by the normal Build & Test gate (known -race flake)")
	}
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"*"})
	wireDroneNode(t, srv, "rt_direct_relay", "direct-relay", "relay")
	waitOnline(t, srv, "rt_direct_relay")
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	conn, err := srv.Fleet().DialViaNode(context.Background(), "rt_direct_relay", task.ID, ln.Addr().String(), ln.Addr().String())
	if err != nil {
		t.Fatalf("DialViaNode: %v", err)
	}
	if _, err := conn.Write([]byte("PING")); err != nil {
		_ = conn.Close()
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		_ = conn.Close()
		t.Fatalf("read echo: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		records, err := store.ListRelayAudit(context.Background(), task.ID, "", 10)
		if err != nil {
			t.Fatalf("ListRelayAudit: %v", err)
		}
		if len(records) > 1 {
			t.Fatalf("direct relay audit duplicated its stream record: %+v", records)
		}
		if len(records) == 1 && records[0].Outcome == "closed" &&
			records[0].BytesTX+records[0].BytesRX > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("direct relay audit did not converge to one closed record with byte counts: %+v", records)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
