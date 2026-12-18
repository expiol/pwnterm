package daemon

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/drone"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// wireDroneNode starts a real stateless drone over in-memory pipes and serves
// its transport on the daemon Server's RuntimeHub.
func wireDroneNode(t *testing.T, srv *Server, id, name, role string) *drone.Drone {
	t.Helper()
	c2dR, c2dW := io.Pipe() // server -> drone
	d2cR, d2cW := io.Pipe() // drone -> server

	d, err := drone.New(drone.Config{ID: id, Name: name, Role: role, Stdio: true, Reader: c2dR, Writer: d2cW, Closer: c2dR})
	if err != nil {
		t.Fatalf("drone.New: %v", err)
	}
	dctx, dcancel := context.WithCancel(context.Background())
	go func() { _ = d.Run(dctx) }()

	serverConn := fleet.NewStdioFrameConn(d2cR, c2dW, d2cW)
	sctx, scancel := context.WithCancel(context.Background())
	go srv.ServeRuntimeTransport(sctx, "ssh:"+id, id, true, serverConn)

	t.Cleanup(func() {
		scancel()
		dcancel()
		_ = serverConn.Close()
	})
	return d
}

func waitOnline(t *testing.T, srv *Server, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.runtimeHub.IsOnline(id) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("runtime %s did not come online", id)
}

func newFleetServer(t *testing.T) (*Server, *platform.Store, *http.Client, string) {
	t.Helper()
	srv, store, client, tok := newHardeningServer(t, nil)
	return srv, store, client, tok
}

func createTaskWithRoE(t *testing.T, store *platform.Store, include []string) platform.Task {
	t.Helper()
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "fleet-task",
		Goal:  "verify fleet relay",
		Scope: include,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	_, err = store.SaveActiveRoE(context.Background(), task.ID, platform.RoE{
		Targets: platform.RoETargets{Include: include, AllowPrivateIPs: true},
	}, "operator", "operator")
	if err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}
	return task
}

func TestFleetExecOnNodeStreamsChunks(t *testing.T) {
	srv, _, _, _ := newFleetServer(t)
	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	waitOnline(t, srv, "rt_worker")

	var chunks []string
	res, err := srv.Fleet().ExecOnNode(context.Background(), "rt_worker", "", "", "printf HELLO", 10*time.Second, func(channel, text string) {
		chunks = append(chunks, text)
	})
	if err != nil {
		t.Fatalf("ExecOnNode: %v", err)
	}
	if !strings.Contains(res.Output, "HELLO") {
		t.Fatalf("ExecOnNode output = %q", res.Output)
	}
	if len(chunks) == 0 {
		t.Fatalf("no live chunks streamed")
	}
	if !strings.Contains(strings.Join(chunks, ""), "HELLO") {
		t.Fatalf("chunks = %v, want HELLO", chunks)
	}
}

func TestFleetDialViaNodeRelayAndAudit(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"*"})
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	wireDroneNode(t, srv, "rt_relay", "relay-b", "relay")
	waitOnline(t, srv, "rt_relay")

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

	conn, err := srv.Fleet().DialViaNode(context.Background(), "rt_relay", task.ID, ln.Addr().String(), ln.Addr().String())
	if err != nil {
		t.Fatalf("DialViaNode: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "PING" {
		t.Fatalf("echo = %q, want PING", string(buf))
	}

	records, err := store.ListRelayAudit(context.Background(), task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListRelayAudit: %v", err)
	}
	if len(records) == 0 || records[0].Outcome != "allowed" {
		t.Fatalf("relay audit = %+v, want allowed record", records)
	}
}

func TestFleetDialViaNodeDeniesOutOfScope(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"example.com"})
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	wireDroneNode(t, srv, "rt_relay", "relay-b", "relay")
	waitOnline(t, srv, "rt_relay")

	_, err := srv.Fleet().DialViaNode(context.Background(), "rt_relay", task.ID, "127.0.0.1:8080", "127.0.0.1:8080")
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("DialViaNode error = %v, want denied", err)
	}
	records, _ := store.ListRelayAudit(context.Background(), task.ID, "", 10)
	if len(records) == 0 || records[0].Outcome != "denied" {
		t.Fatalf("relay audit = %+v, want denied record", records)
	}
}

func TestFleetSyncDeltaPersistence(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{Name: "d", Goal: "d"})
	if err != nil {
		t.Fatal(err)
	}
	cr := &connectedRuntime{id: "rt_src"}
	delta := &fleet.SyncDeltaPayload{
		TaskID:    task.ID,
		RuntimeID: "rt_src",
		Assets:    []platform.Asset{{ID: "ast_1", TaskID: task.ID, Type: "host", Value: "api.example.com"}},
		Traffic:   []platform.Traffic{{ID: "trf_1", TaskID: task.ID, Method: "GET", URL: "http://api.example.com/", StatusCode: 200}},
	}
	srv.fleetMgr.onSyncDelta(cr, delta)

	assets, err := store.ListAssets(context.Background(), task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) == 0 || assets[0].RuntimeID != "rt_src" {
		t.Fatalf("assets = %+v, want runtime-stamped asset", assets)
	}
	traffic, err := store.ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID, Limit: 10})
	if err != nil {
		t.Fatalf("ListTraffic: %v", err)
	}
	if len(traffic) == 0 || traffic[0].RuntimeID != "rt_src" {
		t.Fatalf("traffic = %+v, want runtime-stamped traffic", traffic)
	}
}

func TestFleetHTTPEndpoints(t *testing.T) {
	srv, _, client, tok := newFleetServer(t)
	base := srv.URL()

	resp, body := doJSON(t, client, http.MethodGet, base+"/api/v1/fleet/nodes", "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /fleet/nodes = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "nodes") {
		t.Fatalf("nodes body = %s", body)
	}

	resp, body = doJSON(t, client, http.MethodGet, base+"/api/v1/fleet/audit", "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "records") {
		t.Fatalf("GET /fleet/audit = %d body=%s", resp.StatusCode, body)
	}
}
