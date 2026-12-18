package fleet

import (
	"bytes"
	"io"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestResolveNodeAndNormalizeRole(t *testing.T) {
	nodes := []platform.RuntimeNode{
		{ID: "rt_local", Name: "macbook", Hostname: "mac.local", Role: RoleBrain, Status: "online"},
		{ID: "rt_recon1", Name: "recon-vps", Hostname: "vps-01", Role: RoleRecon, Status: "online"},
		{ID: "rt_relay1", Name: "dmz-gateway", Hostname: "dmz-01", Role: RoleRelay, Status: "online"},
		{ID: "rt_old", Name: "recon-vps", Hostname: "vps-old", Role: RoleRecon, Status: "offline"},
	}

	if got, ok := ResolveNode(nodes, "@recon-vps"); !ok || got.ID != "rt_recon1" {
		t.Fatalf("ResolveNode(@recon-vps) = (%+v, %v), want rt_recon1", got, ok)
	}
	if got, ok := ResolveNode(nodes, "pivot"); !ok || got.ID != "rt_relay1" {
		t.Fatalf("ResolveNode(pivot) = (%+v, %v), want rt_relay1", got, ok)
	}
	if got, ok := ResolveNode(nodes, "dmz-01"); !ok || got.ID != "rt_relay1" {
		t.Fatalf("ResolveNode(dmz-01) = (%+v, %v), want rt_relay1", got, ok)
	}
	if NormalizeRole("jumpbox") != RoleRelay {
		t.Fatalf("NormalizeRole(jumpbox) = %q, want %q", NormalizeRole("jumpbox"), RoleRelay)
	}
}

func TestStdioFrameConnSkipsNonJSONLinesAndCompactsMultilineJSON(t *testing.T) {
	pr, pw := io.Pipe()
	connW := NewStdioFrameConn(bytes.NewReader(nil), pw, pw)
	connR := NewStdioFrameConn(pr, io.Discard, pr)

	go func() {
		_, _ = pw.Write([]byte("Welcome to Ubuntu 24.04 LTS\n\n"))
		_ = connW.WriteFrame([]byte("{\n  \"type\": \"hello\",\n  \"ackOk\": true\n}"))
		_ = pw.Close()
	}()

	frame, err := connR.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if string(frame) != `{"type":"hello","ackOk":true}` {
		t.Fatalf("unexpected frame: %s", string(frame))
	}
}
