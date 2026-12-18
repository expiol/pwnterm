package tools

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/fleet"
)

// isLocalNodeRef reports whether a node parameter refers to the local Coordinator process.
func isLocalNodeRef(ref string) bool {
	switch strings.ToLower(fleet.CleanNodeRef(ref)) {
	case "", "local", "local-cli", "self", "coordinator", "brain":
		return true
	}
	return false
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// effectiveNodeAndVia merges per-call node/via parameters with session-pinned defaults.
func effectiveNodeAndVia(callNode, callVia, pinnedNode, pinnedVia string) (node, via string) {
	node = fleet.CleanNodeRef(callNode)
	if node == "" {
		node = fleet.CleanNodeRef(pinnedNode)
	}
	if isLocalNodeRef(node) {
		node = ""
	}
	via = fleet.CleanNodeRef(callVia)
	if via == "" {
		via = fleet.CleanNodeRef(pinnedVia)
	}
	if isLocalNodeRef(via) || strings.EqualFold(via, "none") || strings.EqualFold(via, "direct") {
		via = ""
	}
	return node, via
}

// formatFleetRouteTag renders a compact provenance prefix such as "[node=@recon-01 via=@dmz-relay]".
func formatFleetRouteTag(nodeID, viaID string) string {
	n := fleet.CleanNodeRef(nodeID)
	v := fleet.CleanNodeRef(viaID)
	switch {
	case n != "" && v != "":
		return fmt.Sprintf("[node=@%s via=@%s]\n", n, v)
	case n != "":
		return fmt.Sprintf("[node=@%s]\n", n)
	case v != "":
		return fmt.Sprintf("[via=@%s]\n", v)
	default:
		return ""
	}
}

// encodeRemoteScopedID prefixes an entity ID with its owning runtime ID (`rt_xxx:ses_yyy`).
func encodeRemoteScopedID(runtimeID, localID string) string {
	rt := fleet.CleanNodeRef(runtimeID)
	id := strings.TrimSpace(localID)
	if rt == "" || strings.HasPrefix(id, rt+":") {
		return id
	}
	return rt + ":" + id
}

// decodeRemoteScopedID splits `<runtimeID>:<remoteID>` if prefixed.
func decodeRemoteScopedID(raw string) (runtimeID, remoteID string, isRemote bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 || idx >= len(raw)-1 {
		return "", raw, false
	}
	return strings.TrimSpace(raw[:idx]), strings.TrimSpace(raw[idx+1:]), true
}

func buildNodePinnedPrompt(nodeName, nodeID, viaID, engTaskID, instruction string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Fleet Worker Execution Context]\nPinned Execution Node: @%s (id=%s)\n", nodeName, nodeID)
	if viaID != "" {
		fmt.Fprintf(&b, "Pinned Outbound Relay (via): @%s\n", viaID)
	}
	if engTaskID != "" {
		fmt.Fprintf(&b, "Bound Engagement Task: %s\n", engTaskID)
	}
	b.WriteString("All Bash, http_request, session_open, listener_open, insert_assets, record_evidence, and report_finding calls in your session automatically execute on and attribute provenance to this pinned node.\n\n")
	b.WriteString("[Assigned Sub-Objective]\n")
	b.WriteString(instruction)
	return b.String()
}

// =============================================================================
// Local Loopback Relay Bridge (HTTP CONNECT + SOCKS5 -> FleetExecutor.DialViaNode)
// =============================================================================

// startLocalViaProxy spins up an ephemeral 127.0.0.1:0 proxy that accepts both
// SOCKS5 (for ALL_PROXY) and HTTP CONNECT/forward requests (for HTTP_PROXY/HTTPS_PROXY),
// dialing every outbound connection through fleetExec.DialViaNode.
func startLocalViaProxy(ctx context.Context, fleetExec fleet.FleetExecutor, viaRef, taskID string) (socksURL, httpURL string, closeFn func(), err error) {
	if fleetExec == nil || strings.TrimSpace(viaRef) == "" {
		return "", "", func() {}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, fmt.Errorf("open local relay listener: %w", err)
	}
	var once sync.Once
	done := make(chan struct{})
	closeFn = func() {
		once.Do(func() {
			close(done)
			_ = ln.Close()
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			closeFn()
		case <-done:
		}
	}()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveLocalViaConn(ctx, conn, fleetExec, viaRef, taskID)
		}
	}()
	addr := ln.Addr().String()
	return "socks5h://" + addr, "http://" + addr, closeFn, nil
}

func serveLocalViaConn(ctx context.Context, client net.Conn, fleetExec fleet.FleetExecutor, viaRef, taskID string) {
	defer client.Close()
	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		serveViaSOCKS5(ctx, client, br, fleetExec, viaRef, taskID)
		return
	}
	serveViaHTTPProxy(ctx, client, br, fleetExec, viaRef, taskID)
}

func serveViaSOCKS5(ctx context.Context, client net.Conn, br *bufio.Reader, fleetExec fleet.FleetExecutor, viaRef, taskID string) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(lb))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := fmt.Sprintf("%s:%d", host, port)

	upstream, err := fleetExec.DialViaNode(ctx, viaRef, taskID, target, target)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBidirectional(client, br, upstream)
}

func serveViaHTTPProxy(ctx context.Context, client net.Conn, br *bufio.Reader, fleetExec fleet.FleetExecutor, viaRef, taskID string) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		upstream, derr := fleetExec.DialViaNode(ctx, viaRef, taskID, target, target)
		if derr != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer upstream.Close()
		if _, werr := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
			return
		}
		pipeBidirectional(client, br, upstream)
		return
	}
	targetHost := req.URL.Host
	if targetHost == "" {
		targetHost = req.Host
	}
	if !strings.Contains(targetHost, ":") {
		if strings.EqualFold(req.URL.Scheme, "https") {
			targetHost += ":443"
		} else {
			targetHost += ":80"
		}
	}
	upstream, derr := fleetExec.DialViaNode(ctx, viaRef, taskID, req.URL.String(), targetHost)
	if derr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstream.Close()
	req.RequestURI = ""
	if err := req.Write(upstream); err != nil {
		return
	}
	_, _ = io.Copy(client, upstream)
}

func pipeBidirectional(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
	}()
	wg.Wait()
}
