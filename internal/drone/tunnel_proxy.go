package drone

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
)

// relayConn is a net.Conn backed by an outgoing tcp_relay multiplexed stream
// from this drone up to the Coordinator (which splices it to the relay node).
type relayConn struct {
	d       *Drone
	stream  string
	readCh  chan []byte
	closeCh chan struct{}
	once    sync.Once
	closeRc sync.Once

	closeMu     sync.Mutex
	closeCode   string
	closeReason string

	readMu sync.Mutex
	buf    []byte
}

func (c *relayConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	// Drain any buffered chunk before checking closeCh so EOF never races ahead of payload bytes.
	select {
	case b, ok := <-c.readCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, b)
		if n < len(b) {
			c.buf = b[n:]
		}
		return n, nil
	default:
	}
	select {
	case b, ok := <-c.readCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, b)
		if n < len(b) {
			c.buf = b[n:]
		}
		return n, nil
	case <-c.closeCh:
		select {
		case b, ok := <-c.readCh:
			if ok && len(b) > 0 {
				n := copy(p, b)
				if n < len(b) {
					c.buf = b[n:]
				}
				return n, nil
			}
		default:
		}
		return 0, io.EOF
	}
}

func (c *relayConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.d.sendStreamData(c.stream, "raw", p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *relayConn) Close() error {
	c.once.Do(func() {
		c.closeRead()
		c.d.streamMu.Lock()
		delete(c.d.outStreams, c.stream)
		c.d.streamMu.Unlock()
		_ = c.d.sendStreamClose(c.stream, "ok", "")
	})
	return nil
}

// closeRead closes closeCh exactly once. A peer EOF (stream_data EOF) and a
// local Close can race; both must be safe.
func (c *relayConn) closeRead() {
	c.closeRc.Do(func() { close(c.closeCh) })
}

func (c *relayConn) setCloseInfo(code, reason string) {
	c.closeMu.Lock()
	c.closeCode, c.closeReason = code, reason
	c.closeMu.Unlock()
}

func (c *relayConn) closeInfo() (string, string) {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closeCode, c.closeReason
}

func (c *relayConn) LocalAddr() net.Addr                { return addr("relay") }
func (c *relayConn) RemoteAddr() net.Addr               { return addr("relay") }
func (c *relayConn) SetDeadline(t time.Time) error      { return nil }
func (c *relayConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *relayConn) SetWriteDeadline(t time.Time) error { return nil }

type addr string

func (a addr) Network() string { return "relay" }
func (a addr) String() string  { return string(a) }

// openRelayStream opens an outgoing tcp_relay stream through the Coordinator to
// viaRuntimeID and returns a net.Conn bridging this drone to the relay node.
func (d *Drone) openRelayStream(ctx context.Context, viaRuntimeID, target, taskID, roeHash string) (net.Conn, error) {
	streamID := "s_" + randHex(12)
	c := &relayConn{d: d, stream: streamID, readCh: make(chan []byte, 32), closeCh: make(chan struct{})}
	d.streamMu.Lock()
	d.outStreams[streamID] = c
	d.streamMu.Unlock()

	if err := d.send(frame{
		Type: "stream_open",
		StreamOpen: &fleet.StreamOpenPayload{
			StreamID:     streamID,
			Kind:         fleet.StreamTCP,
			TaskID:       taskID,
			SrcRuntimeID: d.cfg.ID,
			ViaRuntimeID: viaRuntimeID,
			Target:       target,
			RoEHash:      roeHash,
		},
	}); err != nil {
		d.streamMu.Lock()
		delete(d.outStreams, streamID)
		d.streamMu.Unlock()
		return nil, err
	}
	return c, nil
}

func (d *Drone) sendStreamData(streamID, channel string, data []byte, eof bool) error {
	d.writeMu.Lock()
	seq := d.nextSeq()
	d.writeMu.Unlock()
	return d.send(frame{
		Type: "stream_data",
		StreamData: &fleet.StreamDataPayload{
			StreamID: streamID,
			Seq:      seq,
			Channel:  channel,
			Data:     data,
			EOF:      eof,
		},
	})
}

func (d *Drone) sendStreamAck(streamID string, consumed int64) error {
	return d.send(frame{Type: "stream_ack", StreamAck: &fleet.StreamAckPayload{StreamID: streamID, ConsumedBytes: consumed}})
}

func (d *Drone) sendStreamClose(streamID, code, errText string) error {
	return d.send(frame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: streamID, Code: code, Error: errText}})
}

var seqMu sync.Mutex

func (d *Drone) nextSeq() int64 {
	seqMu.Lock()
	defer seqMu.Unlock()
	return time.Now().UnixNano()
}

// handleStreamOpen serves an incoming tcp_relay stream where THIS drone is the
// relay destination: verify RoE, dial through egress.Gateway.DialScoped, and
// bridge the two directions with sliding-window backpressure.
func (d *Drone) handleStreamOpen(ctx context.Context, open *fleet.StreamOpenPayload) error {
	if open == nil || open.StreamID == "" {
		return fmt.Errorf("missing stream open payload")
	}
	if open.Kind != fleet.StreamTCP {
		return nil // exec/pty/blob opens are not served on the drone side
	}
	if err := d.verifyRoE(open.TaskID, open.RoEHash); err != nil {
		_ = d.sendStreamClose(open.StreamID, "roe_denied", err.Error())
		return err
	}

	dialCtx := withTaskScope(ctx, open.TaskID)
	conn, _, err := d.egress.DialScoped(dialCtx, open.Target, open.Target)
	if err != nil {
		_ = d.sendStreamClose(open.StreamID, "dial_error", err.Error())
		return err
	}

	closeOnce := sync.Once{}
	closeFn := func(code, reason string) {
		closeOnce.Do(func() {
			_ = conn.Close()
			_ = d.sendStreamClose(open.StreamID, code, reason)
			d.streamMu.Lock()
			delete(d.inStreams, open.StreamID)
			d.streamMu.Unlock()
		})
	}

	readCh := make(chan []byte, 32)
	done := make(chan struct{})
	d.streamMu.Lock()
	d.inStreams[open.StreamID] = &inStream{id: open.StreamID, conn: conn, readCh: readCh, done: done, closeFn: closeFn}
	d.streamMu.Unlock()

	// net.Conn -> stream_data
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				_ = d.sendStreamData(open.StreamID, "raw", buf[:n], false)
			}
			if rerr != nil {
				_ = d.sendStreamData(open.StreamID, "raw", nil, true)
				closeFn("ok", "")
				return
			}
		}
	}()
	// stream_data -> net.Conn (handled in handleStreamData via inStreams)
	_ = readCh
	return nil
}

// inStream is an incoming stream (this drone is the destination) being bridged
// to a local net.Conn.
type inStream struct {
	id      string
	conn    net.Conn
	readCh  chan []byte
	done    chan struct{}
	closeFn func(code, reason string)
	mu      sync.Mutex
	recv    int64
}

func (d *Drone) handleStreamData(ctx context.Context, sd *fleet.StreamDataPayload) error {
	if sd == nil || sd.StreamID == "" {
		return nil
	}
	// Outgoing stream inbound data -> relayConn reader.
	d.streamMu.Lock()
	rc, isOut := d.outStreams[sd.StreamID]
	ins, isIn := d.inStreams[sd.StreamID]
	d.streamMu.Unlock()
	if isOut {
		select {
		case rc.readCh <- sd.Data:
		default:
		}
		if sd.EOF {
			rc.closeRead()
		}
		return nil
	}
	if !isIn {
		return nil
	}
	if len(sd.Data) > 0 {
		if _, err := ins.conn.Write(sd.Data); err != nil {
			ins.closeFn("dial_error", err.Error())
			return err
		}
		ins.mu.Lock()
		ins.recv += int64(len(sd.Data))
		consumed := ins.recv
		ins.mu.Unlock()
		_ = d.sendStreamAck(sd.StreamID, consumed)
	}
	if sd.EOF {
		ins.closeFn("ok", "")
	}
	return nil
}

func (d *Drone) handleStreamAck(sa *fleet.StreamAckPayload) error {
	// The drone does not currently enforce a send window for its own outgoing
	// streams; acks from the Coordinator are accepted for future window use.
	return nil
}

func (d *Drone) handleStreamClose(sc *fleet.StreamClosePayload) error {
	if sc == nil || sc.StreamID == "" {
		return nil
	}
	d.streamMu.Lock()
	rc, isOut := d.outStreams[sc.StreamID]
	ins, isIn := d.inStreams[sc.StreamID]
	d.streamMu.Unlock()
	if isOut {
		rc.setCloseInfo(sc.Code, sc.Error)
		rc.closeRead()
		d.streamMu.Lock()
		delete(d.outStreams, sc.StreamID)
		d.streamMu.Unlock()
	}
	if isIn {
		ins.closeFn(sc.Code, sc.Error)
	}
	return nil
}

// =============================================================================
// Ephemeral tunnel proxy (HTTP CONNECT + SOCKS5) for external CLI tools
// =============================================================================

type tunnelProxy struct {
	ln           net.Listener
	d            *Drone
	viaRuntimeID string
	taskID       string
	roeHash      string
	wg           sync.WaitGroup
	done         chan struct{}
	once         sync.Once
}

// startTunnelProxy listens on 127.0.0.1:0 and routes every outbound CONNECT /
// SOCKS5 flow over a tcp_relay stream to viaRuntimeID.
func (d *Drone) startTunnelProxy(viaRuntimeID, taskID, roeHash string) (*tunnelProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &tunnelProxy{
		ln:           ln,
		d:            d,
		viaRuntimeID: viaRuntimeID,
		taskID:       taskID,
		roeHash:      roeHash,
		done:         make(chan struct{}),
	}
	p.wg.Add(1)
	go p.accept()
	return p, nil
}

func (p *tunnelProxy) Addr() string { return p.ln.Addr().String() }

func (p *tunnelProxy) Close() {
	p.once.Do(func() {
		close(p.done)
		_ = p.ln.Close()
	})
	p.wg.Wait()
}

func (p *tunnelProxy) accept() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer conn.Close()
			p.handle(conn)
		}()
	}
}

func (p *tunnelProxy) handle(conn net.Conn) {
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	if first[0] == 0x05 { // SOCKS5
		p.handleSOCKS5(conn, br)
		return
	}
	p.handleHTTP(conn, br)
}

// handleHTTP serves HTTP proxy requests from Chrome: CONNECT tunnels for HTTPS
// and absolute-form forward requests for plain HTTP. Both are carried to the
// via runtime over a tcp_relay stream; the relay node's egress gateway remains
// the scope enforcement point.
func (p *tunnelProxy) handleHTTP(conn net.Conn, br *bufio.Reader) {
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	if !strings.EqualFold(parts[0], http.MethodConnect) {
		p.handleHTTPForward(conn, br, line)
		return
	}
	// Drain remaining headers.
	for {
		l, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(l) == "" {
			break
		}
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	p.bridge(conn, parts[1])
}

// handleHTTPForward tunnels a plain HTTP proxy request (absolute URI) to its
// origin by rewriting it to origin-form and writing it over the relay stream.
// Chrome reuses the proxy connection for the same origin, so any following
// bytes are blind-piped through the same relay.
func (p *tunnelProxy) handleHTTPForward(conn net.Conn, br *bufio.Reader, firstLine string) {
	// Reconstruct the request line for http.ReadRequest. The new bufio.Reader
	// may read ahead into the next request; pipeFrom consumes it after req.Write
	// so no client bytes are lost.
	clientReader := bufio.NewReader(io.MultiReader(strings.NewReader(firstLine), br))
	req, err := http.ReadRequest(clientReader)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	hostPort := strings.TrimSpace(req.URL.Host)
	if hostPort == "" {
		hostPort = strings.TrimSpace(req.Host)
	}
	if hostPort == "" {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		port := "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			port = "443"
		}
		hostPort = net.JoinHostPort(hostPort, port)
	}
	relay, err := p.openRelay(hostPort)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer relay.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.URL.Scheme = ""
	req.URL.Host = ""
	if err := req.Write(relay); err != nil {
		return
	}
	// Send the request and stream the response back. If the relay closes the
	// stream before any response bytes arrive (for example because the relay
	// node's egress gateway denied the target), synthesize a clear HTTP error
	// instead of leaving Chrome with an opaque empty response.
	go func() {
		_, _ = io.Copy(relay, clientReader)
		// Chrome closed its proxy connection (or the session is shutting down):
		// close the relay so the response-side copy unblocks and teardown does
		// not hang waiting for keep-alive connections.
		_ = relay.Close()
	}()
	n, _ := io.Copy(conn, relay)
	if n == 0 {
		code, reason := "", ""
		if rc, ok := relay.(*relayConn); ok {
			code, reason = rc.closeInfo()
		}
		status := http.StatusBadGateway
		lower := strings.ToLower(reason)
		if code == "roe_denied" || strings.Contains(lower, "scope denied") || strings.Contains(lower, "denied") {
			status = http.StatusForbidden
		}
		body := strings.TrimSpace(reason)
		if body == "" {
			body = "relay returned no response"
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, http.StatusText(status), len(body), body)
	}
}

func (p *tunnelProxy) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nmethods := int(hdr[1])
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // only CONNECT
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	atyp := req[3]
	var host string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(br, portB); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB)
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	// Any bytes already buffered belong to the tunneled flow.
	var leftover []byte
	if br.Buffered() > 0 {
		leftover, _ = br.Peek(br.Buffered())
	}
	p.bridgePrepend(conn, net.JoinHostPort(host, strconv.Itoa(int(port))), leftover)
}

func (p *tunnelProxy) bridge(conn net.Conn, target string) {
	p.bridgePrepend(conn, target, nil)
}

func (p *tunnelProxy) bridgePrepend(conn net.Conn, target string, leftover []byte) {
	relay, err := p.openRelay(target)
	if err != nil {
		return
	}
	defer relay.Close()
	if len(leftover) > 0 {
		_, _ = relay.Write(leftover)
	}
	p.pipe(conn, relay)
}

func (p *tunnelProxy) openRelay(target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return p.d.openRelayStream(ctx, p.viaRuntimeID, target, p.taskID, p.roeHash)
}

func (p *tunnelProxy) pipe(conn, relay net.Conn) {
	p.pipeFrom(conn, conn, relay)
}

func (p *tunnelProxy) pipeFrom(conn net.Conn, clientReader io.Reader, relay net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(relay, clientReader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, relay); done <- struct{}{} }()
	<-done
	_ = conn.Close()
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
