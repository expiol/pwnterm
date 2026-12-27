package tools

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	h2FrameData         byte = 0x0
	h2FrameHeaders      byte = 0x1
	h2FrameRSTStream    byte = 0x3
	h2FrameSettings     byte = 0x4
	h2FramePing         byte = 0x6
	h2FrameGoAway       byte = 0x7
	h2FrameWindowUpdate byte = 0x8
	h2FrameContinuation byte = 0x9

	h2FlagEndStream  byte = 0x1
	h2FlagAck        byte = 0x1
	h2FlagEndHeaders byte = 0x4
	h2FlagPadded     byte = 0x8
	h2FlagPriority   byte = 0x20

	h2MaxFramePayload        = 1 << 20 // 1 MiB safety bound
	h2DefaultMaxFrameOutSize = 16384   // RFC 9113 default SETTINGS_MAX_FRAME_SIZE
	h2MaxDecodedHeaderFields = 256
	h2MaxDecodedHeaderBytes  = 256 * 1024
)

type h2PreparedStream struct {
	Method        string
	Scheme        string
	Authority     string
	RequestTarget string
	Headers       map[string]string
	Body          []byte
}

type h2StreamResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Truncated  bool
	Err        error
	DurationMS int64
}

// executeH2SinglePacketRace runs an RFC 9113 HTTP/2 single-connection
// multi-stream single-packet concurrency probe on an already-negotiated ALPN
// "h2" connection:
//  1. Exchanges HTTP/2 connection preface + SETTINGS + flow-control window.
//  2. Pre-stages HEADERS (without END_STREAM) and all-but-last body bytes for
//     streams 1, 3, ..., 2N-1 so server stream state is hot before release.
//  3. Releases all N final END_STREAM DATA frames coalesced into a single
//     conn.Write call (minimizing inter-request arrival jitter to sub-ms).
//  4. Demultiplexes response HEADERS/CONTINUATION/DATA/RST_STREAM frames.
func executeH2SinglePacketRace(conn net.Conn, streams []h2PreparedStream, timeout time.Duration) ([]raceWorkerOutcome, []*h2StreamResponse, error) {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
			return nil, nil, fmt.Errorf("target did not negotiate ALPN h2 (negotiated=%q)", proto)
		}
	}

	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	// 1. Send client preface + initial SETTINGS (ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=1MiB) + connection WINDOW_UPDATE (+15MiB).
	var initBuf bytes.Buffer
	initBuf.WriteString(h2ClientPreface)
	var settingsPayload [12]byte
	binary.BigEndian.PutUint16(settingsPayload[0:2], 0x2) // SETTINGS_ENABLE_PUSH
	binary.BigEndian.PutUint32(settingsPayload[2:6], 0)
	binary.BigEndian.PutUint16(settingsPayload[6:8], 0x4) // SETTINGS_INITIAL_WINDOW_SIZE
	binary.BigEndian.PutUint32(settingsPayload[8:12], 1048576)
	writeH2Frame(&initBuf, h2FrameSettings, 0, 0, settingsPayload[:])

	var winPayload [4]byte
	binary.BigEndian.PutUint32(winPayload[:], 15*1024*1024)
	writeH2Frame(&initBuf, h2FrameWindowUpdate, 0, 0, winPayload[:])

	if _, err := conn.Write(initBuf.Bytes()); err != nil {
		return nil, nil, fmt.Errorf("write h2 preface: %w", err)
	}

	// Wait for server's initial SETTINGS frame before staging streams.
	gotServerSettings := false
	for !gotServerSettings {
		ft, flags, sid, payload, rerr := readH2Frame(conn)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read h2 server preface: %w", rerr)
		}
		switch ft {
		case h2FrameSettings:
			if (flags & h2FlagAck) == 0 {
				gotServerSettings = true
				var ack bytes.Buffer
				writeH2Frame(&ack, h2FrameSettings, h2FlagAck, 0, nil)
				if _, werr := conn.Write(ack.Bytes()); werr != nil {
					return nil, nil, fmt.Errorf("ack h2 server settings: %w", werr)
				}
			}
		case h2FramePing:
			if (flags&h2FlagAck) == 0 && len(payload) == 8 {
				var pong bytes.Buffer
				writeH2Frame(&pong, h2FramePing, h2FlagAck, 0, payload)
				_, _ = conn.Write(pong.Bytes())
			}
		case h2FrameGoAway:
			return nil, nil, fmt.Errorf("h2 server sent GOAWAY during handshake (stream=%d)", sid)
		}
	}

	// 2. Pre-stage HEADERS (without END_STREAM) + body[:len-1] across all N odd stream IDs.
	var stageBuf bytes.Buffer
	var releaseBuf bytes.Buffer
	streamIdxByID := make(map[uint32]int, len(streams))

	for i, st := range streams {
		sid := uint32(1 + 2*i)
		streamIdxByID[sid] = i

		hblock, herr := encodeH2RequestHeaderBlock(st)
		if herr != nil {
			return nil, nil, herr
		}
		// Stage headers without END_STREAM so request remains open until final packet.
		// Chunk across HEADERS + CONTINUATION frames at 16384 bytes (RFC 9113 §6.2 / §6.10).
		if len(hblock) <= h2DefaultMaxFrameOutSize {
			writeH2Frame(&stageBuf, h2FrameHeaders, h2FlagEndHeaders, sid, hblock)
		} else {
			writeH2Frame(&stageBuf, h2FrameHeaders, 0, sid, hblock[:h2DefaultMaxFrameOutSize])
			rem := hblock[h2DefaultMaxFrameOutSize:]
			for len(rem) > 0 {
				chunk := rem
				flags := h2FlagEndHeaders
				if len(chunk) > h2DefaultMaxFrameOutSize {
					chunk = chunk[:h2DefaultMaxFrameOutSize]
					flags = 0
				}
				writeH2Frame(&stageBuf, h2FrameContinuation, flags, sid, chunk)
				rem = rem[len(chunk):]
			}
		}

		if len(st.Body) > 1 {
			prefix := st.Body[:len(st.Body)-1]
			// Chunk into <=16384-byte frames (RFC 9113 default SETTINGS_MAX_FRAME_SIZE).
			for len(prefix) > 0 {
				chunk := prefix
				if len(chunk) > 16384 {
					chunk = chunk[:16384]
				}
				writeH2Frame(&stageBuf, h2FrameData, 0, sid, chunk)
				prefix = prefix[len(chunk):]
			}
		}

		// Final release frame: last byte (or 0-byte DATA frame) with END_STREAM.
		var finalByte []byte
		if len(st.Body) > 0 {
			finalByte = st.Body[len(st.Body)-1:]
		}
		writeH2Frame(&releaseBuf, h2FrameData, h2FlagEndStream, sid, finalByte)
	}

	if _, err := conn.Write(stageBuf.Bytes()); err != nil {
		return nil, nil, fmt.Errorf("stage h2 stream headers: %w", err)
	}
	// Brief pacing pause so staged HEADERS + body prefixes reach server buffers prior to single-packet release.
	time.Sleep(5 * time.Millisecond)

	// 3. Single-packet release: write all N END_STREAM frames in one Write syscall.
	sendStart := time.Now()
	if _, err := conn.Write(releaseBuf.Bytes()); err != nil {
		return nil, nil, fmt.Errorf("release h2 single-packet frames: %w", err)
	}

	// 4. Demultiplex responses until all N streams close.
	decoder := newHPACKDecoder(4096)
	resps := make([]*h2StreamResponse, len(streams))
	done := make([]bool, len(streams))
	for i := range resps {
		resps[i] = &h2StreamResponse{Headers: make(http.Header)}
	}
	remaining := len(streams)

	for remaining > 0 {
		ft, flags, sid, payload, rerr := readH2Frame(conn)
		if rerr != nil {
			for i := range resps {
				if !done[i] {
					resps[i].Err = fmt.Errorf("read h2 response frame: %w", rerr)
					resps[i].DurationMS = time.Since(sendStart).Milliseconds()
					done[i] = true
					remaining--
				}
			}
			break
		}

		switch ft {
		case h2FrameSettings:
			if (flags & h2FlagAck) == 0 {
				var ack bytes.Buffer
				writeH2Frame(&ack, h2FrameSettings, h2FlagAck, 0, nil)
				_, _ = conn.Write(ack.Bytes())
			}

		case h2FramePing:
			if (flags&h2FlagAck) == 0 && len(payload) == 8 {
				var pong bytes.Buffer
				writeH2Frame(&pong, h2FramePing, h2FlagAck, 0, payload)
				_, _ = conn.Write(pong.Bytes())
			}

		case h2FrameHeaders:
			idx, ok := streamIdxByID[sid]
			hfrag, stripErr := stripH2HeadersFramePaddingAndPriority(flags, payload)
			if stripErr != nil {
				if ok && !done[idx] {
					resps[idx].Err = stripErr
					resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
					done[idx] = true
					remaining--
				}
				continue
			}
			var block bytes.Buffer
			block.Write(hfrag)
			endStream := (flags & h2FlagEndStream) != 0
			endHeaders := (flags & h2FlagEndHeaders) != 0
			for !endHeaders {
				cft, cflags, csid, cpayload, cerr := readH2Frame(conn)
				if cerr != nil {
					return nil, nil, fmt.Errorf("read h2 CONTINUATION: %w", cerr)
				}
				if cft != h2FrameContinuation || csid != sid {
					return nil, nil, fmt.Errorf("expected CONTINUATION on stream %d, got type=%d stream=%d", sid, cft, csid)
				}
				block.Write(cpayload)
				if block.Len() > h2MaxFramePayload {
					return nil, nil, fmt.Errorf("h2 header block exceeded %d bytes", h2MaxFramePayload)
				}
				endHeaders = (cflags & h2FlagEndHeaders) != 0
			}
			fields, derr := decoder.decodeBlock(block.Bytes())
			if !ok || done[idx] {
				continue
			}
			if derr != nil {
				resps[idx].Err = derr
				resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
				done[idx] = true
				remaining--
				continue
			}
			status := 0
			for _, hf := range fields {
				if hf.name == ":status" {
					status, _ = strconv.Atoi(hf.value)
					continue
				}
				if strings.HasPrefix(hf.name, ":") {
					continue
				}
				resps[idx].Headers.Add(hf.name, hf.value)
			}
			// Ignore 1xx informational headers until final response status arrives.
			if status >= 100 && status < 200 && !endStream {
				resps[idx].Headers = make(http.Header)
				continue
			}
			if status > 0 {
				resps[idx].StatusCode = status
			}
			if endStream {
				resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
				done[idx] = true
				remaining--
			}

		case h2FrameData:
			dataBytes, stripErr := stripH2DataPadding(flags, payload)
			if len(payload) > 0 {
				var wu bytes.Buffer
				var inc [4]byte
				binary.BigEndian.PutUint32(inc[:], uint32(len(payload)))
				writeH2Frame(&wu, h2FrameWindowUpdate, 0, 0, inc[:])
				if sid > 0 && (flags&h2FlagEndStream) == 0 {
					writeH2Frame(&wu, h2FrameWindowUpdate, 0, sid, inc[:])
				}
				_, _ = conn.Write(wu.Bytes())
			}
			idx, ok := streamIdxByID[sid]
			if !ok || done[idx] {
				continue
			}
			if stripErr != nil {
				resps[idx].Err = stripErr
				resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
				done[idx] = true
				remaining--
				continue
			}
			if len(resps[idx].Body) < rawHTTPMaxBodyBytes {
				space := rawHTTPMaxBodyBytes - len(resps[idx].Body)
				if len(dataBytes) > space {
					resps[idx].Body = append(resps[idx].Body, dataBytes[:space]...)
					resps[idx].Truncated = true
				} else {
					resps[idx].Body = append(resps[idx].Body, dataBytes...)
				}
			} else if len(dataBytes) > 0 {
				resps[idx].Truncated = true
			}
			if (flags & h2FlagEndStream) != 0 {
				resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
				done[idx] = true
				remaining--
			}

		case h2FrameRSTStream:
			idx, ok := streamIdxByID[sid]
			if !ok || done[idx] {
				continue
			}
			var errCode uint32
			if len(payload) >= 4 {
				errCode = binary.BigEndian.Uint32(payload[:4])
			}
			resps[idx].Err = fmt.Errorf("h2 RST_STREAM error_code=0x%x", errCode)
			resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
			done[idx] = true
			remaining--

		case h2FrameGoAway:
			var lastSID, errCode uint32
			if len(payload) >= 8 {
				lastSID = binary.BigEndian.Uint32(payload[:4]) & 0x7fffffff
				errCode = binary.BigEndian.Uint32(payload[4:8])
			}
			for sidKey, idx := range streamIdxByID {
				if !done[idx] && (sidKey > lastSID || errCode != 0) {
					resps[idx].Err = fmt.Errorf("h2 GOAWAY last_stream=%d error_code=0x%x", lastSID, errCode)
					resps[idx].DurationMS = time.Since(sendStart).Milliseconds()
					done[idx] = true
					remaining--
				}
			}
		}
	}

	outcomes := make([]raceWorkerOutcome, len(streams))
	for i, r := range resps {
		if r.Err != nil {
			outcomes[i] = raceWorkerOutcome{
				Worker:     i + 1,
				DurationMS: r.DurationMS,
				Error:      r.Err.Error(),
				sentAt:     sendStart,
				didSend:    true,
			}
			continue
		}
		sum := sha256.Sum256(r.Body)
		outcomes[i] = raceWorkerOutcome{
			Worker:     i + 1,
			StatusCode: r.StatusCode,
			BodyBytes:  len(r.Body),
			BodySHA256: hex.EncodeToString(sum[:]),
			DurationMS: r.DurationMS,
			sentAt:     sendStart,
			didSend:    true,
		}
	}
	return outcomes, resps, nil
}

func writeH2Frame(buf *bytes.Buffer, frameType, flags byte, streamID uint32, payload []byte) {
	n := len(payload)
	var hdr [9]byte
	hdr[0] = byte(n >> 16)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n)
	hdr[3] = frameType
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:9], streamID&0x7fffffff)
	buf.Write(hdr[:])
	if n > 0 {
		buf.Write(payload)
	}
}

func readH2Frame(r io.Reader) (frameType, flags byte, streamID uint32, payload []byte, err error) {
	var hdr [9]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	if length > h2MaxFramePayload {
		return 0, 0, 0, nil, fmt.Errorf("h2 frame length %d exceeds %d limit", length, h2MaxFramePayload)
	}
	frameType = hdr[3]
	flags = hdr[4]
	streamID = binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff
	if length > 0 {
		payload = make([]byte, length)
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, 0, 0, nil, err
		}
	}
	return frameType, flags, streamID, payload, nil
}

func stripH2HeadersFramePaddingAndPriority(flags byte, payload []byte) ([]byte, error) {
	cur := payload
	padLen := 0
	if (flags & h2FlagPadded) != 0 {
		if len(cur) < 1 {
			return nil, fmt.Errorf("truncated padded HEADERS frame")
		}
		padLen = int(cur[0])
		cur = cur[1:]
	}
	if (flags & h2FlagPriority) != 0 {
		if len(cur) < 5 {
			return nil, fmt.Errorf("truncated priority HEADERS frame")
		}
		cur = cur[5:]
	}
	if padLen > len(cur) {
		return nil, fmt.Errorf("invalid HEADERS pad length %d > %d", padLen, len(cur))
	}
	return cur[:len(cur)-padLen], nil
}

func stripH2DataPadding(flags byte, payload []byte) ([]byte, error) {
	if (flags & h2FlagPadded) == 0 {
		return payload, nil
	}
	if len(payload) < 1 {
		return nil, fmt.Errorf("truncated padded DATA frame")
	}
	padLen := int(payload[0])
	rest := payload[1:]
	if padLen > len(rest) {
		return nil, fmt.Errorf("invalid DATA pad length %d > %d", padLen, len(rest))
	}
	return rest[:len(rest)-padLen], nil
}

func encodeH2RequestHeaderBlock(st h2PreparedStream) ([]byte, error) {
	var buf bytes.Buffer
	writeHPACKLiteralNoIndex(&buf, ":method", st.Method)
	writeHPACKLiteralNoIndex(&buf, ":scheme", st.Scheme)
	writeHPACKLiteralNoIndex(&buf, ":authority", st.Authority)
	writeHPACKLiteralNoIndex(&buf, ":path", st.RequestTarget)

	lowerHdrs := make(map[string]string, len(st.Headers)+2)
	hasUA := false
	hasCL := false
	for k, v := range st.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || strings.HasPrefix(lk, ":") {
			continue
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("header %q contains CR/LF/NUL", k)
		}
		// Strip HTTP/1.1 connection-specific headers prohibited in HTTP/2 (RFC 9113 §8.2.2).
		switch lk {
		case "host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			continue
		case "te":
			if !strings.EqualFold(strings.TrimSpace(v), "trailers") {
				continue
			}
		case "user-agent":
			hasUA = true
		case "content-length":
			hasCL = true
		}
		lowerHdrs[lk] = v
	}
	if !hasUA {
		lowerHdrs["user-agent"] = "PwnTerm-H2Race/2.0"
	}
	if len(st.Body) > 0 && !hasCL {
		lowerHdrs["content-length"] = strconv.Itoa(len(st.Body))
	}

	keys := make([]string, 0, len(lowerHdrs))
	for k := range lowerHdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		writeHPACKLiteralNoIndex(&buf, k, lowerHdrs[k])
	}
	return buf.Bytes(), nil
}

func writeHPACKLiteralNoIndex(buf *bytes.Buffer, name, value string) {
	// 0000 0000: Literal Header Field without Indexing — New Name.
	buf.WriteByte(0x00)
	writeHPACKString(buf, name)
	writeHPACKString(buf, value)
}

func writeHPACKString(buf *bytes.Buffer, s string) {
	writeHPACKInt(buf, 7, 0x00, uint64(len(s)))
	buf.WriteString(s)
}

func writeHPACKInt(buf *bytes.Buffer, prefixBits uint, prefixMask byte, val uint64) {
	maxPrefix := uint64((1 << prefixBits) - 1)
	if val < maxPrefix {
		buf.WriteByte(prefixMask | byte(val))
		return
	}
	buf.WriteByte(prefixMask | byte(maxPrefix))
	val -= maxPrefix
	for val >= 128 {
		buf.WriteByte(byte(val&0x7f) | 0x80)
		val >>= 7
	}
	buf.WriteByte(byte(val))
}

// =============================================================================
// Minimal RFC 7541 HPACK + Huffman Decoder (Static + Dynamic Table)
// =============================================================================

type hpackField struct {
	name  string
	value string
}

func (f hpackField) size() int {
	return len(f.name) + len(f.value) + 32
}

type hpackDecoder struct {
	dyn        []hpackField // newest first (index 0 == HPACK index 62)
	dynSize    int
	maxDynSize int
}

func newHPACKDecoder(maxDyn int) *hpackDecoder {
	return &hpackDecoder{maxDynSize: maxDyn}
}

func (d *hpackDecoder) lookup(idx uint64) (hpackField, error) {
	if idx == 0 {
		return hpackField{}, fmt.Errorf("hpack index 0 is invalid")
	}
	if idx <= uint64(len(hpackStaticTable)) {
		return hpackStaticTable[idx-1], nil
	}
	dynIdx := int(idx) - len(hpackStaticTable) - 1
	if dynIdx < 0 || dynIdx >= len(d.dyn) {
		return hpackField{}, fmt.Errorf("hpack dynamic index %d out of bounds (dyn len=%d)", idx, len(d.dyn))
	}
	return d.dyn[dynIdx], nil
}

func (d *hpackDecoder) insertDynamic(f hpackField) {
	sz := f.size()
	if sz > d.maxDynSize {
		d.dyn = d.dyn[:0]
		d.dynSize = 0
		return
	}
	for d.dynSize+sz > d.maxDynSize && len(d.dyn) > 0 {
		last := d.dyn[len(d.dyn)-1]
		d.dynSize -= last.size()
		d.dyn = d.dyn[:len(d.dyn)-1]
	}
	d.dyn = append([]hpackField{f}, d.dyn...)
	d.dynSize += sz
}

func (d *hpackDecoder) resizeDynamic(newMax int) {
	d.maxDynSize = newMax
	for d.dynSize > d.maxDynSize && len(d.dyn) > 0 {
		last := d.dyn[len(d.dyn)-1]
		d.dynSize -= last.size()
		d.dyn = d.dyn[:len(d.dyn)-1]
	}
}

func (d *hpackDecoder) decodeBlock(block []byte) ([]hpackField, error) {
	var out []hpackField
	decodedBytes := 0
	appendDecoded := func(hf hpackField) error {
		if len(out) >= h2MaxDecodedHeaderFields {
			return fmt.Errorf("hpack header count exceeds %d limit", h2MaxDecodedHeaderFields)
		}
		decodedBytes += len(hf.name) + len(hf.value)
		if decodedBytes > h2MaxDecodedHeaderBytes {
			return fmt.Errorf("hpack decoded header list size %d exceeds %d limit", decodedBytes, h2MaxDecodedHeaderBytes)
		}
		out = append(out, hf)
		return nil
	}
	cur := block
	for len(cur) > 0 {
		b := cur[0]
		switch {
		case (b & 0x80) != 0:
			// Indexed Header Field (7-bit prefix).
			idx, rest, err := readHPACKInt(cur, 7)
			if err != nil {
				return nil, err
			}
			cur = rest
			f, lerr := d.lookup(idx)
			if lerr != nil {
				return nil, lerr
			}
			if aerr := appendDecoded(f); aerr != nil {
				return nil, aerr
			}

		case (b & 0xc0) == 0x40:
			// Literal Header Field with Incremental Indexing (6-bit prefix).
			idx, rest, err := readHPACKInt(cur, 6)
			if err != nil {
				return nil, err
			}
			cur = rest
			var name string
			if idx == 0 {
				name, cur, err = readHPACKString(cur)
				if err != nil {
					return nil, err
				}
			} else {
				f, lerr := d.lookup(idx)
				if lerr != nil {
					return nil, lerr
				}
				name = f.name
			}
			val, rest2, err := readHPACKString(cur)
			if err != nil {
				return nil, err
			}
			cur = rest2
			hf := hpackField{name: name, value: val}
			d.insertDynamic(hf)
			if aerr := appendDecoded(hf); aerr != nil {
				return nil, aerr
			}

		case (b & 0xe0) == 0x20:
			// Dynamic Table Size Update (5-bit prefix).
			newSize, rest, err := readHPACKInt(cur, 5)
			if err != nil {
				return nil, err
			}
			cur = rest
			if newSize > 65536 {
				return nil, fmt.Errorf("hpack dynamic table size update %d exceeds max", newSize)
			}
			d.resizeDynamic(int(newSize))

		default:
			// Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx) (4-bit prefix).
			idx, rest, err := readHPACKInt(cur, 4)
			if err != nil {
				return nil, err
			}
			cur = rest
			var name string
			if idx == 0 {
				name, cur, err = readHPACKString(cur)
				if err != nil {
					return nil, err
				}
			} else {
				f, lerr := d.lookup(idx)
				if lerr != nil {
					return nil, lerr
				}
				name = f.name
			}
			val, rest2, err := readHPACKString(cur)
			if err != nil {
				return nil, err
			}
			cur = rest2
			if aerr := appendDecoded(hpackField{name: name, value: val}); aerr != nil {
				return nil, aerr
			}
		}
	}
	return out, nil
}

func readHPACKInt(b []byte, prefixBits uint) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, fmt.Errorf("truncated hpack integer")
	}
	mask := byte((1 << prefixBits) - 1)
	val := uint64(b[0] & mask)
	b = b[1:]
	if val < uint64(mask) {
		return val, b, nil
	}
	var shift uint
	for {
		if len(b) == 0 {
			return 0, nil, fmt.Errorf("truncated multi-byte hpack integer")
		}
		c := b[0]
		b = b[1:]
		val += uint64(c&0x7f) << shift
		if (c & 0x80) == 0 {
			return val, b, nil
		}
		shift += 7
		if shift > 56 {
			return 0, nil, fmt.Errorf("hpack integer overflow")
		}
	}
}

func readHPACKString(b []byte) (string, []byte, error) {
	if len(b) == 0 {
		return "", nil, fmt.Errorf("truncated hpack string")
	}
	huff := (b[0] & 0x80) != 0
	slen, rest, err := readHPACKInt(b, 7)
	if err != nil {
		return "", nil, err
	}
	if slen > uint64(len(rest)) || slen > h2MaxFramePayload {
		return "", nil, fmt.Errorf("invalid hpack string length %d", slen)
	}
	raw := rest[:slen]
	rest = rest[slen:]
	if !huff {
		return string(raw), rest, nil
	}
	decoded, herr := decodeHPACKHuffman(raw)
	if herr != nil {
		return "", nil, herr
	}
	return decoded, rest, nil
}

type huffNode struct {
	children [2]*huffNode
	sym      byte
	leaf     bool
}

var (
	huffRootOnce sync.Once
	huffRoot     *huffNode
)

func buildHuffRoot() *huffNode {
	huffRootOnce.Do(func() {
		root := &huffNode{}
		for sym := 0; sym < 256; sym++ {
			code := hpackHuffmanCodes[sym]
			nbits := hpackHuffmanCodeLen[sym]
			cur := root
			for i := int(nbits) - 1; i >= 0; i-- {
				bit := (code >> uint(i)) & 1
				if cur.children[bit] == nil {
					cur.children[bit] = &huffNode{}
				}
				cur = cur.children[bit]
			}
			cur.leaf = true
			cur.sym = byte(sym)
		}
		huffRoot = root
	})
	return huffRoot
}

func decodeHPACKHuffman(raw []byte) (string, error) {
	root := buildHuffRoot()
	cur := root
	var out bytes.Buffer
	var padBits uint
	var padVal uint32

	for _, b := range raw {
		for i := 7; i >= 0; i-- {
			bit := (b >> uint(i)) & 1
			next := cur.children[bit]
			if next == nil {
				return "", fmt.Errorf("invalid hpack huffman sequence")
			}
			padBits++
			padVal = (padVal << 1) | uint32(bit)
			if next.leaf {
				out.WriteByte(next.sym)
				cur = root
				padBits = 0
				padVal = 0
			} else {
				cur = next
			}
		}
	}
	if cur != root {
		// RFC 7541 §5.2: trailing EOS padding must be <= 7 all-ones bits.
		if padBits > 7 || padVal != ((1<<padBits)-1) {
			return "", fmt.Errorf("invalid hpack huffman EOS padding")
		}
	}
	return out.String(), nil
}

// RFC 7541 Appendix A Static Table (entries 1..61).
var hpackStaticTable = [61]hpackField{
	{":authority", ""},
	{":method", "GET"},
	{":method", "POST"},
	{":path", "/"},
	{":path", "/index.html"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "200"},
	{":status", "204"},
	{":status", "206"},
	{":status", "304"},
	{":status", "400"},
	{":status", "404"},
	{":status", "500"},
	{"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"},
	{"accept-language", ""},
	{"accept-ranges", ""},
	{"accept", ""},
	{"access-control-allow-origin", ""},
	{"age", ""},
	{"allow", ""},
	{"authorization", ""},
	{"cache-control", ""},
	{"content-disposition", ""},
	{"content-encoding", ""},
	{"content-language", ""},
	{"content-length", ""},
	{"content-location", ""},
	{"content-range", ""},
	{"content-type", ""},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"expect", ""},
	{"expires", ""},
	{"from", ""},
	{"host", ""},
	{"if-match", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"if-range", ""},
	{"if-unmodified-since", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"max-forwards", ""},
	{"proxy-authenticate", ""},
	{"proxy-authorization", ""},
	{"range", ""},
	{"referer", ""},
	{"refresh", ""},
	{"retry-after", ""},
	{"server", ""},
	{"set-cookie", ""},
	{"strict-transport-security", ""},
	{"transfer-encoding", ""},
	{"user-agent", ""},
	{"vary", ""},
	{"via", ""},
	{"www-authenticate", ""},
}

// RFC 7541 Appendix B Huffman Code Table (symbols 0..255).
var hpackHuffmanCodes = [256]uint32{
	0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
	0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
	0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
	0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
	0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
	0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
	0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
	0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
	0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
	0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
	0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
	0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
	0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
	0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
	0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
	0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
	0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
	0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
	0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
	0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
	0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
	0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
	0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
	0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
	0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
	0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
	0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
	0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
	0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
	0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
	0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
	0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
}

var hpackHuffmanCodeLen = [256]uint8{
	13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
	28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
	6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
	5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
	13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
	15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
	6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
	20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
	24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
	22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
	21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
	26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
	19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
	20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
	26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
}
