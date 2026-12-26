package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolWSProbe = "ws_probe"

	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFramePayload = 256 * 1024
	wsMaxFrames       = 32
	sseMaxEvents      = 32
	sseMaxBytes       = 256 * 1024
)

type wsProbeTool struct {
	*BaseTool
	set *platformToolset
}

func newWSProbeTool(set *platformToolset) *wsProbeTool {
	return &wsProbeTool{
		BaseTool: newPlatformBase(
			toolWSProbe,
			"Execute an RoE-enforced WebSocket (ws/wss, RFC 6455) or Server-Sent Events (SSE, http/https) session, or run a multi-role / Cross-Site WebSocket Hijacking (Origin) handshake authorization matrix. "+
				"Every socket dials strictly through the task's scope/IP guard and egress proxy route, supports request_mutator signing, and records full transcripts into the workspace traffic store.",
			wsProbeSchema(),
		),
		set: set,
	}
}

func wsProbeSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{"type": "string", "description": "Optional task id (defaults to active task)"},
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"ws_exchange", "ws_auth_matrix", "sse_listen"},
				"description": "ws_exchange (connect, optionally send text frames, read server frames), ws_auth_matrix (test handshake + initial frame across roles and/or cross-site Origin values), or sse_listen (read text/event-stream events).",
			},
			"url": map[string]any{
				"type":        "string",
				"description": "Target ws://, wss://, http://, or https:// URL inside the task's authorized scope.",
			},
			"role": map[string]any{
				"type":        "string",
				"description": "Registered identity role_name (or 'unauth') for ws_exchange / sse_listen.",
			},
			"roles": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Roles to compare in ws_auth_matrix (e.g. ['admin', 'user_b', 'unauth']).",
			},
			"origins": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional Origin headers to test in ws_auth_matrix for Cross-Site WebSocket Hijacking (CSWSH) checks (e.g. ['https://evil.example']).",
			},
			"headers": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "Additional HTTP handshake headers (Sec-WebSocket-Protocol, Origin, etc.).",
			},
			"send_messages": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Text frames (JSON/GraphQL-WS/Socket.IO/STOMP payloads) to transmit sequentially after WebSocket upgrade.",
			},
			"max_frames":      map[string]any{"type": "integer", "description": "Maximum server frames/events to collect (default 8, max 32)."},
			"read_wait_ms":    map[string]any{"type": "integer", "description": "Per-frame read wait window in milliseconds (default 1500, max 15000)."},
			"timeout_seconds": map[string]any{"type": "integer", "description": "Connection & handshake timeout in seconds (default 15, max 60)."},
			"mutator_id":      map[string]any{"type": "string", "description": "Optional request_mutator name or ID to sign the upgrade/SSE HTTP request."},
			"proxy_profile":   map[string]any{"type": "string", "description": "Optional operator-configured egress proxy profile id."},
			"proxy_url":       map[string]any{"type": "string", "description": "Optional loopback-only HTTP CONNECT or SOCKS5 proxy URL override."},
			"insecure_tls":    map[string]any{"type": "boolean", "description": "Allow self-signed TLS certificates on lab targets (default true)."},
		},
		"required": []string{"url"},
	}
}

type wsFrameRecord struct {
	Direction string `json:"direction"`
	Opcode    string `json:"opcode"`
	Bytes     int    `json:"bytes"`
	Payload   string `json:"payload"`
	Truncated bool   `json:"truncated,omitempty"`
}

type wsAttemptResult struct {
	Role            string            `json:"role,omitempty"`
	Origin          string            `json:"origin,omitempty"`
	Upgraded        bool              `json:"upgraded"`
	StatusCode      int               `json:"status_code"`
	StatusReason    string            `json:"status_reason,omitempty"`
	AcceptValid     bool              `json:"accept_valid,omitempty"`
	Subprotocol     string            `json:"subprotocol,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	Frames          []wsFrameRecord   `json:"frames,omitempty"`
	TrafficID       string            `json:"traffic_id,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	Error           string            `json:"error,omitempty"`
}

func normalizeWSURLToHTTP(rawURL string) (httpURL string, wsScheme string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "ws://"):
		return "http://" + trimmed[5:], "ws", nil
	case strings.HasPrefix(lower, "wss://"):
		return "https://" + trimmed[6:], "wss", nil
	case strings.HasPrefix(lower, "http://"):
		return trimmed, "http", nil
	case strings.HasPrefix(lower, "https://"):
		return trimmed, "https", nil
	default:
		return "", "", fmt.Errorf("url must start with ws://, wss://, http://, or https://")
	}
}

func (t *wsProbeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID         string            `json:"task_id"`
		Mode           string            `json:"mode"`
		URL            string            `json:"url"`
		Role           string            `json:"role"`
		Roles          []string          `json:"roles"`
		Origins        []string          `json:"origins"`
		Headers        map[string]string `json:"headers"`
		SendMessages   []string          `json:"send_messages"`
		MaxFrames      int               `json:"max_frames"`
		ReadWaitMS     int               `json:"read_wait_ms"`
		TimeoutSeconds int               `json:"timeout_seconds"`
		MutatorID      string            `json:"mutator_id"`
		ProxyProfile   string            `json:"proxy_profile"`
		ProxyURL       string            `json:"proxy_url"`
		InsecureTLS    *bool             `json:"insecure_tls"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid ws_probe input: %w", err)
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope", task.ID)
	}

	httpEquivURL, origScheme, err := normalizeWSURLToHTTP(in.URL)
	if err != nil {
		return nil, err
	}
	parts, err := extractRawHTTPURLParts(httpEquivURL, "")
	if err != nil {
		return nil, err
	}
	if err := validateRawScopeAndGate(ctx, store, task, parts); err != nil {
		return nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		if origScheme == "http" || origScheme == "https" {
			mode = "sse_listen"
		} else if len(in.Roles) > 0 || len(in.Origins) > 0 {
			mode = "ws_auth_matrix"
		} else {
			mode = "ws_exchange"
		}
	}

	maxFrames := in.MaxFrames
	if maxFrames <= 0 {
		maxFrames = 8
	}
	if maxFrames > wsMaxFrames {
		maxFrames = wsMaxFrames
	}
	readWait := time.Duration(in.ReadWaitMS) * time.Millisecond
	if readWait <= 0 {
		readWait = 1500 * time.Millisecond
	}
	if readWait > 15*time.Second {
		readWait = 15 * time.Second
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	insecure := true
	if in.InsecureTLS != nil {
		insecure = *in.InsecureTLS
	}

	switch mode {
	case "ws_exchange":
		res, err := t.executeSingleWS(ctx, store, task, parts, in.URL, in.Role, "", in.Headers, in.SendMessages, maxFrames, readWait, timeout, in.MutatorID, in.ProxyProfile, in.ProxyURL, insecure)
		if err != nil {
			return nil, err
		}
		return jsonToolResult(toolCtx, map[string]any{
			"mode":   mode,
			"url":    platform.RedactURL(in.URL),
			"result": res,
		})

	case "ws_auth_matrix":
		roles := in.Roles
		if len(roles) == 0 {
			if strings.TrimSpace(in.Role) != "" {
				roles = []string{strings.TrimSpace(in.Role)}
			} else {
				roles = []string{platform.EndpointRoleUnauth}
			}
		}
		origins := in.Origins
		if len(origins) == 0 {
			origins = []string{""}
		}
		if len(roles)*len(origins) > 16 {
			return nil, fmt.Errorf("ws_auth_matrix exceeds 16 role×origin combinations")
		}
		results := make([]wsAttemptResult, 0, len(roles)*len(origins))
		unauthUpgraded := false
		cswshSuspected := false
		for _, role := range roles {
			role = strings.TrimSpace(role)
			if role == "" {
				continue
			}
			for _, origin := range origins {
				res, aerr := t.executeSingleWS(ctx, store, task, parts, in.URL, role, strings.TrimSpace(origin), in.Headers, in.SendMessages, maxFrames, readWait, timeout, in.MutatorID, in.ProxyProfile, in.ProxyURL, insecure)
				if aerr != nil {
					if errors.Is(aerr, errSecOpsPolicyBlocked) {
						return nil, aerr
					}
					results = append(results, wsAttemptResult{
						Role:   role,
						Origin: origin,
						Error:  aerr.Error(),
					})
					continue
				}
				if res.Upgraded && isUnauthRoleLabel(role) {
					unauthUpgraded = true
				}
				if res.Upgraded && origin != "" && !strings.Contains(strings.ToLower(origin), strings.ToLower(parts.Host)) {
					if !isUnauthRoleLabel(role) {
						cswshSuspected = true
					}
				}
				results = append(results, res)
			}
		}
		return jsonToolResult(toolCtx, map[string]any{
			"mode":                      mode,
			"url":                       platform.RedactURL(in.URL),
			"unauth_handshake_accepted": unauthUpgraded,
			"cross_origin_accepted":     cswshSuspected,
			"matrix":                    results,
		})

	case "sse_listen":
		res, err := t.executeSSEListen(ctx, store, task, parts, in.URL, in.Role, in.Headers, maxFrames, readWait, timeout, in.MutatorID, in.ProxyProfile, in.ProxyURL, insecure)
		if err != nil {
			return nil, err
		}
		return jsonToolResult(toolCtx, res)

	default:
		return nil, fmt.Errorf("unsupported ws_probe mode %q (expected ws_exchange|ws_auth_matrix|sse_listen)", in.Mode)
	}
}

func (t *wsProbeTool) executeSingleWS(
	ctx context.Context,
	store *platform.Store,
	task platform.Task,
	parts rawURLParts,
	displayURL string,
	role string,
	originOverride string,
	extraHeaders map[string]string,
	sendMessages []string,
	maxFrames int,
	readWait time.Duration,
	timeout time.Duration,
	mutatorID string,
	proxyProfile string,
	proxyURL string,
	insecure bool,
) (wsAttemptResult, error) {
	hdrs, canonicalRole, err := resolveRoleHeadersForSecOps(ctx, store, task.ID, role, extraHeaders)
	if err != nil {
		return wsAttemptResult{}, err
	}
	if originOverride != "" {
		hdrs["Origin"] = originOverride
	}

	var keyRaw [16]byte
	if _, rerr := rand.Read(keyRaw[:]); rerr != nil {
		return wsAttemptResult{}, rerr
	}
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])
	expectedAccept := computeWSAccept(wsKey)

	origURL := parts.Scheme + "://" + parts.Authority + parts.RequestTarget
	origParsed, perr := url.Parse(origURL)
	if perr != nil || origParsed.Host == "" {
		return wsAttemptResult{}, fmt.Errorf("invalid target url")
	}
	reqTarget := parts.RequestTarget
	if strings.TrimSpace(mutatorID) != "" {
		mutOut, merr := applyTaskRequestMutator(ctx, store, task.ID, mutatorID, mutatorRequestInput{
			Method:  http.MethodGet,
			URL:     origURL,
			Path:    reqTarget,
			Headers: hdrs,
		})
		if merr != nil {
			return wsAttemptResult{}, fmt.Errorf("%w: %w", errSecOpsPolicyBlocked, merr)
		}
		outPath := mutOut.Path
		if outPath == "" {
			outPath = reqTarget
		}
		_, _, updatedParts, verr := validateMutatedTargetURL(ctx, store, task, origParsed, reqTarget, outPath, false)
		if verr != nil {
			return wsAttemptResult{}, fmt.Errorf("request_mutator %q target validation failed: %w", mutatorID, verr)
		}
		parts = updatedParts
		reqTarget = updatedParts.RequestTarget
		hdrs = mutOut.Headers
	}

	hdrs["Connection"] = "Upgrade"
	hdrs["Upgrade"] = "websocket"
	hdrs["Sec-WebSocket-Version"] = "13"
	hdrs["Sec-WebSocket-Key"] = wsKey

	wireReq, wireHdrs, err := buildRawHTTP11RequestBytes(http.MethodGet, reqTarget, parts.Authority, hdrs, "", false)
	if err != nil {
		return wsAttemptResult{}, err
	}

	start := time.Now()
	conn, profileID, err := dialRawHTTP11Conn(ctx, toolWSProbe, task, parts, proxyProfile, proxyURL, timeout, insecure)
	if err != nil {
		return wsAttemptResult{}, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, werr := conn.Write(wireReq); werr != nil {
		return wsAttemptResult{}, fmt.Errorf("write WebSocket upgrade: %w", werr)
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	statusLine, err := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
	if err != nil {
		return wsAttemptResult{}, fmt.Errorf("read WebSocket upgrade status: %w", err)
	}
	code, reason, err := parseHTTP1StatusLine(statusLine)
	if err != nil {
		return wsAttemptResult{}, err
	}
	respHdrMap := map[string]string{}
	var rawRespHdrs strings.Builder
	for i := 0; i < rawHTTPMaxHeaderLines; i++ {
		line, lerr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
		if lerr != nil {
			return wsAttemptResult{}, lerr
		}
		if line == "" {
			break
		}
		rawRespHdrs.WriteString(line + "\n")
		if k, v, ok := strings.Cut(line, ":"); ok {
			respHdrMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	out := wsAttemptResult{
		Role:            canonicalRole,
		Origin:          originOverride,
		StatusCode:      code,
		StatusReason:    reason,
		ResponseHeaders: redactHeaderMap(respHdrMap),
	}

	var transcript strings.Builder
	if code == http.StatusSwitchingProtocols {
		gotAccept := headerCI(respHdrMap, "Sec-WebSocket-Accept")
		out.Upgraded = true
		out.AcceptValid = gotAccept == expectedAccept
		out.Subprotocol = headerCI(respHdrMap, "Sec-WebSocket-Protocol")

		for _, msg := range sendMessages {
			if err := writeMaskedWSFrame(conn, 0x1, []byte(msg)); err != nil {
				out.Error = fmt.Sprintf("send frame failed: %v", err)
				break
			}
			rec := boundedWSFrameRecord("client->server", "text", []byte(msg))
			out.Frames = append(out.Frames, rec)
			fmt.Fprintf(&transcript, ">>> [text %dB] %s\n", len(msg), rec.Payload)
		}

		for len(out.Frames)-len(sendMessages) < maxFrames {
			_ = conn.SetReadDeadline(time.Now().Add(readWait))
			opcode, payload, ferr := readServerWSFrame(br)
			if ferr != nil {
				var netErr net.Error
				if errors.As(ferr, &netErr) && netErr.Timeout() {
					break
				}
				if errors.Is(ferr, io.EOF) {
					break
				}
				out.Error = ferr.Error()
				break
			}
			opName := wsOpcodeName(opcode)
			rec := boundedWSFrameRecord("server->client", opName, payload)
			out.Frames = append(out.Frames, rec)
			fmt.Fprintf(&transcript, "<<< [%s %dB] %s\n", opName, len(payload), rec.Payload)
			if opcode == 0x9 {
				// Reply to server ping with masked pong.
				_ = writeMaskedWSFrame(conn, 0xA, payload)
			} else if opcode == 0x8 {
				// Server close frame.
				_ = writeMaskedWSFrame(conn, 0x8, nil)
				break
			}
		}
		_ = writeMaskedWSFrame(conn, 0x8, nil)
	} else {
		// Capture non-101 rejection body preview (e.g. 401/403 JSON error).
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		bodyPreview, _ := io.ReadAll(io.LimitReader(br, 16*1024))
		if len(bodyPreview) > 0 {
			transcript.Write(bodyPreview)
		}
	}

	out.DurationMS = time.Since(start).Milliseconds()
	trf, _ := store.RecordTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          "GET",
		URL:             parts.Scheme + "://" + parts.Authority + reqTarget,
		Host:            parts.Host,
		RequestHeaders:  formatRedactedHeaderLines(wireHdrs),
		RequestBody:     strings.Join(sendMessages, "\n---\n"),
		StatusCode:      code,
		ResponseHeaders: formatRedactedHeaderLines(respHdrMap),
		ResponseBody:    transcript.String(),
		DurationMS:      out.DurationMS,
		Source:          toolWSProbe,
		ProxyProfile:    profileID,
		IdentityRole:    canonicalRole,
	})
	out.TrafficID = trf.ID
	if out.Role == "" {
		out.Role = role
	}
	return out, nil
}

func (t *wsProbeTool) executeSSEListen(
	ctx context.Context,
	store *platform.Store,
	task platform.Task,
	parts rawURLParts,
	displayURL string,
	role string,
	extraHeaders map[string]string,
	maxEvents int,
	readWait time.Duration,
	timeout time.Duration,
	mutatorID string,
	proxyProfile string,
	proxyURL string,
	insecure bool,
) (map[string]any, error) {
	if maxEvents > sseMaxEvents {
		maxEvents = sseMaxEvents
	}
	hdrs, canonicalRole, err := resolveRoleHeadersForSecOps(ctx, store, task.ID, role, extraHeaders)
	if err != nil {
		return nil, err
	}
	hdrs["Accept"] = "text/event-stream"
	hdrs["Cache-Control"] = "no-cache"

	origURL := parts.Scheme + "://" + parts.Authority + parts.RequestTarget
	origParsed, perr := url.Parse(origURL)
	if perr != nil || origParsed.Host == "" {
		return nil, fmt.Errorf("invalid target url")
	}
	reqTarget := parts.RequestTarget
	if strings.TrimSpace(mutatorID) != "" {
		mutOut, merr := applyTaskRequestMutator(ctx, store, task.ID, mutatorID, mutatorRequestInput{
			Method:  http.MethodGet,
			URL:     origURL,
			Path:    reqTarget,
			Headers: hdrs,
		})
		if merr != nil {
			return nil, fmt.Errorf("%w: %w", errSecOpsPolicyBlocked, merr)
		}
		outPath := mutOut.Path
		if outPath == "" {
			outPath = reqTarget
		}
		_, _, updatedParts, verr := validateMutatedTargetURL(ctx, store, task, origParsed, reqTarget, outPath, false)
		if verr != nil {
			return nil, fmt.Errorf("request_mutator %q target validation failed: %w", mutatorID, verr)
		}
		parts = updatedParts
		reqTarget = updatedParts.RequestTarget
		hdrs = mutOut.Headers
	}

	wireReq, wireHdrs, err := buildRawHTTP11RequestBytes(http.MethodGet, reqTarget, parts.Authority, hdrs, "", false)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	conn, profileID, err := dialRawHTTP11Conn(ctx, toolWSProbe, task, parts, proxyProfile, proxyURL, timeout, insecure)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, werr := conn.Write(wireReq); werr != nil {
		return nil, fmt.Errorf("write SSE request: %w", werr)
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	statusLine, err := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
	if err != nil {
		return nil, err
	}
	code, reason, err := parseHTTP1StatusLine(statusLine)
	if err != nil {
		return nil, err
	}
	respHdrMap := map[string]string{}
	var rawRespHdrs strings.Builder
	for i := 0; i < rawHTTPMaxHeaderLines; i++ {
		line, lerr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
		if lerr != nil {
			return nil, lerr
		}
		if line == "" {
			break
		}
		rawRespHdrs.WriteString(line + "\n")
		if k, v, ok := strings.Cut(line, ":"); ok {
			respHdrMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	type sseEvent struct {
		ID    string `json:"id,omitempty"`
		Event string `json:"event,omitempty"`
		Data  string `json:"data"`
	}
	var events []sseEvent
	var curID, curEvent string
	var curData []string
	var rawBody strings.Builder

	flushEvent := func() {
		if len(curData) == 0 && curID == "" && curEvent == "" {
			return
		}
		events = append(events, sseEvent{
			ID:    curID,
			Event: curEvent,
			Data:  strings.Join(curData, "\n"),
		})
		curID, curEvent, curData = "", "", nil
	}

	for len(events) < maxEvents && rawBody.Len() < sseMaxBytes {
		_ = conn.SetReadDeadline(time.Now().Add(readWait))
		line, lerr := br.ReadString('\n')
		if len(line) > 0 {
			if rawBody.Len()+len(line) <= sseMaxBytes {
				rawBody.WriteString(line)
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				flushEvent()
				if len(events) >= maxEvents {
					break
				}
			} else if !strings.HasPrefix(trimmed, ":") {
				field, val, hasColon := strings.Cut(trimmed, ":")
				if hasColon {
					val = strings.TrimPrefix(val, " ")
				}
				switch field {
				case "id":
					curID = val
				case "event":
					curEvent = val
				case "data":
					curData = append(curData, val)
				}
			}
		}
		if lerr != nil {
			flushEvent()
			break
		}
	}

	durMS := time.Since(start).Milliseconds()
	trf, _ := store.RecordTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          http.MethodGet,
		URL:             parts.Scheme + "://" + parts.Authority + reqTarget,
		Host:            parts.Host,
		RequestHeaders:  formatRedactedHeaderLines(wireHdrs),
		StatusCode:      code,
		ResponseHeaders: formatRedactedHeaderLines(respHdrMap),
		ResponseBody:    rawBody.String(),
		DurationMS:      durMS,
		Source:          toolWSProbe + ":sse",
		ProxyProfile:    profileID,
		IdentityRole:    canonicalRole,
	})

	return map[string]any{
		"mode":             "sse_listen",
		"url":              platform.RedactURL(displayURL),
		"role":             canonicalRole,
		"status_code":      code,
		"status_reason":    reason,
		"content_type":     headerCI(respHdrMap, "Content-Type"),
		"response_headers": redactHeaderMap(respHdrMap),
		"events_count":     len(events),
		"events":           events,
		"traffic_id":       trf.ID,
		"duration_ms":      durMS,
	}, nil
}

func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func writeMaskedWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}
	var hdr bytes.Buffer
	hdr.WriteByte(0x80 | (opcode & 0x0F)) // FIN=1
	n := len(payload)
	switch {
	case n <= 125:
		hdr.WriteByte(0x80 | byte(n))
	case n <= 65535:
		hdr.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr.Write(ext[:])
	default:
		hdr.WriteByte(0x80 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr.Write(ext[:])
	}
	hdr.Write(maskKey[:])
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ maskKey[i%4]
	}
	hdr.Write(masked)
	_, err := w.Write(hdr.Bytes())
	return err
}

func readServerWSFrame(br *bufio.Reader) (byte, []byte, error) {
	var b01 [2]byte
	if _, err := io.ReadFull(br, b01[:]); err != nil {
		return 0, nil, err
	}
	opcode := b01[0] & 0x0F
	masked := (b01[1] & 0x80) != 0
	length := uint64(b01[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > wsMaxFramePayload {
		return 0, nil, fmt.Errorf("server WebSocket frame length %d exceeds %d limit", length, wsMaxFramePayload)
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return opcode, payload, nil
}

func wsOpcodeName(op byte) string {
	switch op {
	case 0x0:
		return "continuation"
	case 0x1:
		return "text"
	case 0x2:
		return "binary"
	case 0x8:
		return "close"
	case 0x9:
		return "ping"
	case 0xA:
		return "pong"
	default:
		return "opcode_" + strconv.Itoa(int(op))
	}
}

func boundedWSFrameRecord(dir, opcode string, payload []byte) wsFrameRecord {
	const maxPreview = 8192
	trunc := false
	shown := payload
	if len(shown) > maxPreview {
		shown = shown[:maxPreview]
		trunc = true
	}
	var text string
	if opcode == "binary" {
		text = base64.StdEncoding.EncodeToString(shown)
	} else {
		text = string(shown)
	}
	return wsFrameRecord{
		Direction: dir,
		Opcode:    opcode,
		Bytes:     len(payload),
		Payload:   text,
		Truncated: trunc,
	}
}

func headerCI(m map[string]string, target string) string {
	for k, v := range m {
		if strings.EqualFold(k, target) {
			return v
		}
	}
	return ""
}

func redactHeaderMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = platform.RedactHeaderValue(k, v)
	}
	return out
}

func formatRedactedHeaderLines(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(platform.RedactHeaderValue(k, m[k]))
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
