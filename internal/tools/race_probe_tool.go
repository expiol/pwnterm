package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	raceMinConcurrency     = 2
	raceMaxConcurrency     = 20
	raceDefaultConcurrency = 5
)

type httpRaceProbeTool struct {
	*BaseTool
	set *platformToolset
}

func newHTTPRaceProbeTool(set *platformToolset) *httpRaceProbeTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":         map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"idempotency_key": map[string]any{"type": "string", "description": "required task-scoped idempotency key; identical replay returns cached result, conflicting payload reuse fails with 409 conflict"},
			"method":          map[string]any{"type": "string", "description": "HTTP method (default POST)"},
			"url":             map[string]any{"type": "string", "description": "in-scope http(s) target URL"},
			"raw_path":        map[string]any{"type": "string", "description": "optional explicit wire request-target override"},
			"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":            map[string]any{"type": "string", "description": "optional request body"},
			"concurrency":     map[string]any{"type": "integer", "description": "number of synchronized concurrent requests (2..20, default 5)"},
			"protocol":        map[string]any{"type": "string", "enum": []string{"h1_barrier", "h2_single_packet", "auto"}, "description": "wire concurrency engine: 'h1_barrier' (default pre-established HTTP/1.1 connections), 'h2_single_packet' (single-TLS HTTP/2 multi-stream staged final-frame release), or 'auto' (prefers h2_single_packet on ALPN h2, falls back to h1_barrier)"},
			"role":            map[string]any{"type": "string", "description": "optional registered identity role or 'unauth'"},
			"mutator_id":      map[string]any{"type": "string", "description": "optional task request_mutator id or name applied per connection prior to barrier release"},
			"proxy_profile":   map[string]any{"type": "string", "description": "optional operator-configured egress proxy profile id"},
			"proxy_url":       map[string]any{"type": "string", "description": "optional loopback-only SOCKS5 or HTTP CONNECT proxy URL"},
			"timeout_seconds": map[string]any{"type": "integer", "description": "per-connection timeout in seconds (default 20, max 60)"},
			"insecure":        map[string]any{"type": "boolean", "description": "skip TLS certificate verification for lab targets (default true)"},
		},
		"required":             []string{"url", "idempotency_key"},
		"additionalProperties": false,
	}
	return &httpRaceProbeTool{
		BaseTool: newPlatformBase(toolHTTPRaceProbe,
			"Execute a bounded (2..20), idempotency-keyed concurrent race probe using either pre-established HTTP/1.1 barrier release ('h1_barrier') or single-connection HTTP/2 multi-stream single-packet final-frame release ('h2_single_packet' / 'auto') "+
				"to evaluate API concurrency/idempotency controls. Records all N exchanges in workspace traffic and reports protocol_used, status_histogram, body_sha256_histogram, spread_ms, and responses_diverged.",
			schema),
		set: set,
	}
}

type raceWorkerOutcome struct {
	Worker     int       `json:"worker"`
	StatusCode int       `json:"status_code,omitempty"`
	BodyBytes  int       `json:"body_bytes"`
	BodySHA256 string    `json:"body_sha256,omitempty"`
	DurationMS int64     `json:"duration_ms"`
	TrafficID  string    `json:"traffic_id,omitempty"`
	Error      string    `json:"error,omitempty"`
	sentAt     time.Time `json:"-"`
	didSend    bool      `json:"-"`
}

func (t *httpRaceProbeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID         string            `json:"task_id"`
		IdempotencyKey string            `json:"idempotency_key"`
		Method         string            `json:"method"`
		URL            string            `json:"url"`
		RawPath        string            `json:"raw_path"`
		Headers        map[string]string `json:"headers"`
		Body           string            `json:"body"`
		Concurrency    int               `json:"concurrency"`
		Protocol       string            `json:"protocol"`
		Role           string            `json:"role"`
		MutatorID      string            `json:"mutator_id"`
		ProxyProfile   string            `json:"proxy_profile"`
		ProxyURL       string            `json:"proxy_url"`
		TimeoutSeconds int               `json:"timeout_seconds"`
		Insecure       *bool             `json:"insecure"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid http_race_probe input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid http_race_probe input: unexpected trailing content")
	}

	idempKey := strings.TrimSpace(in.IdempotencyKey)
	if idempKey == "" {
		return nil, fmt.Errorf("idempotency_key is required for http_race_probe")
	}
	concurrency := in.Concurrency
	if concurrency == 0 {
		concurrency = raceDefaultConcurrency
	}
	if concurrency < raceMinConcurrency || concurrency > raceMaxConcurrency {
		return nil, fmt.Errorf("concurrency must be between %d and %d (got %d)", raceMinConcurrency, raceMaxConcurrency, in.Concurrency)
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodPost
	}
	protocolMode := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocolMode == "" {
		protocolMode = "h1_barrier"
	}
	switch protocolMode {
	case "h1_barrier", "h2_single_packet", "auto":
	default:
		return nil, fmt.Errorf("invalid protocol %q (expected h1_barrier, h2_single_packet, or auto)", in.Protocol)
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

	fingerprint := computeRaceProbeFingerprintWithProtocol(method, in.URL, in.RawPath, in.Headers, in.Body, concurrency, in.Role, in.MutatorID, protocolMode)

	// Fast pre-flight idempotency check before any network dial.
	existing, gerr := store.GetRaceProbeRun(ctx, task.ID, idempKey)
	if gerr == nil {
		if existing.RequestFingerprint != fingerprint {
			return nil, fmt.Errorf("409 conflict: idempotency_key %q was already used with a different request payload in task %s", idempKey, task.ID)
		}
		cached := map[string]any{}
		if uerr := json.Unmarshal([]byte(existing.ResultJSON), &cached); uerr == nil {
			cached["replayed_from_cache"] = true
			pretty, _ := json.MarshalIndent(cached, "", "  ")
			return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
		return &types.ToolResult{Output: existing.ResultJSON, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	} else if !errors.Is(gerr, platform.ErrNotFound) {
		return nil, gerr
	}

	parts, err := extractRawHTTPURLParts(in.URL, in.RawPath)
	if err != nil {
		return nil, err
	}
	if err := validateRawScopeAndGate(ctx, store, task, parts); err != nil {
		return nil, err
	}

	baseHeaders, identityRole, err := resolveRoleHeadersForSecOps(ctx, store, task.ID, in.Role, in.Headers)
	if err != nil {
		return nil, err
	}

	timeoutSec := in.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 20
	}
	if timeoutSec > 60 {
		timeoutSec = 60
	}
	timeout := time.Duration(timeoutSec) * time.Second
	insecure := true
	if in.Insecure != nil {
		insecure = *in.Insecure
	}

	type preparedSlot struct {
		wireReq   []byte
		wireHdrs  map[string]string
		reqBody   string
		reqTarget string
		slotParts rawURLParts
		prepErr   error
		conn      net.Conn
		profileID string
	}
	slots := make([]preparedSlot, concurrency)

	// Prepare per-worker request bytes (and run mutator sequentially/cleanly before connection barrier).
	for i := 0; i < concurrency; i++ {
		hdrCopy := make(map[string]string, len(baseHeaders)+4)
		for k, v := range baseHeaders {
			hdrCopy[k] = v
		}
		reqTarget := parts.RequestTarget
		body := in.Body
		slotParts := parts

		if strings.TrimSpace(in.MutatorID) != "" {
			mutated, merr := applyTaskRequestMutator(ctx, store, task.ID, in.MutatorID, mutatorRequestInput{
				Method:  method,
				URL:     parts.Scheme + "://" + parts.Authority + reqTarget,
				Path:    reqTarget,
				Headers: hdrCopy,
				Body:    body,
			})
			if merr != nil {
				return nil, merr
			}
			hdrCopy = mutated.Headers
			body = mutated.Body
			if strings.TrimSpace(mutated.Path) != "" && mutated.Path != reqTarget {
				if strings.HasPrefix(mutated.Path, "//") || strings.Contains(mutated.Path, "#") || (mutated.Path == "*" && !strings.EqualFold(method, http.MethodOptions)) {
					return nil, fmt.Errorf("mutator produced invalid request-target path %q", truncateForLog(mutated.Path, 80))
				}
				up, perr := extractRawHTTPURLParts(parts.Scheme+"://"+parts.Authority+parts.RequestTarget, mutated.Path)
				if perr != nil {
					return nil, fmt.Errorf("mutator produced invalid path: %w", perr)
				}
				if serr := validateRawScopeAndGate(ctx, store, task, up); serr != nil {
					return nil, fmt.Errorf("mutator modified path outside authorized scope: %w", serr)
				}
				slotParts = up
				reqTarget = up.RequestTarget
			}
		}

		wireReq, wireHdrs, berr := buildRawHTTP11RequestBytes(method, reqTarget, slotParts.Authority, hdrCopy, body, true)
		if berr != nil {
			return nil, berr
		}
		slots[i] = preparedSlot{
			wireReq:   wireReq,
			wireHdrs:  wireHdrs,
			reqBody:   body,
			reqTarget: reqTarget,
			slotParts: slotParts,
		}
	}

	if protocolMode == "h2_single_packet" && parts.Scheme != "https" {
		return nil, fmt.Errorf("protocol h2_single_packet requires an https:// target supporting ALPN h2 (got scheme %q)", parts.Scheme)
	}

	var outcomes []raceWorkerOutcome
	protocolUsed := "h1_barrier"

	// Attempt HTTP/2 single-connection multi-stream single-packet execution when requested or auto-selected on HTTPS.
	var h2Conn net.Conn
	var h2ProfileID string
	if parts.Scheme == "https" && (protocolMode == "h2_single_packet" || protocolMode == "auto") {
		nextProtos := []string{"h2"}
		if protocolMode == "auto" {
			nextProtos = []string{"h2", "http/1.1"}
		}
		conn, profID, derr := dialRawConnWithNextProtos(ctx, toolHTTPRaceProbe, task, parts, in.ProxyProfile, in.ProxyURL, timeout, insecure, nextProtos)
		if derr != nil {
			if protocolMode == "h2_single_packet" || errors.Is(derr, errSecOpsPolicyBlocked) {
				return nil, derr
			}
		} else {
			negotiated := ""
			if tc, ok := conn.(*tls.Conn); ok {
				negotiated = tc.ConnectionState().NegotiatedProtocol
			}
			if negotiated == "h2" {
				h2Conn = conn
				h2ProfileID = profID
				protocolUsed = "h2_single_packet"
			} else {
				_ = conn.Close()
				if protocolMode == "h2_single_packet" {
					return nil, fmt.Errorf("target %s did not negotiate ALPN h2 (negotiated=%q)", parts.Authority, negotiated)
				}
			}
		}
	}

	if h2Conn != nil {
		defer h2Conn.Close()
		h2Streams := make([]h2PreparedStream, concurrency)
		for i := 0; i < concurrency; i++ {
			h2Streams[i] = h2PreparedStream{
				Method:        method,
				Scheme:        slots[i].slotParts.Scheme,
				Authority:     slots[i].slotParts.Authority,
				RequestTarget: slots[i].reqTarget,
				Headers:       slots[i].wireHdrs,
				Body:          []byte(slots[i].reqBody),
			}
		}
		h2Outcomes, h2Resps, h2Err := executeH2SinglePacketRace(h2Conn, h2Streams, timeout)
		if h2Err != nil {
			return nil, h2Err
		}
		outcomes = h2Outcomes
		for idx, r := range h2Resps {
			if r == nil || r.Err != nil {
				continue
			}
			slot := &slots[idx]
			respBodyStr := string(r.Body)
			if r.Truncated {
				respBodyStr += "\n...[truncated]"
			}
			trf, terr := store.AddTraffic(ctx, platform.Traffic{
				TaskID:          task.ID,
				Method:          method,
				URL:             slot.slotParts.Scheme + "://" + slot.slotParts.Authority + slot.reqTarget,
				Host:            slot.slotParts.Authority,
				Path:            slot.slotParts.PathOnly,
				StatusCode:      r.StatusCode,
				RequestHeaders:  mapToHeaderText(platform.RedactHeadersMap(slot.wireHdrs)),
				RequestBody:     slot.reqBody,
				ResponseHeaders: headerToText(r.Headers),
				ResponseBody:    respBodyStr,
				DurationMS:      r.DurationMS,
				Source:          toolHTTPRaceProbe,
				ProxyProfile:    h2ProfileID,
				IdentityRole:    identityRole,
			})
			if terr == nil {
				outcomes[idx].TrafficID = trf.ID
			}
		}
	} else {
		// Pre-establish all N TCP/TLS connections concurrently so barrier release measures wire send spread, not handshake jitter.
		var readyWG sync.WaitGroup
		var execWG sync.WaitGroup
		releaseCh := make(chan struct{})
		outcomes = make([]raceWorkerOutcome, concurrency)

		for i := 0; i < concurrency; i++ {
			readyWG.Add(1)
			execWG.Add(1)
			go func(idx int) {
				defer execWG.Done()
				slot := &slots[idx]
				conn, profileID, derr := dialRawHTTP11Conn(ctx, toolHTTPRaceProbe, task, slot.slotParts, in.ProxyProfile, in.ProxyURL, timeout, insecure)
				if derr != nil {
					slot.prepErr = derr
					readyWG.Done()
					<-releaseCh
					outcomes[idx] = raceWorkerOutcome{Worker: idx + 1, Error: derr.Error()}
					return
				}
				slot.conn = conn
				slot.profileID = profileID
				defer conn.Close()

				readyWG.Done()
				<-releaseCh

				_ = conn.SetDeadline(time.Now().Add(timeout))
				sendStart := time.Now()
				_, werr := conn.Write(slot.wireReq)
				if werr != nil {
					outcomes[idx] = raceWorkerOutcome{
						Worker:  idx + 1,
						Error:   "write request: " + werr.Error(),
						sentAt:  sendStart,
						didSend: true,
					}
					return
				}

				resp, rerr := readStrictHTTP11Response(conn, method)
				elapsed := time.Since(sendStart).Milliseconds()
				if rerr != nil {
					outcomes[idx] = raceWorkerOutcome{
						Worker:     idx + 1,
						DurationMS: elapsed,
						Error:      rerr.Error(),
						sentAt:     sendStart,
						didSend:    true,
					}
					return
				}

				sum := sha256.Sum256(resp.Body)
				bodySHA := hex.EncodeToString(sum[:])

				outcomes[idx] = raceWorkerOutcome{
					Worker:     idx + 1,
					StatusCode: resp.StatusCode,
					BodyBytes:  len(resp.Body),
					BodySHA256: bodySHA,
					DurationMS: elapsed,
					sentAt:     sendStart,
					didSend:    true,
				}
				respBodyStr := string(resp.Body)
				if resp.Truncated {
					respBodyStr += "\n...[truncated]"
				}
				trf, terr := store.AddTraffic(ctx, platform.Traffic{
					TaskID:          task.ID,
					Method:          method,
					URL:             slot.slotParts.Scheme + "://" + slot.slotParts.Authority + slot.reqTarget,
					Host:            slot.slotParts.Authority,
					Path:            slot.slotParts.PathOnly,
					StatusCode:      resp.StatusCode,
					RequestHeaders:  mapToHeaderText(platform.RedactHeadersMap(slot.wireHdrs)),
					RequestBody:     slot.reqBody,
					ResponseHeaders: headerToText(resp.Headers),
					ResponseBody:    respBodyStr,
					DurationMS:      elapsed,
					Source:          toolHTTPRaceProbe,
					ProxyProfile:    profileID,
					IdentityRole:    identityRole,
				})
				if terr == nil {
					outcomes[idx].TrafficID = trf.ID
				}
			}(i)
		}

		readyWG.Wait()
		close(releaseCh)
		execWG.Wait()

		for i := range slots {
			if slots[i].prepErr != nil && errors.Is(slots[i].prepErr, errSecOpsPolicyBlocked) {
				return nil, slots[i].prepErr
			}
		}
	}

	statusHist := map[string]int{}
	bodyHist := map[string]int{}
	trafficIDs := make([]string, 0, concurrency)
	var minSent, maxSent time.Time

	for _, o := range outcomes {
		if o.didSend {
			if minSent.IsZero() || o.sentAt.Before(minSent) {
				minSent = o.sentAt
			}
			if maxSent.IsZero() || o.sentAt.After(maxSent) {
				maxSent = o.sentAt
			}
		}
		if o.Error != "" {
			statusHist["error"]++
			continue
		}
		statusHist[strconv.Itoa(o.StatusCode)]++
		if o.BodySHA256 != "" {
			bodyHist[o.BodySHA256]++
		}
		if o.TrafficID != "" {
			trafficIDs = append(trafficIDs, o.TrafficID)
		}
	}

	spreadMS := 0.0
	if !minSent.IsZero() && !maxSent.IsZero() && maxSent.After(minSent) {
		spreadMS = float64(maxSent.Sub(minSent).Microseconds()) / 1000.0
	}
	diverged := len(statusHist) > 1 || len(bodyHist) > 1

	resultPayload := map[string]any{
		"task_id":               task.ID,
		"idempotency_key":       idempKey,
		"replayed_from_cache":   false,
		"protocol_used":         protocolUsed,
		"method":                method,
		"url":                   platform.RedactURL(parts.Scheme + "://" + parts.Authority + parts.RequestTarget),
		"concurrency":           concurrency,
		"spread_ms":             spreadMS,
		"responses_diverged":    diverged,
		"status_histogram":      statusHist,
		"body_sha256_histogram": bodyHist,
		"traffic_ids":           trafficIDs,
		"results":               outcomes,
	}
	encodedResult, err := json.MarshalIndent(resultPayload, "", "  ")
	if err != nil {
		return nil, err
	}

	saved, reused, serr := store.SaveRaceProbeRun(ctx, platform.RaceProbeRunRecord{
		TaskID:             task.ID,
		IdempotencyKey:     idempKey,
		RequestFingerprint: fingerprint,
		ResultJSON:         string(encodedResult),
	})
	if serr != nil {
		return nil, serr
	}
	if reused {
		cached := map[string]any{}
		if uerr := json.Unmarshal([]byte(saved.ResultJSON), &cached); uerr == nil {
			cached["replayed_from_cache"] = true
			pretty, _ := json.MarshalIndent(cached, "", "  ")
			return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
	}

	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: task.ID,
		Kind:   platform.ActivityTool,
		Title:  fmt.Sprintf("HTTP race probe (%dx) %s %s", concurrency, method, parts.Authority),
		Detail: fmt.Sprintf("diverged=%t spread=%.2fms key=%s", diverged, spreadMS, idempKey),
		Payload: map[string]any{
			"idempotencyKey":    idempKey,
			"concurrency":       concurrency,
			"spreadMs":          spreadMS,
			"responsesDiverged": diverged,
			"statusHistogram":   statusHist,
		},
	})

	return &types.ToolResult{Output: string(encodedResult), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func computeRaceProbeFingerprintWithProtocol(method, rawURL, rawPath string, headers map[string]string, body string, concurrency int, role, mutatorID, protocol string) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	hdrPairs := make([]string, 0, len(keys))
	for _, k := range keys {
		hdrPairs = append(hdrPairs, strings.ToLower(strings.TrimSpace(k))+":"+headers[k])
	}
	fpProto := strings.ToLower(strings.TrimSpace(protocol))
	if fpProto == "h1_barrier" {
		fpProto = ""
	}
	canonical := struct {
		Method      string   `json:"method"`
		URL         string   `json:"url"`
		RawPath     string   `json:"raw_path"`
		Headers     []string `json:"headers"`
		Body        string   `json:"body"`
		Concurrency int      `json:"concurrency"`
		Role        string   `json:"role"`
		MutatorID   string   `json:"mutator_id"`
		Protocol    string   `json:"protocol,omitempty"`
	}{
		Method:      strings.ToUpper(strings.TrimSpace(method)),
		URL:         strings.TrimSpace(rawURL),
		RawPath:     strings.TrimSpace(rawPath),
		Headers:     hdrPairs,
		Body:        body,
		Concurrency: concurrency,
		Role:        strings.TrimSpace(role),
		MutatorID:   strings.TrimSpace(mutatorID),
		Protocol:    fpProto,
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
