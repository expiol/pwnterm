package browser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

const (
	// MaxCapturedBodyBytes caps stored request and response bodies in a
	// CapturedExchange at 256 KiB.
	MaxCapturedBodyBytes = 256 * 1024
	// MaxFetchResponseBodyBytes skips CDP Network.getResponseBody when the
	// encoded transfer length exceeds 2 MiB (headers, status and request body
	// are still emitted).
	MaxFetchResponseBodyBytes = 2 * 1024 * 1024
	// MaxCapturedHeaders bounds the number of request or response headers
	// retained per CapturedExchange.
	MaxCapturedHeaders = 128
	// MaxCapturedHeaderValueBytes bounds a single captured header value.
	MaxCapturedHeaderValueBytes = 16 * 1024

	// MaxAuthStorageTokens caps the number of localStorage / sessionStorage
	// entries returned by ExtractAuthMaterial.
	MaxAuthStorageTokens = 32
	// MaxAuthStorageTokenBytes caps each storage token value returned by
	// ExtractAuthMaterial at 8 KiB.
	MaxAuthStorageTokenBytes = 8 * 1024

	maxPendingCaptures           = 512
	maxConcurrentExchangeFetches = 4
	exchangeBodyFetchTimeout     = 3 * time.Second
	binarySniffBytes             = 4096
)

// CapturedExchange carries a full HTTP/HTTPS exchange observed via CDP
// inside Chrome (plaintext before TLS encryption / after TLS decryption)
// for optional ingestion into the workspace traffic store.
type CapturedExchange struct {
	SessionID       string            `json:"session_id"`
	Profile         string            `json:"profile,omitempty"`
	ProxyProfile    string            `json:"proxy_profile,omitempty"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	ResourceType    string            `json:"resource_type,omitempty"`
	StatusCode      int               `json:"status_code"`
	MimeType        string            `json:"mime_type,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers"`
	RequestBody     string            `json:"request_body,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers"`
	ResponseBody    string            `json:"response_body,omitempty"`
	IsBinary        bool              `json:"is_binary,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	StartedAt       time.Time         `json:"started_at"`
}

// ExchangeSink receives completed HTTP/HTTPS exchanges captured from a browser
// session via CDP.
type ExchangeSink func(CapturedExchange)

// CookieSnapshot describes one browser cookie (including HttpOnly session
// cookies) extracted via CDP.
type CookieSnapshot struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	HTTPOnly bool   `json:"http_only"`
	Secure   bool   `json:"secure"`
}

// AuthMaterial carries active authentication material extracted from a live
// browser Session via CDP (cookies including HttpOnly plus web-storage tokens).
type AuthMaterial struct {
	PageURL       string            `json:"page_url"`
	Cookies       []CookieSnapshot  `json:"cookies"`
	StorageTokens map[string]string `json:"storage_tokens"`
}

type pendingExchange struct {
	requestID network.RequestID
	tab       *Tab
	prevHop   *pendingExchange

	hasRequest        bool
	started           time.Time
	startMono         time.Time
	method            string
	url               string
	resourceType      string
	requestHeaders    map[string]string
	extraReqHeaders   map[string]string
	hasPostData       bool
	requestBody       string
	statusCode        int
	mimeType          string
	responseHeaders   map[string]string
	extraRespHeaders  map[string]string
	rejectedURLScheme bool
	finishing         bool
}

// SetExchangeSink registers (or clears, when nil) the CDP HTTP/HTTPS exchange
// sink on the manager, applying it to future launches and all currently live
// local sessions.
func (m *Manager) SetExchangeSink(sink ExchangeSink) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.ExchangeSink = sink
	for _, s := range m.sessions {
		if s != nil {
			s.SetExchangeSink(sink)
		}
	}
}

// SetExchangeSink registers (or clears, when nil) the CDP HTTP/HTTPS exchange
// sink for this session.
func (s *Session) SetExchangeSink(sink ExchangeSink) {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	s.exchangeSink = sink
	s.obsMu.Unlock()
}

func (s *Session) captureSemLocked() chan struct{} {
	if s.captureSem == nil {
		s.captureSem = make(chan struct{}, maxConcurrentExchangeFetches)
	}
	return s.captureSem
}

func (s *Session) pendingCaptureForLocked(requestID network.RequestID) *pendingExchange {
	if s.pendingCaptures == nil {
		s.pendingCaptures = make(map[network.RequestID]*pendingExchange)
	}
	if p, ok := s.pendingCaptures[requestID]; ok && p != nil {
		return p
	}
	for len(s.pendingCaptures) >= maxPendingCaptures && len(s.pendingOrder) > 0 {
		oldest := s.pendingOrder[0]
		s.pendingOrder = s.pendingOrder[1:]
		delete(s.pendingCaptures, oldest)
	}
	p := &pendingExchange{requestID: requestID}
	s.pendingCaptures[requestID] = p
	s.pendingOrder = append(s.pendingOrder, requestID)
	return p
}

func (s *Session) dropPendingCaptureLocked(requestID network.RequestID) {
	if len(s.pendingCaptures) == 0 {
		return
	}
	if _, ok := s.pendingCaptures[requestID]; !ok {
		return
	}
	delete(s.pendingCaptures, requestID)
	for i, id := range s.pendingOrder {
		if id == requestID {
			s.pendingOrder = append(s.pendingOrder[:i], s.pendingOrder[i+1:]...)
			break
		}
	}
}

// isCapturableHTTPURL reports whether rawURL uses http:// or https://. Data,
// blob, about, chrome-extension and other schemes are excluded from traffic
// sink capture.
func isCapturableHTTPURL(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "http://") {
		return len(u) > len("http://")
	}
	if strings.HasPrefix(lower, "https://") {
		return len(u) > len("https://")
	}
	return false
}

// shouldCaptureExchange filters out non-HTTP(S) schemes and static binary asset
// noise (Image/Media/Font/Stylesheet resource types and image/font/audio/video
// MIME types when status < 400) while keeping XHR, Fetch, Document, Script,
// GraphQL/JSON/HTML/XML/text exchanges and HTTP >= 400 error responses.
func shouldCaptureExchange(rawURL, resourceType, mimeType string, statusCode int) bool {
	if !isCapturableHTTPURL(rawURL) {
		return false
	}
	if statusCode >= 400 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(resourceType)) {
	case "image", "media", "font", "stylesheet":
		return false
	}
	mime := normalizeMIMEString(mimeType)
	for _, prefix := range []string{"image/", "font/", "audio/", "video/"} {
		if strings.HasPrefix(mime, prefix) {
			return false
		}
	}
	return true
}

func normalizeMIMEString(mimeType string) string {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(mimeType)), ";")
	return strings.TrimSpace(base)
}

func isTextMIME(mimeType string) bool {
	mime := normalizeMIMEString(mimeType)
	if mime == "" {
		return false
	}
	if strings.HasPrefix(mime, "text/") {
		return true
	}
	if strings.HasSuffix(mime, "+json") || strings.HasSuffix(mime, "+xml") {
		return true
	}
	switch mime {
	case "application/json",
		"application/xml",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"application/graphql",
		"application/x-www-form-urlencoded",
		"application/yaml",
		"application/x-yaml":
		return true
	default:
		return false
	}
}

func isBinaryMIME(mimeType string) bool {
	mime := normalizeMIMEString(mimeType)
	if mime == "" || isTextMIME(mime) {
		return false
	}
	for _, prefix := range []string{"image/", "font/", "audio/", "video/"} {
		if strings.HasPrefix(mime, prefix) {
			return true
		}
	}
	switch mime {
	case "application/octet-stream",
		"application/pdf",
		"application/zip",
		"application/gzip",
		"application/x-gzip",
		"application/x-tar",
		"application/x-bzip2",
		"application/x-7z-compressed",
		"application/x-protobuf",
		"application/protobuf",
		"application/grpc",
		"application/grpc-web",
		"application/wasm",
		"application/java-archive",
		"application/msword":
		return true
	}
	if strings.HasPrefix(mime, "application/vnd.ms-") ||
		strings.HasPrefix(mime, "application/vnd.openxmlformats-") {
		return true
	}
	return false
}

// isValidUTF8Sample checks whether sample is valid UTF-8, ignoring a trailing
// incomplete multi-byte rune when truncated is true (for example at the 4096
// byte sniff boundary).
func isValidUTF8Sample(sample []byte, truncated bool) bool {
	if len(sample) == 0 {
		return true
	}
	check := sample
	if truncated {
		// Trim up to 3 trailing bytes if they belong to an incomplete rune at
		// the cutoff boundary.
		for trim := 1; trim <= 3 && len(check) >= trim; trim++ {
			if utf8.Valid(check) {
				return true
			}
			last := check[len(check)-1]
			check = check[:len(check)-1]
			if (last & 0xc0) != 0x80 {
				// Reached a rune start byte; if check is now valid UTF-8 and
				// that start byte expected more continuation bytes than trim,
				// the cutoff landed mid-rune.
				if last >= 0xc0 && utf8.Valid(check) {
					return true
				}
				return false
			}
		}
	}
	return utf8.Valid(check)
}

// detectBinaryPayload reports whether a payload should be marked binary based
// on a NUL byte in the first 4096 bytes, a known binary MIME type, or non-UTF8
// bytes on a non-text MIME type.
func detectBinaryPayload(mimeType string, body []byte) bool {
	probe := body
	truncated := false
	if len(probe) > binarySniffBytes {
		probe = probe[:binarySniffBytes]
		truncated = true
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return true
	}
	if isBinaryMIME(mimeType) {
		return true
	}
	if !isTextMIME(mimeType) && len(probe) > 0 && !isValidUTF8Sample(probe, truncated) {
		return true
	}
	return false
}

// capBodyBytes caps body at maxBytes without splitting a multi-byte UTF-8 rune
// for non-binary payloads.
func capBodyBytes(raw []byte, maxBytes int, isBinary bool) string {
	if maxBytes <= 0 || len(raw) == 0 {
		return ""
	}
	if len(raw) <= maxBytes {
		return string(raw)
	}
	if isBinary {
		return string(raw[:maxBytes])
	}
	cut := maxBytes
	for cut > 0 && (raw[cut]&0xc0) == 0x80 {
		cut--
	}
	if cut == 0 {
		return string(raw[:maxBytes])
	}
	return string(raw[:cut])
}

// mergeCaptureHeaders copies unredacted CDP headers into dst, canonicalizing
// HTTP header names, skipping HTTP/2 pseudo-headers (:authority, :method, ...),
// and bounding total header count and per-value byte length.
func mergeCaptureHeaders(dst map[string]string, src network.Headers) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]string, min(len(src), MaxCapturedHeaders))
	}
	names := make([]string, 0, len(src))
	for name := range src {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	for _, rawName := range names {
		trimmed := strings.TrimSpace(rawName)
		if trimmed == "" || strings.HasPrefix(trimmed, ":") {
			continue
		}
		key := http.CanonicalHeaderKey(trimmed)
		if _, exists := dst[key]; !exists && len(dst) >= MaxCapturedHeaders {
			continue
		}
		rawVal := src[rawName]
		if rawVal == nil {
			continue
		}
		val := clipString(fmt.Sprint(rawVal), MaxCapturedHeaderValueBytes)
		dst[key] = val
	}
	return dst
}

func mergeStringHeaders(dst, src map[string]string) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]string, min(len(src), MaxCapturedHeaders))
	}
	names := make([]string, 0, len(src))
	for name := range src {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	for _, key := range names {
		if _, exists := dst[key]; !exists && len(dst) >= MaxCapturedHeaders {
			continue
		}
		dst[key] = src[key]
	}
	return dst
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// extractRequestPostData reconstructs the request body from CDP PostDataEntries
// (whose Bytes field is base64-encoded in Chromium's CDP wire protocol, with a
// raw string fallback for synthetic events), capped at MaxCapturedBodyBytes.
func extractRequestPostData(req *network.Request) string {
	if req == nil || len(req.PostDataEntries) == 0 {
		return ""
	}
	var buf bytes.Buffer
	for _, entry := range req.PostDataEntries {
		if entry == nil || entry.Bytes == "" {
			continue
		}
		chunk := decodePostDataEntryBytes(entry.Bytes)
		if len(chunk) == 0 {
			continue
		}
		remaining := MaxCapturedBodyBytes + 4 - buf.Len()
		if remaining <= 0 {
			break
		}
		if len(chunk) > remaining {
			chunk = chunk[:remaining]
		}
		_, _ = buf.Write(chunk)
		if buf.Len() >= MaxCapturedBodyBytes+4 {
			break
		}
	}
	if buf.Len() == 0 {
		return ""
	}
	raw := buf.Bytes()
	isBin := bytes.IndexByte(raw[:min(len(raw), binarySniffBytes)], 0) >= 0 || !isValidUTF8Sample(raw, len(raw) > MaxCapturedBodyBytes)
	return capBodyBytes(raw, MaxCapturedBodyBytes, isBin)
}

func decodePostDataEntryBytes(encoded string) []byte {
	if encoded == "" {
		return nil
	}
	if dec, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return dec
	}
	if dec, err := base64.RawStdEncoding.DecodeString(encoded); err == nil && utf8.Valid(dec) {
		return dec
	}
	return []byte(encoded)
}

// captureRequestWillBeSentLocked records request metadata for the traffic sink.
// If ev carries a RedirectResponse for an already-tracked HTTP(S) hop, it
// returns a thunk to emit that redirect exchange after obsMu is released.
func (s *Session) captureRequestWillBeSentLocked(tab *Tab, ev *network.EventRequestWillBeSent) func() {
	if ev == nil || ev.Request == nil {
		return nil
	}
	var emitRedirect func()
	var awaitingExtraRespHop *pendingExchange
	if ev.RedirectResponse != nil {
		if prev := s.pendingCaptures[ev.RequestID]; prev != nil && prev.hasRequest {
			prev.statusCode = int(ev.RedirectResponse.Status)
			if ev.RedirectResponse.MimeType != "" {
				prev.mimeType = ev.RedirectResponse.MimeType
			}
			prev.responseHeaders = mergeCaptureHeaders(prev.responseHeaders, ev.RedirectResponse.Headers)
			prev.responseHeaders = mergeStringHeaders(prev.responseHeaders, prev.extraRespHeaders)
			if len(prev.extraRespHeaders) == 0 {
				awaitingExtraRespHop = prev
			}
			var endMono time.Time
			if ev.Timestamp != nil {
				endMono = ev.Timestamp.Time()
			}
			emitRedirect = s.buildRedirectEmitLocked(prev, endMono)
		}
		s.dropPendingCaptureLocked(ev.RequestID)
	}

	if !isCapturableHTTPURL(ev.Request.URL) {
		p := s.pendingCaptureForLocked(ev.RequestID)
		p.prevHop = awaitingExtraRespHop
		p.hasRequest = false
		p.rejectedURLScheme = true
		p.extraReqHeaders = nil
		p.extraRespHeaders = nil
		return emitRedirect
	}

	p := s.pendingCaptureForLocked(ev.RequestID)
	p.prevHop = awaitingExtraRespHop
	p.rejectedURLScheme = false
	p.hasRequest = true
	if tab != nil {
		p.tab = tab
	}
	p.method = strings.TrimSpace(ev.Request.Method)
	if p.method == "" {
		p.method = http.MethodGet
	}
	p.url = strings.TrimSpace(ev.Request.URL)
	if ev.Type != "" {
		p.resourceType = string(ev.Type)
	}
	p.hasPostData = ev.Request.HasPostData
	if body := extractRequestPostData(ev.Request); body != "" {
		p.requestBody = body
	}
	p.requestHeaders = mergeCaptureHeaders(p.requestHeaders, ev.Request.Headers)
	p.requestHeaders = mergeStringHeaders(p.requestHeaders, p.extraReqHeaders)
	if p.started.IsZero() {
		if ev.WallTime != nil {
			if t := ev.WallTime.Time(); !t.IsZero() {
				p.started = t.UTC()
			}
		}
		if p.started.IsZero() {
			p.started = time.Now().UTC()
		}
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			p.startMono = t
		}
	}
	return emitRedirect
}

func (s *Session) buildRedirectEmitLocked(p *pendingExchange, endMono time.Time) func() {
	sink := s.exchangeSink
	if sink == nil || p == nil || !p.hasRequest {
		return nil
	}
	if !shouldCaptureExchange(p.url, p.resourceType, p.mimeType, p.statusCode) {
		return nil
	}
	ex := s.snapshotPendingExchangeLocked(p, endMono)
	sem := s.captureSemLocked()
	targetTab := p.tab
	reqID := p.requestID
	hop := p
	return func() {
		go s.finishExchangeCapture(targetTab, reqID, hop, ex, false, false, sem, sink)
	}
}

func (s *Session) onRequestWillBeSentExtraInfo(_ *Tab, ev *network.EventRequestWillBeSentExtraInfo) {
	if ev == nil || len(ev.Headers) == 0 {
		return
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	p := s.pendingCaptureForLocked(ev.RequestID)
	if p.rejectedURLScheme {
		return
	}
	p.extraReqHeaders = mergeCaptureHeaders(p.extraReqHeaders, ev.Headers)
	if p.hasRequest {
		p.requestHeaders = mergeCaptureHeaders(p.requestHeaders, ev.Headers)
	}
}

func (s *Session) onResponseReceivedExtraInfo(_ *Tab, ev *network.EventResponseReceivedExtraInfo) {
	if ev == nil {
		return
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	p := s.pendingCaptureForLocked(ev.RequestID)
	if prev := p.prevHop; prev != nil &&
		ev.StatusCode >= 300 && ev.StatusCode < 400 &&
		prev.statusCode == int(ev.StatusCode) &&
		p.statusCode != int(ev.StatusCode) {
		if len(ev.Headers) > 0 {
			prev.extraRespHeaders = mergeCaptureHeaders(prev.extraRespHeaders, ev.Headers)
			prev.responseHeaders = mergeCaptureHeaders(prev.responseHeaders, ev.Headers)
		}
		p.prevHop = nil
		return
	}
	if p.rejectedURLScheme {
		return
	}
	if len(ev.Headers) > 0 {
		p.extraRespHeaders = mergeCaptureHeaders(p.extraRespHeaders, ev.Headers)
		p.responseHeaders = mergeCaptureHeaders(p.responseHeaders, ev.Headers)
	}
	if p.statusCode == 0 && ev.StatusCode > 0 {
		p.statusCode = int(ev.StatusCode)
	}
}

func (s *Session) captureResponseReceivedLocked(tab *Tab, ev *network.EventResponseReceived) {
	if ev == nil || ev.Response == nil {
		return
	}
	p := s.pendingCaptures[ev.RequestID]
	if p != nil && p.rejectedURLScheme {
		return
	}
	if (p == nil || !p.hasRequest) && !isCapturableHTTPURL(ev.Response.URL) {
		s.dropPendingCaptureLocked(ev.RequestID)
		return
	}
	p = s.pendingCaptureForLocked(ev.RequestID)
	if !p.hasRequest && isCapturableHTTPURL(ev.Response.URL) {
		p.hasRequest = true
		p.url = strings.TrimSpace(ev.Response.URL)
		p.method = http.MethodGet
	}
	if tab != nil && p.tab == nil {
		p.tab = tab
	}
	p.statusCode = int(ev.Response.Status)
	p.mimeType = ev.Response.MimeType
	if ev.Type != "" {
		p.resourceType = string(ev.Type)
	}
	p.responseHeaders = mergeCaptureHeaders(p.responseHeaders, ev.Response.Headers)
	p.responseHeaders = mergeStringHeaders(p.responseHeaders, p.extraRespHeaders)
	if p.started.IsZero() {
		if ev.Timestamp != nil {
			if t := ev.Timestamp.Time(); !t.IsZero() {
				p.started = t.UTC()
			}
		}
		if p.started.IsZero() {
			p.started = time.Now().UTC()
		}
	}
	if p.startMono.IsZero() && ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			p.startMono = t
		}
	}
}

func (s *Session) snapshotPendingExchangeLocked(p *pendingExchange, endMono time.Time) CapturedExchange {
	started := p.started
	if started.IsZero() {
		started = time.Now().UTC()
	}
	var durationMS int64
	if !p.startMono.IsZero() && !endMono.IsZero() {
		if d := endMono.Sub(p.startMono); d > 0 {
			durationMS = d.Milliseconds()
		}
	}
	method := strings.TrimSpace(p.method)
	if method == "" {
		method = http.MethodGet
	}
	return CapturedExchange{
		SessionID:       s.ID,
		Profile:         s.profile,
		ProxyProfile:    s.proxyProfile,
		Method:          method,
		URL:             p.url,
		ResourceType:    p.resourceType,
		StatusCode:      p.statusCode,
		MimeType:        p.mimeType,
		RequestHeaders:  cloneStringMap(p.requestHeaders),
		RequestBody:     p.requestBody,
		ResponseHeaders: cloneStringMap(p.responseHeaders),
		IsBinary:        detectBinaryPayload(p.mimeType, nil),
		DurationMS:      durationMS,
		StartedAt:       started,
	}
}

func (s *Session) captureLoadingFinishedLocked(tab *Tab, ev *network.EventLoadingFinished) func() {
	p := s.pendingCaptures[ev.RequestID]
	if p == nil || !p.hasRequest || p.rejectedURLScheme || p.finishing {
		if p != nil && !p.finishing {
			s.dropPendingCaptureLocked(ev.RequestID)
		}
		return nil
	}
	sink := s.exchangeSink
	if sink == nil {
		s.dropPendingCaptureLocked(ev.RequestID)
		return nil
	}
	if !shouldCaptureExchange(p.url, p.resourceType, p.mimeType, p.statusCode) {
		s.dropPendingCaptureLocked(ev.RequestID)
		return nil
	}
	p.finishing = true
	if tab != nil && p.tab == nil {
		p.tab = tab
	}
	var endMono time.Time
	if ev.Timestamp != nil {
		endMono = ev.Timestamp.Time()
	}
	ex := s.snapshotPendingExchangeLocked(p, endMono)
	fetchReqBody := p.hasPostData && ex.RequestBody == ""
	fetchRespBody := ev.EncodedDataLength <= float64(MaxFetchResponseBodyBytes)
	sem := s.captureSemLocked()
	targetTab := p.tab
	reqID := ev.RequestID
	hop := p
	return func() {
		go s.finishExchangeCapture(targetTab, reqID, hop, ex, fetchReqBody, fetchRespBody, sem, sink)
	}
}

func (s *Session) sessionDone() <-chan struct{} {
	if s != nil && s.ctx != nil {
		return s.ctx.Done()
	}
	return nil
}

func (s *Session) captureTargetExecutor(tab *Tab) (context.Context, cdp.Executor) {
	if tab != nil && tab.ctx != nil {
		if c := chromedp.FromContext(tab.ctx); c != nil && c.Target != nil {
			return tab.ctx, c.Target
		}
	}
	if s != nil && s.ctx != nil {
		if c := chromedp.FromContext(s.ctx); c != nil && c.Target != nil {
			return s.ctx, c.Target
		}
	}
	return nil, nil
}

func (s *Session) finishExchangeCapture(
	tab *Tab,
	reqID network.RequestID,
	p *pendingExchange,
	ex CapturedExchange,
	fetchReqBody bool,
	fetchRespBody bool,
	sem chan struct{},
	sink ExchangeSink,
) {
	if s == nil {
		return
	}
	defer func() {
		s.obsMu.Lock()
		if p != nil {
			if s.pendingCaptures[reqID] == p {
				if p.prevHop != nil {
					// Follow-up hop completed before the prior redirect hop finished waiting
					// for its late Network.responseReceivedExtraInfo: keep prevHop anchored
					// under reqID until the redirect hop's own defer clears it.
					p.hasRequest = false
					p.rejectedURLScheme = true
				} else {
					s.dropPendingCaptureLocked(reqID)
				}
			} else if cur := s.pendingCaptures[reqID]; cur != nil && cur.prevHop == p {
				cur.prevHop = nil
				if cur.finishing && !cur.hasRequest {
					s.dropPendingCaptureLocked(reqID)
				}
			}
		}
		s.obsMu.Unlock()
	}()
	if sink == nil || s.closed.Load() {
		return
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-s.sessionDone():
		return
	}
	if s.closed.Load() {
		return
	}

	targetCtx, targetExec := s.captureTargetExecutor(tab)
	if targetCtx != nil && targetExec != nil && (fetchReqBody || fetchRespBody) {
		fetchCtx, cancel := context.WithTimeout(targetCtx, exchangeBodyFetchTimeout)
		execCtx := cdp.WithExecutor(fetchCtx, targetExec)
		if fetchReqBody {
			if postData, err := network.GetRequestPostData(reqID).Do(execCtx); err == nil && postData != "" {
				raw := []byte(postData)
				reqBin := detectBinaryPayload(ex.RequestHeaders["Content-Type"], raw)
				ex.RequestBody = capBodyBytes(raw, MaxCapturedBodyBytes, reqBin)
			}
		}
		if fetchRespBody {
			if bodyBytes, err := network.GetResponseBody(reqID).Do(execCtx); err == nil {
				ex.IsBinary = detectBinaryPayload(ex.MimeType, bodyBytes)
				ex.ResponseBody = capBodyBytes(bodyBytes, MaxCapturedBodyBytes, ex.IsBinary)
			}
		}
		cancel()
	}

	// Chromium dispatches Network.*ExtraInfo (carrying wire Cookie/Set-Cookie)
	// from the network service process on a separate Mojo pipe that can arrive
	// after Network.loadingFinished (or RedirectResponse) on loopback responses,
	// especially under heavy CI CPU load. Poll briefly and exit as soon as ExtraInfo arrives.
	if p != nil {
		needReqExtra := ex.RequestHeaders["Cookie"] == ""
		needRespExtra := ex.StatusCode >= 300 && ex.StatusCode < 400 && ex.ResponseHeaders["Set-Cookie"] == ""
		if needReqExtra || needRespExtra {
			waitDeadline := time.Now().Add(250 * time.Millisecond)
			for time.Now().Before(waitDeadline) {
				if s.closed.Load() {
					return
				}
				s.obsMu.Lock()
				gotReq := !needReqExtra || len(p.extraReqHeaders) > 0
				gotResp := !needRespExtra || len(p.extraRespHeaders) > 0
				s.obsMu.Unlock()
				if gotReq && gotResp {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
		s.obsMu.Lock()
		if len(p.extraReqHeaders) > 0 {
			ex.RequestHeaders = mergeStringHeaders(ex.RequestHeaders, p.extraReqHeaders)
		}
		if len(p.extraRespHeaders) > 0 {
			ex.ResponseHeaders = mergeStringHeaders(ex.ResponseHeaders, p.extraRespHeaders)
		}
		s.obsMu.Unlock()
	}

	if s.closed.Load() {
		return
	}
	sink(ex)
}

const extractStorageTokensJS = `(() => {
	const out = [];
	const keyRe = /(token|jwt|auth|bearer|access|session|apikey|api_key|id_token)/i;
	const looksJWT = (v) => {
		if (typeof v !== 'string' || v.length < 10 || v.length > 32768) return false;
		let s = v.trim();
		if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
			s = s.slice(1, -1).trim();
		}
		if (/^bearer\s+/i.test(s)) {
			s = s.replace(/^bearer\s+/i, '').trim();
		}
		if (!s.startsWith('eyJ')) return false;
		const parts = s.split('.');
		return parts.length === 3 && parts[0].length >= 4 && parts[1].length >= 4 && parts[2].length >= 1;
	};
	const scan = (store) => {
		if (!store) return;
		let len = 0;
		try {
			len = store.length;
		} catch (e) {
			return;
		}
		for (let i = 0; i < len && out.length < 128; i++) {
			try {
				const k = store.key(i);
				if (typeof k !== 'string' || k.length === 0) continue;
				const v = store.getItem(k);
				if (typeof v !== 'string' || v.length === 0) continue;
				if (keyRe.test(k) || looksJWT(v)) {
					out.push({ key: k.slice(0, 512), value: v.slice(0, 16384) });
				}
			} catch (e) {}
		}
	};
	try { scan(window.localStorage); } catch (e) {}
	try { scan(window.sessionStorage); } catch (e) {}
	return out;
})()`

type rawStorageEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

var authStorageKeyFragments = []string{
	"id_token",
	"api_key",
	"apikey",
	"bearer",
	"access",
	"session",
	"token",
	"auth",
	"jwt",
}

func isAuthStorageKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, frag := range authStorageKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func isBase64URLSegment(seg string) bool {
	if len(seg) == 0 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '=' {
			return false
		}
	}
	return true
}

// looksLikeJWT reports whether val looks like a 3-part base64url JWT starting
// with "eyJ" (optionally wrapped in JSON double quotes or prefixed by
// "Bearer ").
func looksLikeJWT(val string) bool {
	s := strings.TrimSpace(val)
	if len(s) < 10 {
		return false
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if !strings.HasPrefix(s, "eyJ") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	if len(parts[0]) < 4 || len(parts[1]) < 4 || len(parts[2]) < 1 {
		return false
	}
	return isBase64URLSegment(parts[0]) && isBase64URLSegment(parts[1]) && isBase64URLSegment(parts[2])
}

func collectStorageTokens(entries []rawStorageEntry) map[string]string {
	out := make(map[string]string)
	for _, entry := range entries {
		key := strings.TrimSpace(entry.Key)
		if key == "" || entry.Value == "" {
			continue
		}
		if !isAuthStorageKey(key) && !looksLikeJWT(entry.Value) {
			continue
		}
		key = clipString(key, 512)
		if _, exists := out[key]; exists {
			continue
		}
		if len(out) >= MaxAuthStorageTokens {
			break
		}
		out[key] = clipString(entry.Value, MaxAuthStorageTokenBytes)
	}
	return out
}

func normalizeCookieSnapshots(in []CookieSnapshot) []CookieSnapshot {
	if len(in) == 0 {
		return make([]CookieSnapshot, 0)
	}
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Name < b.Name
	})
	if len(in) > MaxCookiesReturned {
		in = in[:MaxCookiesReturned]
	}
	out := make([]CookieSnapshot, 0, len(in))
	for _, c := range in {
		if c.Name == "" {
			continue
		}
		c.Value = clipString(c.Value, MaxAuthStorageTokenBytes)
		out = append(out, c)
	}
	return out
}

func extractCDPCookies(execCtx context.Context, pageURL string) ([]CookieSnapshot, error) {
	cdpCookies, err := network.GetCookies().Do(execCtx)
	if err == nil {
		snaps := make([]CookieSnapshot, 0, len(cdpCookies))
		for _, c := range cdpCookies {
			if c == nil {
				continue
			}
			snaps = append(snaps, CookieSnapshot{
				Name:     c.Name,
				Value:    c.Value,
				Domain:   c.Domain,
				Path:     c.Path,
				HTTPOnly: c.HTTPOnly,
				Secure:   c.Secure,
			})
		}
		if len(snaps) > 0 || (pageURL != "" && !strings.EqualFold(pageURL, "about:blank")) {
			return normalizeCookieSnapshots(snaps), nil
		}
	}

	// Permissive JSON fallback if cdproto strict enum decoding failed on a new
	// Chrome cookie attribute, or if the tab is on about:blank where URL-scoped
	// Network.getCookies returns empty while browser-context cookies exist.
	method := "Network.getCookies"
	if err == nil {
		method = "Storage.getCookies"
	}
	var raw json.RawMessage
	if execErr := cdp.Execute(execCtx, method, nil, &raw); execErr != nil {
		if err != nil {
			return nil, err
		}
		return make([]CookieSnapshot, 0), nil
	}
	var payload struct {
		Cookies []rawCDPCookie `json:"cookies"`
	}
	if unmarshalErr := json.Unmarshal(raw, &payload); unmarshalErr != nil {
		if err != nil {
			return nil, err
		}
		return make([]CookieSnapshot, 0), nil
	}
	snaps := make([]CookieSnapshot, 0, len(payload.Cookies))
	for _, rc := range payload.Cookies {
		snaps = append(snaps, CookieSnapshot{
			Name:     rc.Name,
			Value:    rc.Value,
			Domain:   rc.Domain,
			Path:     rc.Path,
			HTTPOnly: rc.HTTPOnly,
			Secure:   rc.Secure,
		})
	}
	return normalizeCookieSnapshots(snaps), nil
}

// ExtractAuthMaterial inspects the session's active tab via CDP to snapshot
// current browser cookies (including HttpOnly cookies) and auth/token entries
// from window.localStorage and window.sessionStorage.
func (s *Session) ExtractAuthMaterial(ctx context.Context) (AuthMaterial, error) {
	if s == nil || s.closed.Load() {
		return AuthMaterial{}, ErrSessionClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return AuthMaterial{}, err
		}
	}

	out := AuthMaterial{
		Cookies:       make([]CookieSnapshot, 0),
		StorageTokens: make(map[string]string),
	}

	err := s.withActiveTab(func(tab *Tab) error {
		if ctx != nil {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
		}
		timeout := defaultActionTimeout
		if ctx != nil {
			if deadline, ok := ctx.Deadline(); ok {
				rem := time.Until(deadline)
				if rem <= 0 {
					return context.DeadlineExceeded
				}
				if rem < timeout {
					timeout = rem
				}
			}
		}
		action := chromedp.ActionFunc(func(execCtx context.Context) error {
			callCtx := execCtx
			if ctx != nil {
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				var cancelCall context.CancelFunc
				callCtx, cancelCall = context.WithCancel(execCtx)
				defer cancelCall()
				stop := context.AfterFunc(ctx, cancelCall)
				defer stop()
			}
			var loc string
			if lerr := chromedp.Location(&loc).Do(callCtx); lerr == nil {
				out.PageURL = strings.TrimSpace(loc)
			}
			if out.PageURL == "" {
				u, _ := s.Meta()
				out.PageURL = strings.TrimSpace(u)
			}

			cookies, cerr := extractCDPCookies(callCtx, out.PageURL)
			if cerr != nil {
				return fmt.Errorf("extract cookies: %w", cerr)
			}
			out.Cookies = cookies

			var rawEntries []rawStorageEntry
			if evalErr := chromedp.Evaluate(extractStorageTokensJS, &rawEntries).Do(callCtx); evalErr == nil {
				out.StorageTokens = collectStorageTokens(rawEntries)
			}
			return nil
		})
		runErr := s.runTabLocked(tab, timeout, action)
		if runErr != nil && ctx != nil && ctx.Err() != nil && !errors.Is(runErr, ErrSessionClosed) {
			return ctx.Err()
		}
		return runErr
	})
	if err != nil {
		return AuthMaterial{}, err
	}
	return out, nil
}
