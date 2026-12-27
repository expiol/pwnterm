package browser

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
)

const (
	// MaxHAREntries is the bounded number of network request entries retained
	// for the HAR export. The oldest entry is dropped when a new request
	// arrives at the cap.
	MaxHAREntries = 200
	// MaxHARBytes caps the marshalled HAR JSON returned by Session.HAR.
	// Entries are dropped oldest-first until the document fits.
	MaxHARBytes = 512 * 1024
	// maxHARHeaderValueLen bounds one request/response header value.
	maxHARHeaderValueLen = 1024
	// maxHARQueryValueLen bounds one query-string name/value pair.
	maxHARQueryValueLen = 2048

	// HARNote documents the intentionally limited HAR subset. It is included
	// in every HAR result so consumers do not mistake it for a browser export
	// with bodies and secrets.
	HARNote = "HAR 1.2 subset: request/response headers, status, timing and encoded body sizes only. Request/response bodies, cookies and auth are NOT captured; sensitive headers (Cookie, Set-Cookie, Authorization, Proxy-Authorization and token/secret/password/api-key style names) are redacted as (redacted). Full URLs including query strings are retained and may themselves contain sensitive values. Redirect chains are collapsed into the final request URL for a request id. POST bodies are not captured (hasPostData is reported)."
)

// HAR is a bounded HAR 1.2 subset plus PwnTerm metadata about the capture.
type HAR struct {
	Log        HARLog `json:"log"`
	EntryCount int    `json:"entry_count"`
	Limit      int    `json:"limit"`
	Dropped    int    `json:"dropped"`
	Truncated  bool   `json:"truncated"`
	Bytes      int    `json:"bytes"`
	Note       string `json:"note,omitempty"`
}

// HARLog is the standard HAR 1.2 log object.
type HARLog struct {
	Version string     `json:"version"`
	Creator HARCreator `json:"creator"`
	Entries []HAREntry `json:"entries"`
}

// HARCreator identifies the producer of the HAR log.
type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// HAREntry is one request/response pair.
type HAREntry struct {
	StartedDateTime time.Time      `json:"startedDateTime"`
	Time            float64        `json:"time"`
	Request         HARRequest     `json:"request"`
	Response        HARResponse    `json:"response"`
	Cache           map[string]any `json:"cache"`
	Timings         HARTimings     `json:"timings"`
	ServerIPAddress string         `json:"serverIPAddress,omitempty"`
	ResourceType    string         `json:"_resourceType,omitempty"`
	TabID           string         `json:"_tab_id,omitempty"`
	Protocol        string         `json:"_protocol,omitempty"`
	Error           string         `json:"_error,omitempty"`
	Pending         bool           `json:"_pending,omitempty"`
}

// HARRequest is the request half of a HAR entry. Bodies and cookies are not
// captured.
type HARRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []any          `json:"cookies"`
	Headers     []HARNameValue `json:"headers"`
	QueryString []HARNameValue `json:"queryString"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
	HasPostData bool           `json:"_hasPostData,omitempty"`
}

// HARResponse is the response half of a HAR entry. Cookies are not captured.
type HARResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []any          `json:"cookies"`
	Headers     []HARNameValue `json:"headers"`
	Content     HARContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

// HARContent carries content size/mime metadata only (no response body).
type HARContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
}

// HARTimings is the (coarse) timing block. Send/receive are 0 because only the
// total duration is derived from request start and loading finish events.
type HARTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// HARNameValue is a name/value pair used for headers and query strings.
type HARNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// harEntry is the mutable capture state for one network request id.
type harEntry struct {
	requestID network.RequestID
	tabID     string

	started   time.Time
	startMono time.Time
	endMono   time.Time
	done      bool
	failed    bool
	errText   string

	method         string
	url            string
	query          []HARNameValue
	requestHeaders []HARNameValue
	hasPostData    bool
	resourceType   string
	redirects      int

	hasResponse     bool
	status          int64
	statusText      string
	responseHeaders []HARNameValue
	mimeType        string
	protocol        string
	remoteIP        string
	fromDiskCache   bool
	encodedBytes    int64
}

// sensitiveHARHeader reports header names whose values must never be exported:
// cookies, authorization credentials and token/secret/password/api-key style
// headers. This is intentionally broad; a false positive only hides a header
// value.
func sensitiveHARHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "cookie", "set-cookie", "cookie2", "set-cookie2",
		"authorization", "proxy-authorization",
		"x-api-key", "api-key", "apikey", "x-auth-token", "x-csrf-token", "x-xsrf-token":
		return true
	}
	for _, frag := range []string{"cookie", "authorization", "token", "secret", "password", "passwd", "api-key", "apikey", "api_key", "sessionid", "session-id"} {
		if strings.Contains(n, frag) {
			return true
		}
	}
	return false
}

// sanitizeHARHeaders converts network headers into a sorted, bounded,
// redacted name/value list.
func sanitizeHARHeaders(h network.Headers) []HARNameValue {
	out := make([]HARNameValue, 0, len(h))
	if len(h) == 0 {
		return out
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		val := fmt.Sprint(h[name])
		if sensitiveHARHeader(name) {
			val = "(redacted)"
		} else {
			val = clipString(val, maxHARHeaderValueLen)
		}
		out = append(out, HARNameValue{Name: name, Value: val})
	}
	return out
}

// parseHARQuery splits a URL's raw query string into ordered name/value pairs.
// Values are not redacted: URLs are the target identity and are needed to
// analyse the traffic; HARNote states this explicitly.
func parseHARQuery(raw string) []HARNameValue {
	out := make([]HARNameValue, 0)
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return out
	}
	for _, pair := range strings.Split(u.RawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(k)
		if err != nil {
			name = k
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			val = v
		}
		out = append(out, HARNameValue{Name: clipString(name, maxHARQueryValueLen), Value: clipString(val, maxHARQueryValueLen)})
	}
	return out
}

// dropOldestHARLocked evicts the oldest captured request entry. Callers hold
// obsMu.
func (s *Session) dropOldestHARLocked() {
	if len(s.harEntries) == 0 {
		return
	}
	old := s.harEntries[0]
	s.harEntries = s.harEntries[1:]
	if s.harByReq != nil {
		delete(s.harByReq, old.requestID)
	}
	s.harDropped++
}

// harEntryForLocked returns the capture state for requestID, creating a new
// entry (and enforcing the entry bound) when needed. Callers hold obsMu.
func (s *Session) harEntryForLocked(requestID network.RequestID, tabID string) *harEntry {
	if s.harByReq == nil {
		s.harByReq = make(map[network.RequestID]*harEntry)
	}
	if e, ok := s.harByReq[requestID]; ok && e != nil {
		return e
	}
	for len(s.harEntries) >= MaxHAREntries {
		s.dropOldestHARLocked()
	}
	e := &harEntry{requestID: requestID, tabID: tabID}
	s.harEntries = append(s.harEntries, e)
	s.harByReq[requestID] = e
	return e
}

func (s *Session) onRequestWillBeSent(tab *Tab, ev *network.EventRequestWillBeSent) {
	if ev == nil || ev.Request == nil {
		return
	}
	var emitRedirect func()
	defer func() {
		if emitRedirect != nil {
			emitRedirect()
		}
	}()
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}
	e := s.harEntryForLocked(ev.RequestID, tabID)
	e.method = ev.Request.Method
	e.url = ev.Request.URL
	e.query = parseHARQuery(ev.Request.URL)
	e.requestHeaders = sanitizeHARHeaders(ev.Request.Headers)
	e.hasPostData = ev.Request.HasPostData
	if ev.Type != "" {
		e.resourceType = string(ev.Type)
	}
	if e.started.IsZero() {
		if ev.WallTime != nil {
			if t := ev.WallTime.Time(); !t.IsZero() {
				e.started = t.UTC()
			}
		}
		if e.started.IsZero() {
			e.started = time.Now().UTC()
		}
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.startMono = t
		}
	}
	if ev.RedirectResponse != nil {
		e.redirects++
	}
	emitRedirect = s.captureRequestWillBeSentLocked(tab, ev)
}

func (s *Session) onResponseReceived(tab *Tab, ev *network.EventResponseReceived) {
	if ev == nil || ev.Response == nil {
		return
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}
	e := s.harEntryForLocked(ev.RequestID, tabID)
	e.hasResponse = true
	e.status = ev.Response.Status
	e.statusText = ev.Response.StatusText
	e.responseHeaders = sanitizeHARHeaders(ev.Response.Headers)
	e.mimeType = ev.Response.MimeType
	e.protocol = ev.Response.Protocol
	e.remoteIP = ev.Response.RemoteIPAddress
	e.fromDiskCache = ev.Response.FromDiskCache
	if e.url == "" && ev.Response.URL != "" {
		e.url = ev.Response.URL
		e.query = parseHARQuery(e.url)
	}
	if e.method == "" {
		e.method = "GET"
	}
	if e.started.IsZero() {
		if ev.Timestamp != nil {
			if t := ev.Timestamp.Time(); !t.IsZero() {
				e.started = t.UTC()
			}
		}
		if e.started.IsZero() {
			e.started = time.Now().UTC()
		}
	}
	if ev.Timestamp != nil && e.startMono.IsZero() {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.startMono = t
		}
	}
	if ev.Type != "" {
		e.resourceType = string(ev.Type)
	}
	s.captureResponseReceivedLocked(tab, ev)
}

func (s *Session) onLoadingFinished(tab *Tab, ev *network.EventLoadingFinished) {
	if ev == nil {
		return
	}
	var emit func()
	defer func() {
		if emit != nil {
			emit()
		}
	}()
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	emit = s.captureLoadingFinishedLocked(tab, ev)
	e := s.harByReq[ev.RequestID]
	if e == nil {
		return
	}
	e.done = true
	if ev.EncodedDataLength > 0 {
		e.encodedBytes = int64(ev.EncodedDataLength)
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.endMono = t
		}
	}
}

func (s *Session) onLoadingFailed(_ *Tab, ev *network.EventLoadingFailed) {
	if ev == nil {
		return
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	s.dropPendingCaptureLocked(ev.RequestID)
	e := s.harByReq[ev.RequestID]
	if e == nil {
		return
	}
	e.done = true
	e.failed = true
	e.errText = clipString(strings.TrimSpace(ev.ErrorText), 512)
	if ev.Canceled && e.errText == "" {
		e.errText = "canceled"
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.endMono = t
		}
	}
}

// harHTTPVersion maps a CDP protocol string ("h2", "http/1.1") to a HAR-style
// HTTP version, defaulting to HTTP/1.1 when unknown.
func harHTTPVersion(protocol string) string {
	p := strings.ToLower(strings.TrimSpace(protocol))
	switch {
	case strings.HasPrefix(p, "h2"), strings.Contains(p, "http/2"):
		return "HTTP/2.0"
	case strings.HasPrefix(p, "h3"), strings.Contains(p, "http/3"):
		return "HTTP/3.0"
	default:
		return "HTTP/1.1"
	}
}

func nonNilHeaders(h []HARNameValue) []HARNameValue {
	if h == nil {
		return []HARNameValue{}
	}
	return h
}

func nonNilQuery(q []HARNameValue) []HARNameValue {
	if q == nil {
		return []HARNameValue{}
	}
	return q
}

// toHAR converts capture state into an immutable HAR entry snapshot.
func (e *harEntry) toHAR() HAREntry {
	hv := harHTTPVersion(e.protocol)
	started := e.started
	if started.IsZero() {
		started = time.Now().UTC()
	}
	duration := 0.0
	if !e.startMono.IsZero() && !e.endMono.IsZero() {
		if d := e.endMono.Sub(e.startMono); d > 0 {
			duration = float64(d) / float64(time.Millisecond)
		}
	}
	method := e.method
	if method == "" {
		method = "GET"
	}
	req := HARRequest{
		Method:      method,
		URL:         e.url,
		HTTPVersion: hv,
		Cookies:     []any{},
		Headers:     nonNilHeaders(e.requestHeaders),
		QueryString: nonNilQuery(e.query),
		HeadersSize: -1,
		BodySize:    -1,
		HasPostData: e.hasPostData,
	}
	resp := HARResponse{
		Status:      int(e.status),
		StatusText:  e.statusText,
		HTTPVersion: hv,
		Cookies:     []any{},
		Headers:     nonNilHeaders(e.responseHeaders),
		Content:     HARContent{Size: e.encodedBytes, MimeType: e.mimeType},
		RedirectURL: "",
		HeadersSize: -1,
		BodySize:    e.encodedBytes,
	}
	entry := HAREntry{
		StartedDateTime: started,
		Time:            duration,
		Request:         req,
		Response:        resp,
		Cache:           map[string]any{},
		Timings:         HARTimings{Send: 0, Wait: duration, Receive: 0},
		ServerIPAddress: e.remoteIP,
		ResourceType:    e.resourceType,
		TabID:           e.tabID,
		Protocol:        e.protocol,
	}
	if e.failed {
		entry.Error = e.errText
		if entry.Error == "" {
			entry.Error = "request failed"
		}
	}
	if !e.done {
		entry.Pending = true
	}
	return entry
}

// HAR returns a bounded HAR 1.2 subset of the session's captured network
// traffic (all tabs, request start order). Entries are oldest-first; when the
// document would exceed MaxHARBytes, the oldest entries are dropped and counted
// in Dropped/Truncated. Sensitive headers are redacted and bodies are never
// captured. It returns an error when observation setup failed at launch.
func (s *Session) HAR() (HAR, error) {
	if s == nil || s.closed.Load() {
		return HAR{}, ErrSessionClosed
	}
	if err := s.observationSetupError(); err != nil {
		return HAR{}, err
	}
	s.obsMu.Lock()
	entries := make([]HAREntry, 0, len(s.harEntries))
	for _, e := range s.harEntries {
		if e != nil {
			entries = append(entries, e.toHAR())
		}
	}
	dropped := s.harDropped
	s.obsMu.Unlock()

	har := HAR{
		Log: HARLog{
			Version: "1.2",
			Creator: HARCreator{Name: "PwnTerm", Version: "browser"},
			Entries: entries,
		},
		Limit:   MaxHAREntries,
		Dropped: dropped,
		Note:    HARNote,
	}
	for {
		har.EntryCount = len(har.Log.Entries)
		har.Truncated = har.Dropped > 0
		raw, err := json.Marshal(har)
		if err != nil {
			return HAR{}, err
		}
		if len(raw) <= MaxHARBytes {
			har.Bytes = len(raw)
			raw, err = json.Marshal(har)
			if err != nil {
				return HAR{}, err
			}
			if len(raw) <= MaxHARBytes {
				har.Bytes = len(raw)
				return har, nil
			}
		}
		if len(har.Log.Entries) == 0 {
			har.Bytes = len(raw)
			return har, nil
		}
		// Drop the oldest entry and retry.
		har.Log.Entries = har.Log.Entries[1:]
		har.Dropped++
	}
}

// ClearHAR empties the captured network entries and returns how many were
// dropped.
func (s *Session) ClearHAR() int {
	if s == nil {
		return 0
	}
	s.obsMu.Lock()
	n := len(s.harEntries)
	s.harEntries = nil
	s.harByReq = nil
	s.harDropped = 0
	s.obsMu.Unlock()
	return n
}
