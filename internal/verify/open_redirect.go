package verify

import (
	"bytes"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// --- open-redirect ---------------------------------------------------------
//
// The open-redirect oracle promotes a candidate when the attack probe's
// response carries the caller-supplied marker inside a navigation sink
// (Location/Refresh header, HTML meta refresh, HTML/JS/JSON URL value or a
// navigation keyword context), the benign control probe does not, the two
// responses differ, and a random negative-control path neither reflects the
// marker nor hits a sink. The marker is never dialed: only the target host (and
// its random negative-control path) is ever requested. The marker is NOT
// required to be cross-origin: same-host, relative, protocol-relative,
// javascript: and data: navigation targets are all valid because the oracle's
// claim is that the application itself emits an attacker-influenced navigation
// target, not that the target host differs.

const (
	// maxOpenRedirectMarkerLen bounds the marker string recorded in the receipt.
	// This is a practical receipt-size/line-safety bound, not a host or scheme
	// restriction: relative, protocol-relative, javascript:/data: and same-host
	// markers are all accepted.
	maxOpenRedirectMarkerLen = 8192
	// openRedirectContextWindow is how many characters before/after an occurrence
	// of the marker are inspected for navigation semantics.
	openRedirectContextWindow = 500
)

var (
	// Strong navigation semantics anywhere near the marker. Generic "url"/"uri"
	// words are deliberately NOT in this list: they only count when the marker
	// sits in a URL field's value position (see openRedirectValueFieldBefore).
	openRedirectKeywordRE = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:refresh|redirect|location|next|return|callback|continue|target|href|link|dest|destination|forward|goto|window\.open|window\.location|top\.location|location\.href|location\.assign|location\.replace|action|formaction)`)

	// Quoted navigation keys near a URL field value (e.g. "refresh_info": {"url": ...}).
	openRedirectNavKeyRE = regexp.MustCompile(`(?i)["'](?:refresh[a-z0-9_]*|redirect[a-z0-9_]*|location[a-z0-9_]*|next[a-z0-9_]*|return[a-z0-9_]*|callback[a-z0-9_]*|continue[a-z0-9_]*|target[a-z0-9_]*|href|src|link|dest[a-z0-9_]*|destination|forward|goto)["']\s*:`)

	// Contexts that read as an error/rejection message rather than a sink. A bare
	// marker in such a message must not count as a navigation sink; structured
	// sink cues (meta refresh, HTML attributes, JS navigation, navigation-named
	// keys) still count.
	openRedirectErrorRE = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:invalid|error|errors|disallowed|forbidden|denied|rejected|reject|blocked|unsupported|illegal|refused|failed|failure|cannot|can't|not allowed|not valid|unsafe|must be)`)

	// HTML meta refresh tags.
	openRedirectMetaRE = regexp.MustCompile(`(?is)<meta\b[^>]*>`)

	// JS navigation assignments/calls immediately before the marker.
	openRedirectJSNavRE = regexp.MustCompile(`(?i)(?:(?:window|document|top|self|parent|opener)\.)?location(?:\.href)?\s*=\s*["'` + "`" + `]?\s*$|(?:(?:window|document|top|self|parent|opener)\.)?location\.(?:assign|replace)\(\s*["'` + "`" + `]?\s*$|window\.open\(\s*["'` + "`" + `]?\s*$`)

	// HTML navigation attribute immediately before the marker.
	openRedirectHTMLAttrRE = regexp.MustCompile(`(?i)(?:^|[\s;,(])(?:href|src|action|formaction|data-href|data-url|data-redirect|xlink:href|ping|poster|background)\s*=\s*["']?\s*$`)

	// Marker in a quoted JSON/JS key's value position: "key": "marker" or 'key': 'marker'.
	openRedirectQuotedValueRE = regexp.MustCompile(`(?i)["']([a-z0-9_\-]+)["']\s*:\s*["'` + "`" + `]?\s*$`)
	// Marker in an unquoted object key's value position: {key: "marker"} or ,key: "marker".
	openRedirectUnquotedValueRE = regexp.MustCompile(`(?i)(?:^|[{,])\s*([a-z_][a-z0-9_\-]*)\s*:\s*["'` + "`" + `]?\s*$`)
	// Marker in an HTML/form attribute value position: href="marker", url=marker.
	openRedirectAttrValueRE = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_\-])([a-z_:][a-z0-9_:\-]*)\s*=\s*["']?\s*$`)
)

// openRedirectFieldKeys maps a compact (lowercase, no dashes/underscores) URL
// field name to whether it carries explicit navigation semantics. "url"/"uri"
// are URL fields but only count when navigation context is also present.
var openRedirectFieldKeys = map[string]bool{
	"url": false, "uri": false,
	"href": true, "src": true, "action": true, "formaction": true,
	"location": true, "redirect": true, "redirecturl": true, "redirecturi": true,
	"next": true, "nexturl": true, "return": true, "returnurl": true,
	"callback": true, "callbackurl": true, "continue": true, "continueurl": true,
	"target": true, "targeturl": true, "link": true, "linkurl": true,
	"dest": true, "destination": true, "desturl": true, "forward": true, "goto": true,
	"redirectto": true, "refresh": true, "refreshurl": true,
	"dataurl": true, "dataredirect": true, "datahref": true,
}

func compactOpenRedirectKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.NewReplacer("-", "", "_", "", ":", "").Replace(key)
	return key
}

// OpenRedirectProbeRole resolves the single role used for all three probes.
// Roles are optional and lenient: roles.attacker (matching the differential
// oracles) or baseline_role may name the identity; other role fields are
// accepted and used as a fallback rather than rejected. "unauth" is the
// implicit default.
func OpenRedirectProbeRole(in Input) string {
	for _, candidate := range []string{in.Roles.Attacker, in.BaselineRole, in.Roles.Admin, in.Roles.Owner} {
		if strings.TrimSpace(candidate) != "" {
			return normalizeRole(candidate)
		}
	}
	for _, candidate := range in.Roles.Restricted {
		if strings.TrimSpace(candidate) != "" {
			return normalizeRole(candidate)
		}
	}
	return RoleUnauth
}

// openRedirectMarkerProblem returns a human-readable reason when the marker is
// not a usable URL-like string. It is deliberately permissive: any non-empty,
// bounded, single-line string that url.Parse accepts is URL-like, including
// absolute http(s)/javascript/data URLs, protocol-relative //host/path, a
// leading-slash relative path, a bare relative path, or a same-host URL.
func openRedirectMarkerProblem(raw string) string {
	marker := strings.TrimSpace(raw)
	if marker == "" {
		return "marker is required for open-redirect: pass the attacker-controlled navigation target to look for (absolute URL, protocol-relative //host/path, /relative/path, javascript:/data: or any parseable URL string)"
	}
	if len(marker) > maxOpenRedirectMarkerLen {
		return fmt.Sprintf("marker exceeds the %d character limit", maxOpenRedirectMarkerLen)
	}
	for _, r := range marker {
		if r < 0x20 || r == 0x7f {
			return "marker must be a single-line URL-like string without control characters"
		}
	}
	if _, err := url.Parse(marker); err != nil {
		return fmt.Sprintf("marker is not a parseable URL-like string: %v", err)
	}
	return ""
}

// deriveOpenRedirectControlURL derives the benign control URL by stripping the
// query and fragment from the attack URL while keeping scheme/host/path.
func deriveOpenRedirectControlURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("derive control_url from url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("derive control_url from url: url must be an absolute http(s) URL")
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

func validateOpenRedirectInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for open-redirect: report the candidate finding first, then run the oracle against it")
	}
	if problem := openRedirectMarkerProblem(in.Marker); problem != "" {
		return fmt.Errorf("%s", problem)
	}
	if in.ControlURL == "" {
		derived, derr := deriveOpenRedirectControlURL(in.URL)
		if derr != nil {
			return derr
		}
		if derived == strings.TrimSpace(in.URL) {
			return fmt.Errorf("control_url is optional when url carries a query or fragment to derive a benign control from; %s has neither, so pass control_url explicitly (same scheme/host/path as url, ideally a benign non-marker variant)", platform.RedactURL(in.URL))
		}
		in.ControlURL = derived
	}
	if err := validateSameEndpointURL(in.URL, in.ControlURL, "control_url"); err != nil {
		return err
	}
	return nil
}

func buildOpenRedirectPlan(in Input, ncURL, nonce string) ([]ProbeSpec, *NegativeControl) {
	role := OpenRedirectProbeRole(in)
	controlURL := in.ControlURL
	specs := []ProbeSpec{
		{
			ID: "attack", Purpose: PurposePositive, Role: role,
			Method: in.Method, URL: in.URL, Body: in.Body, ContentType: in.ContentType,
		},
		{
			ID: "control", Purpose: PurposeBaseline, Role: role,
			Method: in.Method, URL: controlURL, Body: in.Body, ContentType: in.ContentType,
		},
		{
			ID: "redirect_nc", Purpose: PurposeNegativeControl, Role: role,
			Method: in.Method, URL: ncURL, Body: in.Body, ContentType: in.ContentType,
		},
	}
	nc := &NegativeControl{
		RequestID: "redirect_nc",
		Nonce:     nonce,
		URL:       platform.RedactURL(ncURL),
		Role:      role,
	}
	return specs, nc
}

// normalizeOpenRedirectBody turns an HTML/JSON-embedded body into a form where
// the raw marker can be found even when the server escaped "/" as "\/" (common
// for JSON embedded in HTML) or HTML-escaped "&" as "&amp;".
func normalizeOpenRedirectBody(body []byte) string {
	s := string(body)
	s = strings.ReplaceAll(s, `\/`, "/")
	s = html.UnescapeString(s)
	return s
}

func openRedirectMarkerInBody(body []byte, marker string) bool {
	if marker == "" || len(body) == 0 {
		return false
	}
	return strings.Contains(normalizeOpenRedirectBody(body), marker)
}

func openRedirectMarkerInHeaders(location, refresh, marker string) bool {
	if marker == "" {
		return false
	}
	return strings.Contains(location, marker) || strings.Contains(refresh, marker)
}

func openRedirectTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func openRedirectHead(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// openRedirectValueFieldBefore reports whether the text immediately before the
// marker puts it in a URL field's value position, and whether that field name is
// an explicit navigation field (strong) or a generic url/uri field (weak).
func openRedirectValueFieldBefore(before string) (key string, strong bool) {
	tail := openRedirectTail(before, 160)
	var candidate string
	switch {
	case openRedirectQuotedValueRE.MatchString(tail):
		candidate = openRedirectQuotedValueRE.FindStringSubmatch(tail)[1]
	case openRedirectUnquotedValueRE.MatchString(tail):
		candidate = openRedirectUnquotedValueRE.FindStringSubmatch(tail)[1]
	case openRedirectAttrValueRE.MatchString(tail):
		candidate = openRedirectAttrValueRE.FindStringSubmatch(tail)[1]
	default:
		return "", false
	}
	compact := compactOpenRedirectKey(candidate)
	if _, ok := openRedirectFieldKeys[compact]; !ok {
		return "", false
	}
	return candidate, openRedirectFieldKeys[compact]
}

// detectOpenRedirectNavigationSink scans a normalized body for an occurrence of
// marker that sits in navigation semantics. It returns a short kind label when
// a sink is found. The window is generous (500 chars on either side) so real
// sinks such as {"refresh_info":{"url":"<marker>","title":"刷新页面" are caught;
// a bare marker with no navigation/URL-field context is NOT a sink.
func detectOpenRedirectNavigationSink(body, marker string) (string, bool) {
	if marker == "" || !strings.Contains(body, marker) {
		return "", false
	}
	// meta refresh: any <meta ...> tag that mentions refresh and carries the marker.
	for _, tag := range openRedirectMetaRE.FindAllString(body, -1) {
		if strings.Contains(strings.ToLower(tag), "refresh") && strings.Contains(tag, marker) {
			return "meta refresh content", true
		}
	}
	searchFrom := 0
	for {
		rel := strings.Index(body[searchFrom:], marker)
		if rel < 0 {
			break
		}
		idx := searchFrom + rel
		afterStart := idx + len(marker)
		before := body[:idx]
		after := body[afterStart:]
		beforeWindow := openRedirectTail(before, openRedirectContextWindow)
		afterWindow := openRedirectHead(after, openRedirectContextWindow)
		errorCtx := openRedirectErrorRE.MatchString(beforeWindow) || openRedirectErrorRE.MatchString(openRedirectHead(after, 200))
		strongKeyword := openRedirectKeywordRE.MatchString(beforeWindow) || openRedirectKeywordRE.MatchString(afterWindow)
		navKeyNear := openRedirectNavKeyRE.MatchString(openRedirectTail(before, 300))

		// Structural cues count regardless of nearby error wording.
		if openRedirectJSNavRE.MatchString(openRedirectTail(before, 80)) {
			return "JS navigation context", true
		}
		if openRedirectHTMLAttrRE.MatchString(openRedirectTail(before, 80)) {
			return "HTML navigation attribute", true
		}
		if key, strong := openRedirectValueFieldBefore(before); key != "" {
			if strong {
				return "navigation URL field " + key, true
			}
			// Generic url/uri value: counts when coupled with navigation
			// semantics (e.g. the itsms refresh_info.url object). A bare URL
			// field inside an error message is not enough.
			if strongKeyword || navKeyNear {
				if errorCtx && !navKeyNear {
					searchFrom = afterStart
					continue
				}
				return "URL field " + key, true
			}
			if !errorCtx {
				return "URL field " + key, true
			}
			searchFrom = afterStart
			continue
		}
		if strongKeyword && (navKeyNear || !errorCtx) {
			return "navigation keyword context", true
		}
		searchFrom = afterStart
	}
	return "", false
}

func openRedirectSink(o *probeOutcome, marker string) (bool, string) {
	if o == nil {
		return false, "probe missing"
	}
	if o.res.Error != "" {
		return false, "request error: " + truncateForDetail(o.res.Error, 160)
	}
	status := o.res.StatusCode
	if marker == "" {
		return false, "marker empty"
	}
	if o.res.Location != "" && strings.Contains(o.res.Location, marker) {
		return true, fmt.Sprintf("Location response header reflects marker (%s)", statusDetail(status))
	}
	if o.res.Refresh != "" && strings.Contains(o.res.Refresh, marker) {
		return true, fmt.Sprintf("Refresh response header reflects marker (%s)", statusDetail(status))
	}
	if kind, ok := detectOpenRedirectNavigationSink(normalizeOpenRedirectBody(o.res.Body), marker); ok {
		return true, fmt.Sprintf("%s reflects marker in response body (%s)", kind, statusDetail(status))
	}
	return false, fmt.Sprintf("no navigation sink reflects marker (%s; body/header may echo it without navigation semantics)", statusDetail(status))
}

func openRedirectResponseContains(o *probeOutcome, marker string) (inBody, inHeaders bool) {
	if o == nil || o.res.Error != "" {
		return false, false
	}
	return openRedirectMarkerInBody(o.res.Body, marker), openRedirectMarkerInHeaders(o.res.Location, o.res.Refresh, marker)
}

func openRedirectAttackContains(o *probeOutcome, marker string) (bool, string) {
	if o == nil {
		return false, "attack probe missing"
	}
	if o.res.Error != "" {
		return false, "attack request error: " + truncateForDetail(o.res.Error, 160)
	}
	inBody, inHeaders := openRedirectResponseContains(o, marker)
	switch {
	case inBody:
		return true, fmt.Sprintf("attack response body contains marker (%s)", statusDetail(o.res.StatusCode))
	case inHeaders:
		return true, fmt.Sprintf("attack response Location/Refresh header contains marker (%s)", statusDetail(o.res.StatusCode))
	default:
		return false, fmt.Sprintf("attack response does not contain marker (%s)", statusDetail(o.res.StatusCode))
	}
}

func openRedirectControlClean(o *probeOutcome, marker string) (bool, string) {
	if o == nil {
		return false, "control probe missing"
	}
	if o.res.Error != "" {
		return false, "control request error: " + truncateForDetail(o.res.Error, 160)
	}
	inBody, inHeaders := openRedirectResponseContains(o, marker)
	if inBody || inHeaders {
		where := "body"
		if inHeaders {
			where = "Location/Refresh header"
		}
		return false, fmt.Sprintf("control response also contains marker in %s (%s)", where, statusDetail(o.res.StatusCode))
	}
	if hit, detail := openRedirectSink(o, marker); hit {
		return false, "control response also hits a navigation sink: " + detail
	}
	return true, fmt.Sprintf("control response does not contain marker and has no marker navigation sink (%s)", statusDetail(o.res.StatusCode))
}

func openRedirectResponsesDiffer(attack, control *probeOutcome, marker string) (bool, string) {
	if attack == nil || control == nil {
		return false, "attack and control probes are both required for the response differential"
	}
	if attack.res.Error != "" {
		return false, "attack request error: " + truncateForDetail(attack.res.Error, 160)
	}
	if control.res.Error != "" {
		return false, "control request error: " + truncateForDetail(control.res.Error, 160)
	}
	statusDiff := attack.res.StatusCode != control.res.StatusCode
	headerDiff := attack.res.Location != control.res.Location || attack.res.Refresh != control.res.Refresh
	bodyDiff := !bytes.Equal(attack.res.Body, control.res.Body)
	pass := statusDiff || headerDiff || bodyDiff
	detail := fmt.Sprintf("attack=%s control=%s; statusDiffers=%t sinkHeadersDiffer=%t bodyDiffers=%t (attack body sha256=%s, control body sha256=%s)",
		statusDetail(attack.res.StatusCode), statusDetail(control.res.StatusCode), statusDiff, headerDiff, bodyDiff,
		shortBodyDigest(attack.res.Body), shortBodyDigest(control.res.Body))
	if !pass {
		detail += " (attack and control responses are identical)"
	}
	return pass, detail
}

func shortBodyDigest(body []byte) string {
	if len(body) == 0 {
		return "empty"
	}
	sum := rawBodySHA256(body)
	if len(sum) > 16 {
		sum = sum[:16]
	}
	return sum
}

func openRedirectNegativeControl(nc *probeOutcome, marker string) (bool, string) {
	if nc == nil {
		return false, "negative control probe missing"
	}
	if nc.res.Error != "" {
		return false, "negative control request error: " + truncateForDetail(nc.res.Error, 160)
	}
	inBody, inHeaders := openRedirectResponseContains(nc, marker)
	if inBody || inHeaders {
		where := "body"
		if inHeaders {
			where = "Location/Refresh header"
		}
		return false, fmt.Sprintf("negative control response contains marker in %s (%s)", where, statusDetail(nc.res.StatusCode))
	}
	if hit, detail := openRedirectSink(nc, marker); hit {
		return false, "negative control hits a navigation sink: " + detail
	}
	return true, fmt.Sprintf("negative control does not contain marker and does not hit a navigation sink (%s)", statusDetail(nc.res.StatusCode))
}

func evaluateOpenRedirect(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	attack, control, nc := out["attack"], out["control"], out["redirect_nc"]
	marker := strings.TrimSpace(in.Marker)
	var as []Assertion

	markerPass := openRedirectMarkerProblem(marker) == ""
	markerDetail := fmt.Sprintf("marker is a URL-like string (%d chars; scheme/host-agnostic: absolute, protocol-relative, relative, javascript:/data: or same-host targets are accepted)", len(marker))
	if !markerPass {
		markerDetail = openRedirectMarkerProblem(marker)
	}
	addAssertion(&as, "marker_url_like", markerPass, markerDetail)

	attackContains, attackDetail := openRedirectAttackContains(attack, marker)
	addAssertion(&as, "attack_contains_marker", attackContains, attackDetail)

	sinkHit, sinkDetail := openRedirectSink(attack, marker)
	addAssertion(&as, "navigation_sink_reflects_marker", sinkHit, sinkDetail)

	controlClean, controlDetail := openRedirectControlClean(control, marker)
	addAssertion(&as, "control_does_not_contain_marker", controlClean, controlDetail)

	differs, diffDetail := openRedirectResponsesDiffer(attack, control, marker)
	addAssertion(&as, "attack_control_response_differs", differs, diffDetail)

	ncClean, ncDetail := openRedirectNegativeControl(nc, marker)
	addAssertion(&as, "negative_control", ncClean, ncDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}
