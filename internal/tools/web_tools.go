package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// maxWebFetchBytes caps how much of a response WebFetch reads into memory so a
// large or malicious body cannot exhaust the process.
const maxWebFetchBytes = 5 * 1024 * 1024

// maxWebFetchRedirects bounds redirect chains so a redirect loop cannot hang
// the tool and every hop stays screened by the SSRF policy.
const maxWebFetchRedirects = 5

// WebFetchTool fetches content from URLs.
type WebFetchTool struct {
	*BaseTool
	client *http.Client
}

// NewWebFetchTool creates a new web fetch tool.
func NewWebFetchTool() *WebFetchTool {
	return &WebFetchTool{
		BaseTool: &BaseTool{
			name:              constants.ToolWebFetch,
			description:       constants.DescWebFetch,
			inputSchema:       convertSchema(constants.GetWebFetchToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
	}
}

type webFetchTargetKey struct{}

// Call fetches content from URLs.
func (t *WebFetchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		URL          string   `json:"url"`
		URLs         []string `json:"urls"`
		ProxyProfile string   `json:"proxy_profile,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	urls := append([]string(nil), input.URLs...)
	if u := strings.TrimSpace(input.URL); u != "" {
		urls = append(urls, u)
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("failed to parse input: url or urls is required")
	}
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, constants.ToolWebFetch, input.ProxyProfile, ProxyRunScopeFrom(ctx).TaskID, false)
	if proxyErr != nil {
		return nil, proxyErr
	}

	var results []string
	client := t.client
	if client == nil {
		client = newWebFetchClient(30 * time.Second)
	}
	var idleCleanup func()
	if haveProxyRoute {
		// Route every hop through the unified ProfileRouter egress path and
		// disable the environment-proxy fallback so a host HTTP(S)_PROXY can
		// never hijack WebFetch away from the scope-enforcing gateway. Never
		// mutate a shared/injected client or its transport: clone the transport
		// and build a per-call client, then close idle connections at the end.
		resolver := currentProxyRouteResolver()
		base := client
		var tr *http.Transport
		redirect := base.CheckRedirect
		if bt, ok := base.Transport.(*http.Transport); ok && bt != nil {
			tr = bt.Clone()
		} else {
			fresh := newWebFetchClient(30 * time.Second)
			tr = fresh.Transport.(*http.Transport)
			redirect = fresh.CheckRedirect
		}
		tr.Proxy = nil
		tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			targetForScope, _ := dialCtx.Value(webFetchTargetKey{}).(string)
			if targetForScope == "" {
				targetForScope = "https://" + addr
			}
			return resolver.DialProxyRoute(dialCtx, proxyRoute, targetForScope, addr)
		}
		client = &http.Client{Transport: tr, CheckRedirect: redirect, Jar: base.Jar, Timeout: base.Timeout}
		idleCleanup = tr.CloseIdleConnections
	} else if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
		// Per-call client created above: release idle keep-alive connections.
		idleCleanup = tr.CloseIdleConnections
	}
	if idleCleanup != nil {
		defer idleCleanup()
	}

	for _, rawURL := range urls {
		parsedURL, err := url.Parse(rawURL)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: invalid URL %s: %v", rawURL, err))
			continue
		}
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			results = append(results, fmt.Sprintf("Error: unsupported URL scheme for %s", rawURL))
			continue
		}

		reqCtx := context.WithValue(ctx, webFetchTargetKey{}, parsedURL.String())
		if serr := webFetchScopeError(reqCtx, parsedURL.String()); serr != nil {
			results = append(results, fmt.Sprintf("Error: %s", serr.Error()))
			continue
		}
		req, err := http.NewRequestWithContext(reqCtx, "GET", parsedURL.String(), nil)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to create request for %s: %v", rawURL, err))
			continue
		}

		req.Header.Set("User-Agent", utils.GetWebFetchUserAgent())
		resp, err := client.Do(req)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to fetch %s: %v", rawURL, err))
			continue
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxWebFetchBytes+1))
		closeErr := resp.Body.Close()
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to read response from %s: %v", rawURL, err))
			continue
		}
		if closeErr != nil {
			results = append(results, fmt.Sprintf("Error: failed to close response from %s: %v", rawURL, closeErr))
			continue
		}

		truncated := false
		if len(body) > maxWebFetchBytes {
			body = body[:maxWebFetchBytes]
			truncated = true
		}

		// Convert HTML to markdown-like format
		content := string(body)
		if strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			content = htmlToMarkdown(content)
		}
		if truncated {
			content += fmt.Sprintf("\n\n[... response truncated at %d bytes]", maxWebFetchBytes)
		}

		results = append(results, fmt.Sprintf("=== %s (HTTP %d) ===\n%s", rawURL, resp.StatusCode, content))
	}

	return &types.ToolResult{
		Output:    strings.Join(results, "\n\n"),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// newWebFetchClient builds an HTTP client hardened against SSRF: every TCP
// connection (including redirect hops) resolves the host and refuses to connect
// to loopback, link-local (incl. the 169.254.169.254 cloud metadata endpoint),
// unspecified, or multicast addresses. Set PWNTERM_WEBFETCH_ALLOW_LOCAL=1
// to permit them for local/internal testing.
func newWebFetchClient(timeout time.Duration) *http.Client {
	allowLocal := utils.IsEnvTruthy(os.Getenv("PWNTERM_WEBFETCH_ALLOW_LOCAL"))
	baseDialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			hookMu.RLock()
			hasPinned := egressPinnedHook
			hookMu.RUnlock()
			if hasPinned != nil && hasPinned() {
				return nil, nil
			}
			return http.ProxyFromEnvironment(req)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			targetForScope, _ := ctx.Value(webFetchTargetKey{}).(string)
			if targetForScope == "" {
				targetForScope = "https://" + addr
			}
			if conn, used, pErr := dialScopedIfActive(ctx, targetForScope, addr); used {
				return conn, pErr
			}
			if conn, used, pErr := dialPinnedEgressIfActive(ctx, targetForScope, addr); used {
				return conn, pErr
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			for _, ip := range ips {
				if !allowLocal && isBlockedFetchIP(ip.IP) {
					return nil, fmt.Errorf("blocked request to non-routable address %s (set PWNTERM_WEBFETCH_ALLOW_LOCAL=1 to allow)", ip.IP)
				}
			}
			// Dial the validated IP directly so a rebinding DNS answer cannot
			// swap in a blocked address between resolution and connection.
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxWebFetchRedirects {
				return fmt.Errorf("stopped after %d redirects", maxWebFetchRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("blocked redirect to unsupported scheme %q", req.URL.Scheme)
			}
			if serr := webFetchScopeError(req.Context(), req.URL.String()); serr != nil {
				return serr
			}
			*req = *req.WithContext(context.WithValue(req.Context(), webFetchTargetKey{}, req.URL.String()))
			return nil
		},
	}
}

// isBlockedFetchIP reports whether an address must never be reached by WebFetch.
func isBlockedFetchIP(ip net.IP) bool {
	return platform.IsCloudMetadataIP(ip) ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// HTML-to-markdown patterns are compiled once at package load rather than on
// every WebFetch conversion.
var (
	reHTMLScript = regexp.MustCompile(`<script[^>]*>.*?</script>`)
	reHTMLStyle  = regexp.MustCompile(`<style[^>]*>.*?</style>`)
	reHTMLH1     = regexp.MustCompile(`<h1[^>]*>(.*?)</h1>`)
	reHTMLH2     = regexp.MustCompile(`<h2[^>]*>(.*?)</h2>`)
	reHTMLH3     = regexp.MustCompile(`<h3[^>]*>(.*?)</h3>`)
	reHTMLLink   = regexp.MustCompile(`<a[^>]*href="([^"]*)"[^>]*>(.*?)</a>`)
	reHTMLPara   = regexp.MustCompile(`</?p[^>]*>`)
	reHTMLDiv    = regexp.MustCompile(`</?div[^>]*>`)
	reHTMLTag    = regexp.MustCompile(`<[^>]+>`)
	reHTMLBlanks = regexp.MustCompile(`\n{3,}`)
)

// htmlToMarkdown converts basic HTML to markdown-like format
func htmlToMarkdown(html string) string {
	// Remove scripts and styles
	html = reHTMLScript.ReplaceAllString(html, "")
	html = reHTMLStyle.ReplaceAllString(html, "")

	// Convert headers
	html = reHTMLH1.ReplaceAllString(html, "# $1\n")
	html = reHTMLH2.ReplaceAllString(html, "## $1\n")
	html = reHTMLH3.ReplaceAllString(html, "### $1\n")

	// Convert links
	html = reHTMLLink.ReplaceAllString(html, "[$2]($1)")

	// Convert paragraphs and divs
	html = reHTMLPara.ReplaceAllString(html, "\n")
	html = reHTMLDiv.ReplaceAllString(html, "\n")

	// Remove remaining HTML tags
	html = reHTMLTag.ReplaceAllString(html, "")

	// Clean up whitespace
	html = reHTMLBlanks.ReplaceAllString(html, "\n\n")
	html = strings.TrimSpace(html)

	return html
}
