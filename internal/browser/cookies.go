package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
)

// Cookie input and output bounds. Cookie values are sensitive: they are
// returned by Cookies but never included in validation or Chrome error text.
const (
	MaxCookieNameLen   = 256
	MaxCookieValueLen  = 4096
	MaxCookieDomainLen = 253
	MaxCookiePathLen   = 1024
	MaxCookieURLLen    = 2048
	// MaxCookiesReturned caps one Cookies() summary so a hostile target that
	// plants thousands of cookies cannot inflate a tool result without bound.
	MaxCookiesReturned = 512
)

// Cookie is the JSON-friendly summary of one browser cookie, including
// HttpOnly cookies that document.cookie cannot see. Values are sensitive and
// should be handled like credentials.
type Cookie struct {
	Name           string   `json:"name"`
	Value          string   `json:"value"`
	Domain         string   `json:"domain"`
	Path           string   `json:"path"`
	HTTPOnly       bool     `json:"httpOnly"`
	Secure         bool     `json:"secure"`
	SameSite       string   `json:"sameSite,omitempty"`
	Expires        *float64 `json:"expires,omitempty"`
	ValueTruncated bool     `json:"valueTruncated,omitempty"`
}

// CookieSummary is the bounded result of Session.Cookies. Total is the number
// of cookies Chrome reported before MaxCookiesReturned was applied; Truncated
// reports whether Cookies was cut short.
type CookieSummary struct {
	Cookies   []Cookie `json:"cookies"`
	Total     int      `json:"total"`
	Truncated bool     `json:"truncated,omitempty"`
}

// CookieParams describes one cookie to create or overwrite with Session.SetCookie.
// Either URL or Domain is required; Path and SameSite are optional. SameSite is
// normalised to Strict, Lax or None, and None requires Secure.
type CookieParams struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	URL      string
	HTTPOnly bool
	Secure   bool
	SameSite string
}

// Validate checks a CookieParams request before any CDP call. Error messages
// never include Value. It is also called by Session.SetCookie.
func (p CookieParams) Validate() error {
	if err := validateCookieName(p.Name); err != nil {
		return err
	}
	if err := validateCookieValue(p.Value); err != nil {
		return err
	}
	u := strings.TrimSpace(p.URL)
	domain := strings.TrimSpace(p.Domain)
	path := strings.TrimSpace(p.Path)
	if u == "" && domain == "" {
		return fmt.Errorf("cookie_set requires url or domain")
	}
	if u != "" {
		if err := validateCookieURL(u); err != nil {
			return err
		}
	}
	if domain != "" {
		if err := validateCookieDomain(domain); err != nil {
			return err
		}
	}
	if path != "" {
		if err := validateCookiePath(path); err != nil {
			return err
		}
	}
	if ss := strings.TrimSpace(p.SameSite); ss != "" {
		canonical, ok := canonicalSameSite(ss)
		if !ok {
			return fmt.Errorf("same_site must be Strict, Lax or None")
		}
		if canonical == "None" && !p.Secure {
			return fmt.Errorf("same_site=None requires secure=true")
		}
	}
	return nil
}

// CookieDeleteParams selects cookies to delete by name plus either a URL or a
// domain/path pair, matching the CDP Network.deleteCookies semantics.
type CookieDeleteParams struct {
	Name   string
	URL    string
	Domain string
	Path   string
}

// Validate checks a CookieDeleteParams request before any CDP call.
func (d CookieDeleteParams) Validate() error {
	if err := validateCookieName(d.Name); err != nil {
		return err
	}
	u := strings.TrimSpace(d.URL)
	domain := strings.TrimSpace(d.Domain)
	if u == "" && domain == "" {
		return fmt.Errorf("cookie_delete requires url or domain")
	}
	if u != "" {
		if err := validateCookieURL(u); err != nil {
			return err
		}
	}
	if domain != "" {
		if err := validateCookieDomain(domain); err != nil {
			return err
		}
	}
	if path := strings.TrimSpace(d.Path); path != "" {
		if err := validateCookiePath(path); err != nil {
			return err
		}
	}
	return nil
}

func canonicalSameSite(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "strict":
		return "Strict", true
	case "lax":
		return "Lax", true
	case "none":
		return "None", true
	default:
		return "", false
	}
}

func validateCookieName(name string) error {
	if name == "" {
		return fmt.Errorf("cookie name is required")
	}
	if len(name) > MaxCookieNameLen {
		return fmt.Errorf("cookie name is too long (max %d bytes)", MaxCookieNameLen)
	}
	const separators = "()<>@,;:\\\"/[]?={}"
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(separators, c) >= 0 {
			return fmt.Errorf("cookie name contains invalid characters")
		}
	}
	return nil
}

func validateCookieValue(value string) error {
	if len(value) > MaxCookieValueLen {
		return fmt.Errorf("cookie value is too long (max %d bytes)", MaxCookieValueLen)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c == 0x7f || c == ';' {
			return fmt.Errorf("cookie value contains invalid characters")
		}
	}
	return nil
}

func validateCookieURL(raw string) error {
	if len(raw) > MaxCookieURLLen {
		return fmt.Errorf("cookie url is too long (max %d bytes)", MaxCookieURLLen)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("cookie url must be an absolute http or https URL")
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("cookie url must use http or https")
	}
	return nil
}

func validateCookieDomain(domain string) error {
	if len(domain) > MaxCookieDomainLen {
		return fmt.Errorf("cookie domain is too long (max %d bytes)", MaxCookieDomainLen)
	}
	d := strings.TrimPrefix(domain, ".")
	if d == "" {
		return fmt.Errorf("cookie domain is invalid")
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("/:;,@[]", c) >= 0 {
			return fmt.Errorf("cookie domain contains invalid characters")
		}
	}
	return nil
}

func validateCookiePath(path string) error {
	if len(path) > MaxCookiePathLen {
		return fmt.Errorf("cookie path is too long (max %d bytes)", MaxCookiePathLen)
	}
	if path == "" {
		return nil
	}
	if path[0] != '/' {
		return fmt.Errorf("cookie path must start with /")
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c < 0x20 || c == 0x7f || c == ';' {
			return fmt.Errorf("cookie path contains invalid characters")
		}
	}
	return nil
}

// SetCookie creates or overwrites one cookie in the session's browser context
// via CDP Network.setCookie. HttpOnly and Secure cookies can be set; TLS
// certificate state still has to be valid for the target URL. The cookie value
// is never echoed in an error.
func (s *Session) SetCookie(p CookieParams) error {
	if err := p.Validate(); err != nil {
		return err
	}
	params := map[string]any{
		"name":     p.Name,
		"value":    p.Value,
		"httpOnly": p.HTTPOnly,
		"secure":   p.Secure,
	}
	if u := strings.TrimSpace(p.URL); u != "" {
		params["url"] = u
	}
	if domain := strings.TrimSpace(p.Domain); domain != "" {
		params["domain"] = domain
	}
	if path := strings.TrimSpace(p.Path); path != "" {
		params["path"] = path
	}
	if ss := strings.TrimSpace(p.SameSite); ss != "" {
		canonical, _ := canonicalSameSite(ss)
		params["sameSite"] = canonical
	}
	err := s.do(chromedp.ActionFunc(func(ctx context.Context) error {
		var res struct {
			Success bool `json:"success"`
		}
		if err := cdp.Execute(ctx, "Network.setCookie", params, &res); err != nil {
			return err
		}
		if !res.Success {
			return fmt.Errorf("chrome refused to set the cookie")
		}
		return nil
	}))
	if err != nil {
		return fmt.Errorf("set cookie %q: %w", p.Name, err)
	}
	return nil
}

// DeleteCookie removes cookies matching d (name plus url or domain/path) from
// the session's browser context via CDP Network.deleteCookies. Deleting a
// cookie that is not present is not an error.
func (s *Session) DeleteCookie(d CookieDeleteParams) error {
	if err := d.Validate(); err != nil {
		return err
	}
	params := map[string]any{"name": d.Name}
	if u := strings.TrimSpace(d.URL); u != "" {
		params["url"] = u
	}
	if domain := strings.TrimSpace(d.Domain); domain != "" {
		params["domain"] = domain
	}
	if path := strings.TrimSpace(d.Path); path != "" {
		params["path"] = path
	}
	err := s.do(chromedp.ActionFunc(func(ctx context.Context) error {
		return cdp.Execute(ctx, "Network.deleteCookies", params, nil)
	}))
	if err != nil {
		return fmt.Errorf("delete cookie %q: %w", d.Name, err)
	}
	return nil
}

// Cookies returns every cookie in the session's browser context, including
// HttpOnly cookies and cookies for other tabs in the same browser process, as a
// bounded summary. It uses Storage.getCookies and falls back to the older
// Network.getAllCookies command when a Chrome build does not support it. The
// payload is decoded into a permissive struct so new Chrome cookie fields or
// enum values cannot break the listing.
func (s *Session) Cookies() (CookieSummary, error) {
	raw, err := s.cookiePayload()
	if err != nil {
		return CookieSummary{}, err
	}
	return decodeCookieSummary(raw)
}

func (s *Session) cookiePayload() (json.RawMessage, error) {
	var raw json.RawMessage
	err := s.do(chromedp.ActionFunc(func(ctx context.Context) error {
		return cdp.Execute(ctx, "Storage.getCookies", nil, &raw)
	}))
	if err == nil {
		return raw, nil
	}
	if errors.Is(err, ErrSessionClosed) {
		return nil, err
	}
	// Fallback for Chrome builds without Storage.getCookies. Both commands
	// return every cookie visible to the browser context, HttpOnly included.
	var fallback json.RawMessage
	fallbackErr := s.do(chromedp.ActionFunc(func(ctx context.Context) error {
		return cdp.Execute(ctx, "Network.getAllCookies", nil, &fallback)
	}))
	if fallbackErr != nil {
		if errors.Is(fallbackErr, ErrSessionClosed) {
			return nil, fallbackErr
		}
		return nil, fmt.Errorf("list cookies: %v; fallback Network.getAllCookies: %v", err, fallbackErr)
	}
	return fallback, nil
}

// rawCDPCookie is the permissive wire shape we decode from CDP. Unknown fields
// (priority, partitionKey, sourceScheme, ...) and unknown sameSite strings are
// kept or ignored without failing the whole listing.
type rawCDPCookie struct {
	Name     string   `json:"name"`
	Value    string   `json:"value"`
	Domain   string   `json:"domain"`
	Path     string   `json:"path"`
	HTTPOnly bool     `json:"httpOnly"`
	Secure   bool     `json:"secure"`
	SameSite string   `json:"sameSite"`
	Expires  *float64 `json:"expires"`
}

// decodeCookieSummary converts a raw Storage.getCookies / Network.getAllCookies
// payload into a bounded, deterministic summary. It is pure so the bounds and
// tolerant decoding can be unit tested without Chrome.
func decodeCookieSummary(raw json.RawMessage) (CookieSummary, error) {
	var payload struct {
		Cookies []rawCDPCookie `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return CookieSummary{}, fmt.Errorf("decode cookie list: %w", err)
	}
	// Stable order (domain, path, name) so truncation and test assertions are
	// deterministic regardless of Chrome's internal cookie order.
	sort.SliceStable(payload.Cookies, func(i, j int) bool {
		a, b := payload.Cookies[i], payload.Cookies[j]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Name < b.Name
	})
	summary := CookieSummary{
		Cookies: make([]Cookie, 0, min(len(payload.Cookies), MaxCookiesReturned)),
		Total:   len(payload.Cookies),
	}
	if len(payload.Cookies) > MaxCookiesReturned {
		summary.Truncated = true
		payload.Cookies = payload.Cookies[:MaxCookiesReturned]
	}
	for _, rc := range payload.Cookies {
		c := Cookie{
			Name:     rc.Name,
			Value:    rc.Value,
			Domain:   rc.Domain,
			Path:     rc.Path,
			HTTPOnly: rc.HTTPOnly,
			Secure:   rc.Secure,
			SameSite: rc.SameSite,
		}
		if len(c.Value) > MaxCookieValueLen {
			c.Value = clipString(c.Value, MaxCookieValueLen)
			c.ValueTruncated = true
		}
		// Session cookies report expires as -1 (or omit the field); only a
		// positive expiry is meaningful.
		if rc.Expires != nil && *rc.Expires > 0 {
			expires := *rc.Expires
			c.Expires = &expires
		}
		summary.Cookies = append(summary.Cookies, c)
	}
	return summary, nil
}

// clipString cuts s to at most max bytes without splitting a UTF-8 rune.
func clipString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut]
}
