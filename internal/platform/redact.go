package platform

import (
	"net/url"
	"strings"
)

var sensitiveHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"cookie":               true,
	"set-cookie":           true,
	"x-api-key":            true,
	"api-key":              true,
	"apikey":               true,
	"x-auth-token":         true,
	"x-access-token":       true,
	"x-session-token":      true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	"x-amz-security-token": true,
	"x-session-id":         true,
	"session-id":           true,
	"x-auth":               true,
	"x-authentication":     true,
}

var cookieAttributes = map[string]bool{
	"path": true, "domain": true, "expires": true, "max-age": true,
	"secure": true, "httponly": true, "samesite": true, "priority": true,
	"partitioned": true, "version": true, "comment": true,
}

// RedactHeaderValue masks credentials in a single HTTP header while keeping
// enough structure for evidence (scheme and cookie names remain visible).
func RedactHeaderValue(name, value string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cookie", "set-cookie":
		return redactCookieValue(value)
	case "authorization", "proxy-authorization":
		fields := strings.Fields(strings.TrimSpace(value))
		if len(fields) == 0 {
			return value
		}
		if len(fields) == 1 {
			return "<redacted>"
		}
		return fields[0] + " <redacted>"
	case "location", "referer", "referrer":
		return RedactURL(value)
	}
	if sensitiveHeaders[lower] {
		if strings.TrimSpace(value) == "" {
			return value
		}
		return "<redacted>"
	}
	return value
}

func redactCookieValue(value string) string {
	parts := strings.Split(value, ";")
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		name, _, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		cleanName := strings.TrimSpace(name)
		if cleanName == "" {
			continue
		}
		if cookieAttributes[strings.ToLower(cleanName)] {
			continue
		}
		parts[i] = " " + cleanName + "=<redacted>"
	}
	return strings.TrimSpace(strings.Join(parts, ";"))
}

// RedactHeadersMap returns a copy of headers with sensitive values masked.
func RedactHeadersMap(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return headers
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		out[k] = RedactHeaderValue(k, v)
	}
	return out
}

// RedactHeaderText redacts a "Name: value" header block (one header per line).
func RedactHeaderText(text string) string {
	if text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		if name == "" {
			continue
		}
		value := strings.TrimSpace(line[idx+1:])
		redacted := RedactHeaderValue(name, value)
		if redacted != value {
			lines[i] = name + ": " + redacted
		}
	}
	return strings.Join(lines, "\n")
}

func sensitiveQueryKey(key string) bool {
	lower := strings.ToLower(key)
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "pwd", "api_key", "apikey",
		"auth", "session", "signature", "credential", "jwt", "key", "sig",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// RedactURL masks sensitive query parameter values and URL userinfo without
// reordering or dropping other parameters.
func RedactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	changed := false
	if parsed.User != nil {
		// Credentials embedded in a URL (scheme://user:pass@host) must never be
		// echoed back in reports, traces or evidence text.
		if _, hasPass := parsed.User.Password(); hasPass {
			parsed.User = url.UserPassword("redacted", "redacted")
		} else {
			parsed.User = url.User("redacted")
		}
		changed = true
	}
	if parsed.RawQuery != "" {
		parts := strings.Split(parsed.RawQuery, "&")
		for i, part := range parts {
			if part == "" {
				continue
			}
			key, _, hasValue := strings.Cut(part, "=")
			if !hasValue {
				continue
			}
			decodedKey, err := url.QueryUnescape(key)
			if err != nil {
				decodedKey = key
			}
			if sensitiveQueryKey(decodedKey) {
				parts[i] = key + "=REDACTED"
				changed = true
			}
		}
		parsed.RawQuery = strings.Join(parts, "&")
	}
	if !changed {
		return raw
	}
	return parsed.String()
}

// RedactTraffic returns a copy of a traffic exchange with secrets removed from
// URL query parameters and request/response headers. Bodies stay intact as
// evidence; callers can redact them further before report export.
func RedactTraffic(t Traffic) Traffic {
	t.URL = RedactURL(t.URL)
	t.RequestHeaders = RedactHeaderText(t.RequestHeaders)
	t.ResponseHeaders = RedactHeaderText(t.ResponseHeaders)
	return t
}
