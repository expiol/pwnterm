package tools

import "strings"

// isUnauthRoleLabel reports whether a role label asks for the
// credential-stripped "unauth" identity. Labels are case-insensitive; a few
// common aliases are accepted for parity with the coverage ledger.
func isUnauthRoleLabel(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "unauth", "anonymous", "anon", "unauthenticated", "noauth":
		return true
	}
	return false
}

// isUnauthCredentialHeader reports whether a header can carry credentials or
// session state. The "unauth" role must never forward these: besides the
// obvious Authorization/Cookie/API-key family this catches session cookies
// passed as custom headers (X-Session-Id, X-Auth-User), CSRF tokens and other
// auth-shaped headers.
func isUnauthCredentialHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, needle := range []string{
		"authorization", "cookie", "token", "api-key", "apikey",
		"session", "secret", "credential", "auth", "csrf",
	} {
		if strings.Contains(n, needle) {
			return true
		}
	}
	return false
}

// requestHasCredentialHeader reports whether any caller-supplied header looks
// like authentication material.
func requestHasCredentialHeader(headers map[string]string) bool {
	for name := range headers {
		if isUnauthCredentialHeader(name) {
			return true
		}
	}
	return false
}

// stripUnauthHeaders removes every credential/session-shaped header from a
// copy of headers, preserving non-sensitive headers.
func stripUnauthHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		if isUnauthCredentialHeader(name) {
			continue
		}
		out[name] = value
	}
	return out
}
