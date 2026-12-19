package verify

// Proof capsule replay identities.
//
// The capsule stores role names only. At replay the operator supplies the
// credential material through a JSON identities file (or the path in the
// PWNTERM_PROOF_IDENTITIES_FILE environment variable). Values may reference
// environment variables as ${ENV_NAME}; an unset/empty variable or a missing
// required role aborts the replay BEFORE any request is sent and the values are
// never echoed in errors or output.
//
// Accepted file shapes (all equivalent; mixing the wrapper and direct keys is
// allowed as long as role names do not collide):
//
//	{
//	  "admin":   {"headers": {"Authorization": "Bearer ${ADMIN_TOKEN}"}},
//	  "analyst": {"headers": {"Authorization": "Bearer ${ANALYST_TOKEN}"}, "cookies": "sid=..."},
//	  "query":   {"token": "${PROOF_QUERY_TOKEN}"}
//	}
//
//	{
//	  "query": {"token": "${PROOF_QUERY_TOKEN}"},
//	  "roles": {
//	    "admin": {"headers": {"Authorization": "Bearer ${ADMIN_TOKEN}"}},
//	    "analyst": {"headers": {"Authorization": "Bearer ${ANALYST_TOKEN}"}}
//	  }
//	}
//
// For convenience a role value may also be a plain headers object
// ({"admin": {"Authorization": "Bearer ${ADMIN_TOKEN}"}}) or a string (treated
// as the Authorization header value).
//
// The optional "query" map supplies secrets for capsule URLs whose sensitive
// query values were redacted on export (see redactedQueryKeys). Role-specific
// "query" entries override the global map for that non-unauth role; the
// implicit "unauth" role NEVER receives credentials and only uses the global
// query map (which mirrors the single URL the oracle probed).
//
// "unauth" is implicit and must not be provided; if present it is ignored.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

// IdentitiesFileEnv is the environment variable naming the identities file when
// --identities-file is not passed.
const IdentitiesFileEnv = "PWNTERM_PROOF_IDENTITIES_FILE"

// envRefRE matches ${ENV_NAME} placeholders. Only simple variable names are
// supported; there are no default-value or shell expansions.
var envRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// IdentitySpec is one role's credential material from the identities file.
type IdentitySpec struct {
	Headers map[string]string
	Cookies string
	Query   map[string]string
}

// IdentityFile is the parsed identities file.
type IdentityFile struct {
	Roles map[string]IdentitySpec
	Query map[string]string
}

// ResolvedIdentity is one role's credential material after ${ENV} expansion.
type ResolvedIdentity struct {
	Headers map[string]string
	Cookies string
	Query   map[string]string
}

// ResolvedIdentities is the replay-time credential set. Secrets are held in
// memory only and are used to scrub transport error messages; they must never
// be printed or persisted.
type ResolvedIdentities struct {
	Roles   map[string]ResolvedIdentity
	Query   map[string]string
	Secrets []string
}

// ParseIdentitiesFile parses and structurally validates an identities JSON
// document. It performs no ${ENV} expansion.
func ParseIdentitiesFile(data []byte) (*IdentityFile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("identities file is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("identities file must be a JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("identities file has unexpected trailing content")
	}
	if top == nil {
		return nil, fmt.Errorf("identities file must be a JSON object mapping role names to identities")
	}
	file := &IdentityFile{Roles: map[string]IdentitySpec{}, Query: map[string]string{}}
	declared := 0

	addRole := func(role string, raw json.RawMessage) error {
		role = strings.TrimSpace(role)
		if role == "" {
			return fmt.Errorf("identities file contains an empty role name")
		}
		if _, exists := file.Roles[role]; exists {
			return fmt.Errorf("identities file declares role %q more than once", role)
		}
		spec, err := parseIdentitySpec(role, raw)
		if err != nil {
			return err
		}
		file.Roles[role] = spec
		declared++
		return nil
	}

	for key, raw := range top {
		switch key {
		case "schemaVersion", "version":
			// Optional descriptive metadata; ignored.
			continue
		case "query":
			var q map[string]string
			if err := json.Unmarshal(raw, &q); err != nil {
				return nil, fmt.Errorf("identities \"query\" must be an object mapping query parameter names to values: %w", err)
			}
			for k, v := range q {
				if strings.TrimSpace(k) == "" {
					return nil, fmt.Errorf("identities \"query\" contains an empty parameter name")
				}
				file.Query[k] = v
			}
		case "roles", "identities":
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("identities %q must be an object mapping role names to identities: %w", key, err)
			}
			for role, rraw := range m {
				if err := addRole(role, rraw); err != nil {
					return nil, err
				}
			}
		default:
			if err := addRole(key, raw); err != nil {
				return nil, err
			}
		}
	}
	if declared == 0 && len(file.Query) == 0 {
		return nil, fmt.Errorf("identities file declares no roles or query values")
	}
	return file, nil
}

func parseIdentitySpec(role string, raw json.RawMessage) (IdentitySpec, error) {
	spec := IdentitySpec{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return spec, fmt.Errorf("identity for role %q must be an object or string, not null", role)
	}
	var asString string
	if err := json.Unmarshal(trimmed, &asString); err == nil {
		// Shorthand: "admin": "Bearer ${ADMIN_TOKEN}" means Authorization.
		spec.Headers = map[string]string{"Authorization": asString}
		return spec, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return spec, fmt.Errorf("identity for role %q must be an object (headers/cookies/query) or an Authorization string", role)
	}
	structured := false
	for _, key := range []string{"headers", "cookies", "cookie", "query"} {
		if _, ok := obj[key]; ok {
			structured = true
			break
		}
	}
	if !structured {
		// Shorthand: the object IS the headers map (Authorization/Cookie/...).
		var headers map[string]string
		if err := json.Unmarshal(trimmed, &headers); err != nil {
			return spec, fmt.Errorf("identity for role %q headers must map header names to string values", role)
		}
		spec.Headers = headers
		return spec, nil
	}
	for key, val := range obj {
		switch key {
		case "headers":
			var headers map[string]string
			if err := json.Unmarshal(val, &headers); err != nil {
				return spec, fmt.Errorf("identity for role %q: headers must map header names to string values", role)
			}
			spec.Headers = headers
		case "cookies", "cookie":
			var cookies string
			if err := json.Unmarshal(val, &cookies); err != nil {
				return spec, fmt.Errorf("identity for role %q: cookies must be a string", role)
			}
			spec.Cookies = cookies
		case "query":
			var q map[string]string
			if err := json.Unmarshal(val, &q); err != nil {
				return spec, fmt.Errorf("identity for role %q: query must map parameter names to string values", role)
			}
			spec.Query = q
		default:
			return spec, fmt.Errorf("identity for role %q has unknown field %q (allowed: headers, cookies, query)", role, key)
		}
	}
	return spec, nil
}

// ExpandEnvValue expands ${ENV_NAME} placeholders with lookup. Missing or empty
// variables and any leftover ${...} produce an error that names the role/field
// and environment variable but NEVER the value.
func ExpandEnvValue(value string, lookup func(string) (string, bool), kind, owner, role string) (string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	var missing []string
	out := envRefRE.ReplaceAllStringFunc(value, func(m string) string {
		name := envRefRE.FindStringSubmatch(m)[1]
		if v, ok := lookup(name); ok && v != "" {
			return v
		}
		missing = append(missing, name)
		return m
	})
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("%s %s for role %q references unset environment variable(s): %s", kind, owner, role, strings.Join(missing, ", "))
	}
	if strings.Contains(out, "${") {
		return "", fmt.Errorf("%s %s for role %q contains an unresolved ${...} placeholder (only ${ENV_NAME} references are supported)", kind, owner, role)
	}
	return out, nil
}

// ResolveIdentities checks that every credential-bearing role required by the
// capsule is present in the file, expands all ${ENV} references for those
// roles and for the query secrets the capsule needs, and validates the header
// names/values. Any problem is returned BEFORE a request can be made. Error
// messages name roles/headers/environment variables only, never values.
func ResolveIdentities(c *Capsule, file *IdentityFile, lookup func(string) (string, bool)) (*ResolvedIdentities, error) {
	if c == nil {
		return nil, fmt.Errorf("capsule is empty")
	}
	if file == nil {
		file = &IdentityFile{Roles: map[string]IdentitySpec{}, Query: map[string]string{}}
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	resolved := &ResolvedIdentities{
		Roles: map[string]ResolvedIdentity{},
		Query: map[string]string{},
	}
	secretSet := map[string]bool{}
	addSecret := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			secretSet[s] = true
		}
	}

	// Which redacted query keys are needed, overall and per role.
	neededQuery := map[string]bool{}
	neededQueryByRole := map[string]map[string]bool{}
	for _, r := range c.Requests {
		role := r.Role
		if strings.EqualFold(role, RoleUnauth) || strings.EqualFold(role, "anonymous") {
			role = RoleUnauth
		}
		for _, key := range r.RedactedQueryKeys {
			neededQuery[key] = true
			if neededQueryByRole[role] == nil {
				neededQueryByRole[role] = map[string]bool{}
			}
			neededQueryByRole[role][key] = true
		}
	}

	// Global query secrets (used by any role, including unauth).
	for _, key := range sortedKeys(neededQuery) {
		raw, ok := file.Query[key]
		if !ok {
			continue
		}
		value, err := ExpandEnvValue(raw, lookup, "query parameter", fmt.Sprintf("%q", key), "*")
		if err != nil {
			return nil, err
		}
		if value == "" {
			return nil, fmt.Errorf("query parameter %q resolved to an empty value", key)
		}
		resolved.Query[key] = value
		addSecret(value)
	}

	// Credential-bearing roles: require presence and expand their material.
	for _, role := range CapsuleRequiredRoles(c) {
		spec, ok := file.Roles[role]
		if !ok {
			return nil, fmt.Errorf("identities file is missing required role %q (roles needed by this capsule: %s)", role, strings.Join(CapsuleRequiredRoles(c), ", "))
		}
		ri := ResolvedIdentity{Headers: map[string]string{}, Query: map[string]string{}}
		for _, name := range sortedKeys(spec.Headers) {
			if !validHTTPHeaderName(name) {
				return nil, fmt.Errorf("role %q: header name %q is not a valid HTTP header name", role, name)
			}
			value, err := ExpandEnvValue(spec.Headers[name], lookup, "header", name, role)
			if err != nil {
				return nil, err
			}
			if strings.ContainsAny(value, "\r\n") {
				return nil, fmt.Errorf("role %q: header %q contains a line break", role, name)
			}
			ri.Headers[name] = value
			if !strings.EqualFold(name, "Host") && !strings.EqualFold(name, "User-Agent") {
				addSecret(value)
				if i := strings.IndexByte(value, ' '); i > 0 {
					addSecret(value[i+1:])
				}
			}
		}
		if strings.TrimSpace(spec.Cookies) != "" {
			cookies, err := ExpandEnvValue(spec.Cookies, lookup, "cookies", "Cookie", role)
			if err != nil {
				return nil, err
			}
			if strings.ContainsAny(cookies, "\r\n") {
				return nil, fmt.Errorf("role %q: cookie value contains a line break", role)
			}
			ri.Cookies = cookies
			addSecret(cookies)
			for _, part := range strings.Split(cookies, ";") {
				if _, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
					addSecret(v)
				}
			}
		}
		roleNeeded := neededQueryByRole[role]
		for _, key := range sortedKeys(roleNeeded) {
			raw, ok := spec.Query[key]
			if !ok {
				continue
			}
			value, err := ExpandEnvValue(raw, lookup, "query parameter", fmt.Sprintf("%q", key), role)
			if err != nil {
				return nil, err
			}
			if value == "" {
				return nil, fmt.Errorf("role %q: query parameter %q resolved to an empty value", role, key)
			}
			ri.Query[key] = value
			addSecret(value)
		}
		resolved.Roles[role] = ri
	}

	// Secrets used only by the implicit unauth role's global query keys were
	// already collected above.
	for s := range secretSet {
		resolved.Secrets = append(resolved.Secrets, s)
		// Also scrub URL-escaped variants (transport errors may carry the
		// encoded query value).
		if esc := url.QueryEscape(s); esc != s {
			resolved.Secrets = append(resolved.Secrets, esc)
		}
	}
	// Longest first so a short secret cannot partially mask a longer one.
	sort.Slice(resolved.Secrets, func(i, j int) bool {
		if len(resolved.Secrets[i]) != len(resolved.Secrets[j]) {
			return len(resolved.Secrets[i]) > len(resolved.Secrets[j])
		}
		return resolved.Secrets[i] < resolved.Secrets[j]
	})
	return resolved, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// QueryValuesForRequest resolves the redacted query-parameter values for one
// capsule request. Non-unauth roles may override the global query map with
// their own role "query" entries; the implicit unauth role only ever uses the
// global map. It errors when a required value is missing anywhere, before any
// request is sent.
func QueryValuesForRequest(c *Capsule, resolved *ResolvedIdentities, req CapsuleRequest) (map[string]string, error) {
	values := map[string]string{}
	if len(req.RedactedQueryKeys) == 0 {
		return values, nil
	}
	if resolved == nil {
		resolved = &ResolvedIdentities{}
	}
	role := req.Role
	implicitUnauth := strings.EqualFold(role, RoleUnauth) || strings.EqualFold(role, "anonymous")
	for _, key := range req.RedactedQueryKeys {
		if !implicitUnauth {
			if ri, ok := resolved.Roles[role]; ok {
				if v, ok := ri.Query[key]; ok {
					values[key] = v
					continue
				}
			}
		}
		if v, ok := resolved.Query[key]; ok {
			values[key] = v
			continue
		}
		return nil, fmt.Errorf("capsule request %q (role %q) requires a value for redacted query parameter %q; add it to the identities file \"query\" map (or the role's \"query\" map)", req.ID, req.Role, key)
	}
	return values, nil
}

// ScrubSecrets replaces every resolved secret value (and URL-escaped variant)
// in s with <redacted>. It is applied to transport error strings so an error
// can never echo a credential.
func ScrubSecrets(s string, resolved *ResolvedIdentities) string {
	if resolved == nil || len(resolved.Secrets) == 0 || s == "" {
		return s
	}
	out := s
	for _, secret := range resolved.Secrets {
		if secret == "" {
			continue
		}
		out = strings.ReplaceAll(out, secret, "<redacted>")
	}
	return out
}
