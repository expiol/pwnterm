package sanitize

import "strings"

const (
	UntrustedDataOpenTag  = "<untrusted_target_data"
	UntrustedDataCloseTag = "</untrusted_target_data>"
	untrustedDataCloseRaw = "</untrusted_target_data"
)

// EscapeUntrustedDataContent neutralizes occurrences of the closing fence in
// untrusted content so a target response cannot break out of the
// <untrusted_target_data> envelope. The transformation is reversible with
// UnescapeUntrustedDataContent; content without a closing tag is unchanged.
func EscapeUntrustedDataContent(content string) string {
	lower := strings.ToLower(content)
	if !strings.Contains(lower, "&lt;/untrusted_target_data") &&
		!strings.Contains(lower, untrustedDataCloseRaw) {
		return content
	}

	var b strings.Builder
	b.Grow(len(content) + 16)
	for i := 0; i < len(content); {
		// Pre-escaped entity variant: escape the '&' so unescaping is
		// unambiguous while malicious double-encoded closing tags cannot be
		// interpreted as a real tag.
		if matchAt(lower, i, "&lt;/untrusted_target_data") {
			b.WriteString("&amp;lt;/untrusted_target_data")
			i += len("&lt;/untrusted_target_data")
			continue
		}
		if matchAt(lower, i, untrustedDataCloseRaw) {
			// Replace '<' with &lt; while preserving original case/content.
			b.WriteString("&lt;")
			b.WriteString(content[i+1 : i+len(untrustedDataCloseRaw)])
			i += len(untrustedDataCloseRaw)
			continue
		}
		b.WriteByte(content[i])
		i++
	}
	return b.String()
}

// UnescapeUntrustedDataContent reverses EscapeUntrustedDataContent.
func UnescapeUntrustedDataContent(content string) string {
	lower := strings.ToLower(content)
	if !strings.Contains(lower, "&lt;/untrusted_target_data") &&
		!strings.Contains(lower, "&amp;lt;/untrusted_target_data") {
		return content
	}
	var b strings.Builder
	b.Grow(len(content))
	for i := 0; i < len(content); {
		if matchAt(lower, i, "&amp;lt;/untrusted_target_data") {
			b.WriteString("&lt;/untrusted_target_data")
			i += len("&amp;lt;/untrusted_target_data")
			continue
		}
		if matchAt(lower, i, "&lt;/untrusted_target_data") {
			b.WriteByte('<')
			b.WriteString(content[i+len("&lt;") : i+len("&lt;/untrusted_target_data")])
			i += len("&lt;/untrusted_target_data")
			continue
		}
		b.WriteByte(content[i])
		i++
	}
	return b.String()
}

func matchAt(lower string, i int, needle string) bool {
	return i+len(needle) <= len(lower) && lower[i:i+len(needle)] == needle
}

func escapeFenceAttr(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		case '\n':
			b.WriteString("&#10;")
		case '\r':
			b.WriteString("&#13;")
		case '\t':
			b.WriteString("&#9;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// WrapUntrustedData wraps untrusted target data with the canonical
// <untrusted_target_data source="..." sha256="..."> fence. Any attempted
// closing tag inside content is escaped so it cannot terminate the fence
// early. The wrapper format is deterministic for identical inputs.
func WrapUntrustedData(source, sha256Hex, content string) string {
	var b strings.Builder
	b.Grow(len(content) + len(source) + len(sha256Hex) + 96)
	b.WriteString(UntrustedDataOpenTag)
	b.WriteString(` source="`)
	b.WriteString(escapeFenceAttr(source))
	b.WriteString(`" sha256="`)
	b.WriteString(escapeFenceAttr(sha256Hex))
	b.WriteString(`">`)
	b.WriteString(EscapeUntrustedDataContent(content))
	b.WriteString(UntrustedDataCloseTag)
	return b.String()
}
