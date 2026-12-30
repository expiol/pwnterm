package sanitize

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	UntrustedDataOpenTag  = "<untrusted_target_data"
	UntrustedDataCloseTag = "</untrusted_target_data>"
	untrustedDataCloseRaw = "</untrusted_target_data"
)

// chatControlTokens lists open-weights chat-template delimiter tokens (ChatML,
// Llama 3 header/turn markers, DeepSeek fullwidth role/tool markers, etc.).
// Each entry starts with '<' and uses lowercase ASCII letters so case-folded
// matching catches mixed-case variants while preserving original text on
// unescape.
var chatControlTokens = []string{
	"<|start_header_id|>",
	"<|end_header_id|>",
	"<|begin_of_text|>",
	"<|end_of_text|>",
	"<|endoftext|>",
	"<|im_start|>",
	"<|im_end|>",
	"<|eot_id|>",
	"<|assistant|>",
	"<|system|>",
	"<|user|>",
	"<|/tool_call|>",
	"<|tool_call|>",
	"<｜begin▁of▁sentence｜>",
	"<｜end▁of▁sentence｜>",
	"<｜tool▁outputs▁begin｜>",
	"<｜tool▁outputs▁end｜>",
	"<｜tool▁calls▁begin｜>",
	"<｜tool▁calls▁end｜>",
	"<｜tool▁call▁begin｜>",
	"<｜tool▁call▁end｜>",
	"<｜assistant｜>",
	"<｜system｜>",
	"<｜user｜>",
}

var untrustedFenceTokens = append([]string{untrustedDataCloseRaw, UntrustedDataOpenTag}, chatControlTokens...)

var processNonce = newNonce()

func newNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("n%d", time.Now().UnixNano())
}

// NewNonce returns a fresh random nonce suitable for an untrusted-data fence.
func NewNonce() string { return newNonce() }

// ProcessNonce returns a process-wide random nonce used by tool-level and
// engine-level fences so the same run does not mix fence markers.
func ProcessNonce() string { return processNonce }

// NeutralizeChatControlTokens escapes open-weights chat delimiter tokens
// (<|im_start|>, <|im_end|>, <|eot_id|>, <|start_header_id|>, <|end_header_id|>,
// <｜Assistant｜>, <｜User｜>, etc.) so untrusted payloads cannot forge role or
// turn boundaries in raw/open-weights tokenizers.
func NeutralizeChatControlTokens(content string) string {
	return escapeTokenSet(content, chatControlTokens)
}

// EscapeUntrustedDataContent neutralizes occurrences of the closing fence and
// open-weights chat delimiter tokens in untrusted content so a target response
// cannot break out of the <untrusted_target_data> envelope or forge chat role
// boundaries. The transformation is reversible with UnescapeUntrustedDataContent;
// benign content without protected tokens is returned unchanged.
func EscapeUntrustedDataContent(content string) string {
	return escapeTokenSet(content, untrustedFenceTokens)
}

// UnescapeUntrustedDataContent reverses EscapeUntrustedDataContent.
func UnescapeUntrustedDataContent(content string) string {
	return unescapeTokenSet(content, untrustedFenceTokens)
}

func escapeTokenSet(content string, tokens []string) string {
	if strings.IndexByte(content, '<') < 0 && strings.IndexByte(content, '&') < 0 {
		return content
	}
	var b strings.Builder
	modified := false
	lastCopied := 0
	for i := 0; i < len(content); {
		ch := content[i]
		if ch != '<' && ch != '&' {
			i++
			continue
		}
		matched := false
		for _, tok := range tokens {
			body := tok[1:] // everything after '<'
			// Pre-escaped entity variant (`&lt;...`, `&amp;lt;...`, `&(amp;)+lt;...`):
			// prepend one `amp;` layer so unescaping is a lossless bijection across
			// arbitrary pre-encoding depths.
			if ch == '&' {
				if prefixLen, ok := matchAmpLtBodyAt(content, i, body, 0); ok {
					if !modified {
						b.Grow(len(content) + 16)
						modified = true
					}
					b.WriteString(content[lastCopied:i])
					b.WriteString("&amp;")
					b.WriteString(content[i+1 : i+prefixLen])
					i += prefixLen
					lastCopied = i
					matched = true
					break
				}
			}
			if ch == '<' && matchFoldAt(content, i, tok) {
				if !modified {
					b.Grow(len(content) + 16)
					modified = true
				}
				b.WriteString(content[lastCopied:i])
				b.WriteString("&lt;")
				b.WriteString(content[i+1 : i+len(tok)])
				i += len(tok)
				lastCopied = i
				matched = true
				break
			}
		}
		if !matched {
			i++
		}
	}
	if !modified {
		return content
	}
	b.WriteString(content[lastCopied:])
	return b.String()
}

func unescapeTokenSet(content string, tokens []string) string {
	if strings.IndexByte(content, '&') < 0 {
		return content
	}
	var b strings.Builder
	modified := false
	lastCopied := 0
	for i := 0; i < len(content); {
		if content[i] != '&' {
			i++
			continue
		}
		matched := false
		for _, tok := range tokens {
			body := tok[1:]
			if prefixLen, ok := matchAmpLtBodyAt(content, i, body, 1); ok {
				if !modified {
					b.Grow(len(content))
					modified = true
				}
				b.WriteString(content[lastCopied:i])
				b.WriteByte('&')
				b.WriteString(content[i+len("&amp;") : i+prefixLen])
				i += prefixLen
				lastCopied = i
				matched = true
				break
			}
			if matchFoldAt(content, i, "&lt;"+body) {
				if !modified {
					b.Grow(len(content))
					modified = true
				}
				b.WriteString(content[lastCopied:i])
				b.WriteByte('<')
				b.WriteString(content[i+len("&lt;") : i+len("&lt;")+len(body)])
				i += len("&lt;") + len(body)
				lastCopied = i
				matched = true
				break
			}
		}
		if !matched {
			i++
		}
	}
	if !modified {
		return content
	}
	b.WriteString(content[lastCopied:])
	return b.String()
}

func matchFoldAt(s string, i int, lowerNeedle string) bool {
	if i+len(lowerNeedle) > len(s) {
		return false
	}
	for j := 0; j < len(lowerNeedle); j++ {
		c := s[i+j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerNeedle[j] {
			return false
		}
	}
	return true
}

// matchAmpLtBodyAt matches `&` followed by >= minAmpCount case-insensitive
// `amp;` repetitions followed immediately by `lt;` + body at index i.
func matchAmpLtBodyAt(s string, i int, lowerBody string, minAmpCount int) (int, bool) {
	if i >= len(s) || s[i] != '&' {
		return 0, false
	}
	pos := i + 1
	amps := 0
	for matchFoldAt(s, pos, "amp;") {
		amps++
		pos += len("amp;")
	}
	if amps < minAmpCount {
		return 0, false
	}
	if !matchFoldAt(s, pos, "lt;"+lowerBody) {
		return 0, false
	}
	return (pos - i) + len("lt;") + len(lowerBody), true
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
// closing tag or chat control delimiter inside content is escaped so it cannot
// terminate the fence early or forge role boundaries. The wrapper format is
// deterministic for identical inputs.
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

// WrapUntrustedDataWithNonce is WrapUntrustedData with an explicit nonce in the
// opening fence tag. The nonce is a marker, not a secret; target content is
// still escaped so it cannot forge either the opening or closing tag.
func WrapUntrustedDataWithNonce(source, sha256Hex, content, nonce string) string {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return WrapUntrustedData(source, sha256Hex, content)
	}
	var b strings.Builder
	b.Grow(len(content) + len(source) + len(sha256Hex) + len(nonce) + 112)
	b.WriteString(UntrustedDataOpenTag)
	b.WriteString(` nonce="`)
	b.WriteString(escapeFenceAttr(nonce))
	b.WriteString(`" source="`)
	b.WriteString(escapeFenceAttr(source))
	b.WriteString(`" sha256="`)
	b.WriteString(escapeFenceAttr(sha256Hex))
	b.WriteString(`">`)
	b.WriteString(EscapeUntrustedDataContent(content))
	b.WriteString(UntrustedDataCloseTag)
	return b.String()
}

// IsUntrustedDataFence reports whether content already contains a canonical
// untrusted-data fence. Used to avoid double-wrapping tool-level fences.
func IsUntrustedDataFence(content string) bool {
	return strings.Contains(content, UntrustedDataOpenTag) && strings.Contains(content, untrustedDataCloseRaw)
}
