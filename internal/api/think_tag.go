package api

import "strings"

// thinkTagSplitter separates leading inline <think>...</think> blocks (emitted
// by Ollama, LM Studio, llama.cpp, Groq deepseek-r1-distill and raw GGUF models
// inside delta.content) into thinking deltas vs visible answer text deltas,
// even when "<think>" or "</think>" is split across chunk boundaries.
type thinkTagSplitter struct {
	decided   bool
	inThink   bool
	headerBuf string
	thinkBuf  string
}

const (
	openThinkTag  = "<think>"
	closeThinkTag = "</think>"
)

// Feed processes an incoming content delta and returns (thinkingDelta, textDelta).
func (s *thinkTagSplitter) Feed(chunk string) (string, string) {
	if chunk == "" {
		return "", ""
	}
	if s.decided && !s.inThink {
		return "", chunk
	}

	if !s.decided {
		s.headerBuf += chunk
		trimmed := strings.TrimLeft(s.headerBuf, " \t\r\n")
		if trimmed == "" {
			// Only whitespace seen so far; wait unless buffer grows large.
			if len(s.headerBuf) > 32 {
				s.decided = true
				out := s.headerBuf
				s.headerBuf = ""
				return "", out
			}
			return "", ""
		}
		if strings.HasPrefix(openThinkTag, trimmed) && len(trimmed) < len(openThinkTag) {
			// Partial "<thi" prefix — wait for more bytes.
			return "", ""
		}
		if strings.HasPrefix(trimmed, openThinkTag) {
			s.decided = true
			s.inThink = true
			after := trimmed[len(openThinkTag):]
			s.headerBuf = ""
			return s.consumeInThink(after)
		}
		s.decided = true
		out := s.headerBuf
		s.headerBuf = ""
		return "", out
	}

	return s.consumeInThink(chunk)
}

func (s *thinkTagSplitter) consumeInThink(chunk string) (string, string) {
	s.thinkBuf += chunk
	if idx := strings.Index(s.thinkBuf, closeThinkTag); idx >= 0 {
		thinkPart := s.thinkBuf[:idx]
		after := strings.TrimLeft(s.thinkBuf[idx+len(closeThinkTag):], "\r\n")
		s.thinkBuf = ""
		s.inThink = false
		return thinkPart, after
	}
	// Hold back up to len("</think>")-1 trailing bytes in case the closing tag
	// is split across SSE chunks.
	keep := len(closeThinkTag) - 1
	if len(s.thinkBuf) <= keep {
		return "", ""
	}
	// Only hold back from a trailing '<' if present; otherwise flush everything.
	lastLT := strings.LastIndexByte(s.thinkBuf, '<')
	if lastLT < 0 || len(s.thinkBuf)-lastLT > keep {
		out := s.thinkBuf
		s.thinkBuf = ""
		return out, ""
	}
	out := s.thinkBuf[:lastLT]
	s.thinkBuf = s.thinkBuf[lastLT:]
	return out, ""
}

// Flush drains any buffered bytes when the stream ends.
func (s *thinkTagSplitter) Flush() (string, string) {
	if !s.decided {
		s.decided = true
		out := s.headerBuf
		s.headerBuf = ""
		return "", out
	}
	if s.inThink {
		s.inThink = false
		out := s.thinkBuf
		s.thinkBuf = ""
		return out, ""
	}
	return "", ""
}

// extractDeltaTextAndThinking extracts text and thinking fragments from a
// polymorphic OpenAI `delta.content` or `message.content` value, supporting
// both standard strings and structured part arrays (e.g. Mistral Magistral,
// OpenAI multimodal/reasoning arrays, Bedrock/Azure OpenAI proxies).
func extractDeltaTextAndThinking(raw any) (text string, thinking string) {
	switch v := raw.(type) {
	case nil:
		return "", ""
	case string:
		return v, ""
	case []any:
		var textBuf, thinkBuf strings.Builder
		for _, elem := range v {
			part, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			ptype, _ := part["type"].(string)
			switch ptype {
			case "thinking", "reasoning":
				if t, ok := part["thinking"].(string); ok {
					thinkBuf.WriteString(t)
				} else if t, ok := part["reasoning"].(string); ok {
					thinkBuf.WriteString(t)
				} else if t, ok := part["text"].(string); ok {
					thinkBuf.WriteString(t)
				}
			default:
				if t, ok := part["text"].(string); ok {
					textBuf.WriteString(t)
				}
			}
		}
		return textBuf.String(), thinkBuf.String()
	default:
		return stringifyContent(v), ""
	}
}
