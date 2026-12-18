// Package tokenest provides model-family-aware token estimation for text that
// has not yet been covered by provider-reported usage.
//
// Tokenizers differ across model families: DeepSeek's tokenizer averages about
// 0.6 tokens per Chinese character and 0.3 per English character, OpenAI-style
// BPE averages ~4 English chars/token and ~1.5 Chinese chars/token, and local
// llama.cpp/SentencePiece models typically run somewhat heavier. These profiles
// are intentionally approximate and conservative; actual provider usage is
// always preferred as the ground truth (the same hybrid model pi uses).
package tokenest

import (
	"math"
	"strings"
	"unicode"
)

const (
	DefaultImageTokens     = 1200 // pi uses 4800 image chars / 4
	DefaultMessageOverhead = 4
	DefaultBlockOverhead   = 4
	DefaultToolOverhead    = 8
	DefaultRequestOverhead = 16
)

// Profile describes heuristic token weights for one model family. Weights are
// tokens per character; overheads are in tokens.
type Profile struct {
	Name            string
	ASCII           float64
	CJK             float64
	Other           float64
	Emoji           float64
	ImageTokens     int
	MessageOverhead int
	BlockOverhead   int
	ToolOverhead    int
	RequestOverhead int
}

// DefaultProfile is the conservative fallback when no model family is known.
func DefaultProfile() Profile {
	return normalize(Profile{
		Name:  "default",
		ASCII: 0.25,
		CJK:   0.65,
		Other: 0.55,
		Emoji: 1.3,
	})
}

// Profiles by tokenizer family. Values follow public tokenizer guidance and
// the conservative baseline pi uses, with per-family CJK weights where model
// vendors document a substantially different ratio.
func profileDeepSeek() Profile {
	return normalize(Profile{Name: "deepseek", ASCII: 0.26, CJK: 0.60, Other: 0.55, Emoji: 1.2})
}

func profileOpenAI() Profile {
	return normalize(Profile{Name: "openai", ASCII: 0.25, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileAnthropic() Profile {
	return normalize(Profile{Name: "anthropic", ASCII: 0.26, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileGemini() Profile {
	return normalize(Profile{Name: "gemini", ASCII: 0.25, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileQwen() Profile {
	return normalize(Profile{Name: "qwen", ASCII: 0.27, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileGLM() Profile {
	return normalize(Profile{Name: "glm", ASCII: 0.27, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileKimi() Profile {
	return normalize(Profile{Name: "kimi", ASCII: 0.27, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileMiniMax() Profile {
	return normalize(Profile{Name: "minimax", ASCII: 0.27, CJK: 0.65, Other: 0.55, Emoji: 1.3})
}

func profileLlama() Profile {
	return normalize(Profile{Name: "llama", ASCII: 0.28, CJK: 0.70, Other: 0.55, Emoji: 1.3})
}

func normalize(p Profile) Profile {
	def := Profile{
		ASCII: 0.25, CJK: 0.65, Other: 0.55, Emoji: 1.3,
		ImageTokens: DefaultImageTokens, MessageOverhead: DefaultMessageOverhead,
		BlockOverhead: DefaultBlockOverhead, ToolOverhead: DefaultToolOverhead,
		RequestOverhead: DefaultRequestOverhead,
	}
	if p.Name == "" {
		p.Name = "default"
	}
	if p.ASCII <= 0 {
		p.ASCII = def.ASCII
	}
	if p.CJK <= 0 {
		p.CJK = def.CJK
	}
	if p.Other <= 0 {
		p.Other = def.Other
	}
	if p.Emoji <= 0 {
		p.Emoji = def.Emoji
	}
	if p.ImageTokens <= 0 {
		p.ImageTokens = def.ImageTokens
	}
	if p.MessageOverhead <= 0 {
		p.MessageOverhead = def.MessageOverhead
	}
	if p.BlockOverhead <= 0 {
		p.BlockOverhead = def.BlockOverhead
	}
	if p.ToolOverhead <= 0 {
		p.ToolOverhead = def.ToolOverhead
	}
	if p.RequestOverhead <= 0 {
		p.RequestOverhead = def.RequestOverhead
	}
	return p
}

// ProfileFor selects a tokenizer family profile from provider/model metadata.
// Local/self-hosted endpoints use a conservative profile because their
// tokenizer and chat template are deployment-specific.
func ProfileFor(providerID, baseURL, model string) Profile {
	providerLower := strings.ToLower(strings.TrimSpace(providerID))
	baseLower := strings.ToLower(strings.TrimSpace(baseURL))
	modelLower := strings.ToLower(strings.TrimSpace(model))
	if idx := strings.LastIndex(modelLower, "/"); idx >= 0 {
		modelLower = modelLower[idx+1:]
	}

	// Local deployments: conservative across both English and CJK.
	if isLocal(providerLower, baseLower) {
		return normalize(Profile{Name: "local", ASCII: 0.28, CJK: 0.70, Other: 0.55, Emoji: 1.3})
	}

	switch {
	case strings.HasPrefix(modelLower, "deepseek"):
		return profileDeepSeek()
	case strings.HasPrefix(modelLower, "gpt-"), strings.HasPrefix(modelLower, "o1"), strings.HasPrefix(modelLower, "o3"), strings.HasPrefix(modelLower, "o4"):
		return profileOpenAI()
	case strings.HasPrefix(modelLower, "claude"):
		return profileAnthropic()
	case strings.HasPrefix(modelLower, "gemini"):
		return profileGemini()
	case strings.HasPrefix(modelLower, "qwen"):
		return profileQwen()
	case strings.HasPrefix(modelLower, "glm"):
		return profileGLM()
	case strings.HasPrefix(modelLower, "kimi"), strings.HasPrefix(modelLower, "moonshot"):
		return profileKimi()
	case strings.HasPrefix(modelLower, "minimax"):
		return profileMiniMax()
	case strings.HasPrefix(modelLower, "llama"), strings.HasPrefix(modelLower, "mistral"), strings.HasPrefix(modelLower, "mixtral"), strings.HasPrefix(modelLower, "gemma"):
		return profileLlama()
	}

	switch providerLower {
	case "deepseek":
		return profileDeepSeek()
	case "openai", "azure":
		return profileOpenAI()
	case "anthropic", "bedrock", "vertex", "foundry":
		return profileAnthropic()
	case "gemini":
		return profileGemini()
	case "dashscope", "qwen":
		return profileQwen()
	case "zhipu", "glm":
		return profileGLM()
	case "moonshot", "kimi":
		return profileKimi()
	case "minimax":
		return profileMiniMax()
	}
	return DefaultProfile()
}

func isLocal(providerID, baseURL string) bool {
	switch providerID {
	case "ollama", "vllm", "lmstudio", "llamacpp", "local", "custom-local":
		return true
	}
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "[::1]", "::1"} {
		if strings.Contains(baseURL, host) {
			return true
		}
	}
	return false
}

// EstimateText estimates tokens for text under this profile. ASCII uses the
// family's chars/token baseline, CJK uses the family's CJK ratio, and symbols
// (including emoji) get a larger fixed weight. The result is rounded up.
func (p Profile) EstimateText(text string) int {
	if text == "" {
		return 0
	}
	p = normalize(p)
	var tokens float64
	for _, r := range text {
		switch {
		case r < 0x80:
			tokens += p.ASCII
		case isCJK(r):
			tokens += p.CJK
		case unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r):
			tokens += p.Emoji
		default:
			tokens += p.Other
		}
	}
	if tokens < 1 {
		return 1
	}
	return int(math.Ceil(tokens))
}

func isCJK(r rune) bool {
	if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r) {
		return true
	}
	// CJK punctuation and fullwidth forms.
	return (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF)
}
