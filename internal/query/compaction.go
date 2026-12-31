package query

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/contextbudget"
	"github.com/expiol/pwnterm/internal/types"
)

// Token-native context management.
//
// The design mirrors pi's context-window accounting:
//   - compaction triggers at contextTokens > contextWindow - reserveTokens
//   - recent messages are kept up to keepRecentTokens
//   - context tokens come from the provider's last real usage plus estimates
//     for trailing messages; before the first usage they come from the local
//     token estimator (system prompt + tool schemas + messages)
//
// Unlike a character budget, this accounts for model tokenizers, CJK text and
// tool schemas, and lets operators configure windows such as 300000 or 1000000.
const (
	compactionSummaryMaxTokens = 3000
	minCompactTargetTokens     = 256
	minMessageTargetTokens     = 512
)

// CompactionStats describes one context-compaction pass in token units.
type CompactionStats struct {
	Compacted       bool
	BeforeMessages  int
	AfterMessages   int
	RemovedMessages int
	BeforeTokens    int
	AfterTokens     int
}

// ContextSnapshot is a point-in-time token accounting result.
type ContextSnapshot struct {
	Tokens        int
	SystemTokens  int
	ToolTokens    int
	MessageTokens int
	Source        string
	Profile       string
	Scale         float64
}

// ContextStatus is a read-only snapshot for /context, /status and the banner.
type ContextStatus struct {
	Messages         int
	Tokens           int
	WindowTokens     int
	ReserveTokens    int
	KeepRecentTokens int
	LimitTokens      int
	WindowSource     string
	TokenProfile     string
	EstimateScale    float64
	Percent          int
	SystemTokens     int
	ToolTokens       int
	MessageTokens    int
	Source           string
	Compactions      int
	LastCompaction   CompactionStats
}

func effectiveBudget(window, reserve, keepRecent int) contextbudget.Budget {
	return contextbudget.Resolve(window, reserve, keepRecent)
}

// baseTokenEstimator returns the calibration key and uncalibrated model-family
// estimator for the active target (including after a fallback switch). Without
// an active target it uses the conservative default profile; provider usage is
// still preferred whenever available.
func (e *QueryEngine) baseTokenEstimator() (string, TokenEstimator) {
	if target, ok := e.ActiveTargetInfo(); ok {
		if target.Model != "" || target.ProviderID != "" || target.BaseURL != "" {
			est := NewTokenEstimator(target.ProviderID, target.BaseURL, target.Model)
			key := target.ProviderID + "|" + target.BaseURL + "|" + target.Model
			if api.OmitsHistoricalReasoning(target.BaseURL, target.Model) {
				est.OmitThinking = true
				key += "|no-history-thinking"
			}
			return key, est
		}
	}
	est := DefaultTokenEstimator()
	key := "default"
	baseURL := e.config.APIBaseURL
	model := e.getModel()
	if api.OmitsHistoricalReasoning(baseURL, model) {
		est.OmitThinking = true
		key = "default|no-history-thinking"
	}
	return key, est
}

// tokenEstimator returns the active target's estimator with the calibration
// factor learned from real provider usage, if any.
func (e *QueryEngine) tokenEstimator() TokenEstimator {
	key, est := e.baseTokenEstimator()
	return est.WithScale(e.calibrationScale(key))
}

func (e *QueryEngine) calibrationScale(key string) float64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.tokenCalibration == nil {
		return 1
	}
	if scale, ok := e.tokenCalibration[key]; ok && scale > 0 {
		return scale
	}
	return 1
}

// updateTokenCalibration learns actual/estimated prompt-token ratios from
// provider usage. It ignores very small requests (noise) and clamps outliers so
// a misreported usage field cannot make future estimates unusable.
func (e *QueryEngine) updateTokenCalibration(key string, actualPrompt, estimatedPrompt int) {
	if actualPrompt < 200 || estimatedPrompt < 200 {
		return
	}
	observed := float64(actualPrompt) / float64(estimatedPrompt)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tokenCalibration == nil {
		e.tokenCalibration = map[string]float64{}
	}
	// estimatedPrompt already includes the current scale, so the new target
	// scale is oldScale * (actual / estimated). Do not replace the scale with
	// the raw ratio; that would undo previous calibration on every response.
	oldScale := 1.0
	if old, ok := e.tokenCalibration[key]; ok && old > 0 {
		oldScale = old
	}
	targetScale := oldScale * observed
	if targetScale < 0.4 {
		targetScale = 0.4
	}
	if targetScale > 2.5 {
		targetScale = 2.5
	}
	if _, ok := e.tokenCalibration[key]; ok {
		targetScale = oldScale*0.5 + targetScale*0.5
	}
	e.tokenCalibration[key] = targetScale
}

// contextSnapshot estimates current context tokens. When the last assistant
// response carried real provider usage, it uses that usage as the anchor and
// estimates only messages added after it (plus any change to the system/tool
// prefix since that request). This is the same hybrid model pi uses.
func (e *QueryEngine) contextSnapshot(systemPrompt string, tools []api.ToolDefinition) ContextSnapshot {
	msgs := e.snapshotMessages()
	est := e.tokenEstimator()
	systemTokens := est.EstimateText(systemPrompt)
	toolTokens := est.EstimateTools(tools)
	prefixTokens := systemTokens + toolTokens + est.requestOverhead()

	e.mu.RLock()
	lastUsage := e.contextUsage
	assistantIndex := e.contextAssistantIndex
	lastPrefixTokens := e.contextPrefixTokens
	e.mu.RUnlock()

	if lastUsage != nil && assistantIndex >= 0 && assistantIndex < len(msgs) && msgs[assistantIndex].Role == "assistant" {
		trailing := est.EstimateMessages(msgs[assistantIndex+1:])
		// The provider usage already covers the old prefix and that assistant
		// response. Adjust for a system prompt or tool-schema change since then.
		total := lastUsage.ContextTokens() + trailing + (prefixTokens - lastPrefixTokens)
		if total < 0 {
			total = 0
		}
		messageTokens := total - systemTokens - toolTokens
		if messageTokens < 0 {
			messageTokens = 0
		}
		return ContextSnapshot{
			Tokens:        total,
			SystemTokens:  systemTokens,
			ToolTokens:    toolTokens,
			MessageTokens: messageTokens,
			Source:        "provider usage + estimate",
			Profile:       est.profile().Name,
			Scale:         est.scale(),
		}
	}

	req := est.EstimateRequest(systemPrompt, tools, msgs)
	return ContextSnapshot{
		Tokens:        req.TotalTokens,
		SystemTokens:  req.SystemTokens,
		ToolTokens:    req.ToolTokens,
		MessageTokens: req.MessageTokens,
		Source:        "token estimate",
		Profile:       req.Profile,
		Scale:         req.Scale,
	}
}

// recordContextUsage stores the newest real provider usage as the context
// anchor. assistantIndex is the message index of the response that produced it.
func (e *QueryEngine) recordContextUsage(u Usage, assistantIndex, prefixTokens int) {
	if u.ContextTokens() <= 0 {
		return
	}
	e.mu.Lock()
	copyUsage := u
	e.contextUsage = &copyUsage
	e.contextAssistantIndex = assistantIndex
	e.contextPrefixTokens = prefixTokens
	e.mu.Unlock()
}

func isToolResultMessage(msg types.Message) bool {
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		return false
	}
	for _, block := range blocks {
		if block["type"] == "tool_result" {
			return true
		}
	}
	return false
}

// allowedCompactionCut reports whether messages[cut:] is a valid provider
// sequence. A cut before a tool_result would orphan it from its tool_use, so
// cut points are normal user messages or assistant messages.
func allowedCompactionCut(messages []types.Message, cut int) bool {
	if cut <= 0 || cut >= len(messages) {
		return false
	}
	if messages[cut].Role == "assistant" {
		return true
	}
	return messages[cut].Role == "user" && !isToolResultMessage(messages[cut])
}

// compactMessages carries out deterministic token-budget compaction: it keeps
// the newest valid tail whose tokens plus the summary fit within targetTokens,
// and replaces older messages with a compact structured summary. Valid cut
// points never split a tool_use from its tool_result.
func compactMessages(messages []types.Message, targetTokens, summaryBudget int) ([]types.Message, CompactionStats) {
	return compactMessagesWithEstimator(messages, targetTokens, summaryBudget, DefaultTokenEstimator())
}

func compactMessagesWithEstimator(messages []types.Message, targetTokens, summaryBudget int, est TokenEstimator) ([]types.Message, CompactionStats) {
	beforeTokens := est.EstimateMessages(messages)
	stats := CompactionStats{
		BeforeMessages: len(messages),
		BeforeTokens:   beforeTokens,
		AfterMessages:  len(messages),
		AfterTokens:    beforeTokens,
	}
	if len(messages) <= 1 || targetTokens < minCompactTargetTokens {
		return messages, stats
	}
	if summaryBudget < 64 {
		summaryBudget = 64
	}
	if beforeTokens <= targetTokens {
		return messages, stats
	}

	// Precompute per-message token sizes so each candidate tail can be measured
	// without re-scanning the whole history.
	sizes := make([]int, len(messages))
	for i, msg := range messages {
		sizes[i] = est.EstimateMessages([]types.Message{msg})
	}
	tailTokens := 0
	bestCut := -1
	for i := len(messages) - 1; i > 0; i-- {
		tailTokens += sizes[i]
		if !allowedCompactionCut(messages, i) {
			continue
		}
		if tailTokens+summaryBudget <= targetTokens {
			bestCut = i
		}
	}
	if bestCut < 0 {
		// No cut fit the target. Prefer the latest valid cut (keeping the most
		// recent complete tool sequence) even if it slightly exceeds the target.
		for i := len(messages) - 1; i > 0; i-- {
			if allowedCompactionCut(messages, i) {
				bestCut = i
				break
			}
		}
	}
	if bestCut <= 0 {
		// Emergency cap: a single oversized message (e.g. a 200KB tool_result) has
		// no valid cut point and would wedge the context window.
		capped, changed := capOversizedMessages(messages, targetTokens, est)
		if changed {
			stats.Compacted = true
			stats.AfterMessages = len(capped)
			stats.RemovedMessages = 0
			stats.AfterTokens = est.EstimateMessages(capped)
		}
		return capped, stats
	}

	dropped := messages[:bestCut]
	tail := append([]types.Message(nil), messages[bestCut:]...)
	summary := buildCompactionSummary(dropped, summaryBudget, est)
	summaryMsg := types.Message{Role: "user", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": summary}})}
	var out []types.Message
	if len(tail) > 0 && tail[0].Role == "user" && !isToolResultMessage(tail[0]) {
		// Avoid adjacent user messages: merge the summary into the surviving
		// user message's content blocks.
		out = append(out, mergeUserMessages(summaryMsg, tail[0]))
		out = append(out, tail[1:]...)
	} else {
		out = append(out, summaryMsg)
		out = append(out, tail...)
	}
	stats.Compacted = true
	stats.AfterMessages = len(out)
	stats.RemovedMessages = len(messages) - len(out)
	stats.AfterTokens = est.EstimateMessages(out)
	return out, stats
}

// buildCompactionSummary keeps the earliest dropped message as an anchor and
// fills the remaining token budget with the newest dropped messages, restoring
// chronological order. Workspace state remains authoritative, so the summary
// tells the model to re-read state when exact details are required.
func buildCompactionSummary(dropped []types.Message, maxTokens int, est TokenEstimator) string {
	header := fmt.Sprintf("[context compacted] %d earlier messages were condensed to save context. Workspace state (task, assets, findings, intents) is authoritative; re-run tools if exact details are required.\n", len(dropped))
	remaining := maxTokens - est.EstimateText(header)
	if remaining < 32 {
		return truncateTextToTokens(header, maxTokens, est)
	}

	// Extract and preserve World Graph IDs from raw (pre-truncation) text.
	seenIDs := map[string]bool{}
	var ids []string
	for _, msg := range dropped {
		for _, id := range extractWorldGraphIDs(string(msg.Content)) {
			if !seenIDs[id] {
				seenIDs[id] = true
				ids = append(ids, id)
				if len(ids) >= 40 {
					break
				}
			}
		}
		if len(ids) >= 40 {
			break
		}
	}
	idLine := ""
	if len(ids) > 0 {
		idLine = "- Preserved World Graph IDs: " + strings.Join(ids, ", ")
	}

	// Goal anchor priority: always keep the earliest dropped message, truncating
	// to fit rather than silently dropping it when the budget is tight.
	anchor := ""
	if len(dropped) > 0 {
		anchor = summarizeMessage(dropped[0])
	}
	if anchor != "" {
		anchorTokens := est.EstimateText(anchor)
		if anchorTokens > remaining {
			anchor = truncateTextToTokens(anchor, remaining, est)
			anchorTokens = est.EstimateText(anchor)
		}
		remaining -= anchorTokens
	}
	if idLine != "" {
		idTokens := est.EstimateText(idLine)
		if idTokens > remaining {
			idLine = truncateTextToTokens(idLine, remaining, est)
			idTokens = est.EstimateText(idLine)
		}
		remaining -= idTokens
	}

	var lines []string
	omitted := 0
	for i := len(dropped) - 1; i >= 1; i-- {
		line := summarizeMessage(dropped[i])
		if line == "" || line == anchor {
			continue
		}
		lineTokens := est.EstimateText(line)
		if lineTokens > remaining {
			omitted++
			if len(lines) >= 2 {
				break
			}
			continue
		}
		lines = append(lines, line)
		remaining -= lineTokens
	}
	var b strings.Builder
	b.WriteString(header)
	if anchor != "" {
		b.WriteString(anchor)
		b.WriteByte('\n')
	}
	if idLine != "" {
		b.WriteString(idLine)
		b.WriteByte('\n')
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "- ... %d older message(s) omitted ...\n", omitted)
	}
	for i := len(lines) - 1; i >= 0; i-- {
		b.WriteString(lines[i])
		b.WriteByte('\n')
	}
	return truncateTextToTokens(strings.TrimRight(b.String(), "\n"), maxTokens, est)
}

var worldGraphIDPattern = regexp.MustCompile(`\b(?:evd|fnd|hyp|trf|idn|ast|ses|art)_[a-zA-Z0-9_-]+\b`)

// extractWorldGraphIDs deterministically extracts World Graph identifiers from
// raw message text BEFORE truncation so compaction never loses re-anchorable IDs.
func extractWorldGraphIDs(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range worldGraphIDPattern.FindAllString(text, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
			if len(out) >= 40 {
				break
			}
		}
	}
	return out
}

// capOversizedMessages caps any single message whose token estimate exceeds
// targetTokens by truncating its oversized tool_result content block. This
// prevents a single huge response from permanently wedging the context window.
func capOversizedMessages(messages []types.Message, targetTokens int, est TokenEstimator) ([]types.Message, bool) {
	out := make([]types.Message, len(messages))
	copy(out, messages)
	changed := false
	for i := range out {
		if est.EstimateMessages([]types.Message{out[i]}) <= targetTokens {
			continue
		}
		if capped, ok := capOversizedToolResult(out[i]); ok {
			out[i] = capped
			changed = true
		}
	}
	if !changed {
		return messages, false
	}
	return out, true
}

func capOversizedToolResult(msg types.Message) (types.Message, bool) {
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		return msg, false
	}
	changed := false
	for _, block := range blocks {
		if block["type"] != "tool_result" {
			continue
		}
		content, ok := block["content"].(string)
		if !ok {
			continue
		}
		runes := []rune(content)
		if len(runes) <= 1200 {
			continue
		}
		head := runes
		if len(head) > 400 {
			head = head[:400]
		}
		tail := []rune{}
		if len(runes) > 200 {
			tail = runes[len(runes)-200:]
		}
		capped := string(head) + "\n...\n" + string(tail)
		if ids := extractWorldGraphIDs(content); len(ids) > 0 {
			capped += "\n[world graph ids: " + strings.Join(ids, ", ") + "]"
		}
		capped += "\n[...truncated oversized tool_result during context compaction...]"
		block["content"] = capped
		changed = true
	}
	if !changed {
		return msg, false
	}
	raw, err := json.Marshal(blocks)
	if err != nil {
		return msg, false
	}
	return types.Message{Role: msg.Role, Content: raw}, true
}

func summarizeMessage(msg types.Message) string {
	var blocks []map[string]any
	if err := json.Unmarshal(msg.Content, &blocks); err != nil {
		text := strings.TrimSpace(string(msg.Content))
		if text == "" {
			return ""
		}
		return fmt.Sprintf("- %s: %s", msg.Role, truncateRunes(text, 220))
	}
	parts := make([]string, 0, 2)
	for _, block := range blocks {
		switch block["type"] {
		case "text":
			if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
				parts = append(parts, strings.TrimSpace(text))
			}
		case "tool_use":
			name, _ := block["name"].(string)
			args := ""
			if input, ok := block["input"]; ok {
				if raw, err := json.Marshal(input); err == nil {
					args = string(raw)
				}
			}
			parts = append(parts, fmt.Sprintf("tool_use %s(%s)", name, truncateRunes(args, 160)))
		case "tool_result":
			content := ""
			switch v := block["content"].(type) {
			case string:
				content = v
			default:
				if raw, err := json.Marshal(v); err == nil {
					content = string(raw)
				}
			}
			parts = append(parts, "tool_result: "+truncateRunes(strings.TrimSpace(content), 180))
		case "image":
			parts = append(parts, "[image]")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("- %s: %s", msg.Role, truncateRunes(strings.Join(parts, " | "), 420))
}

func mergeUserMessages(summary, user types.Message) types.Message {
	var summaryBlocks []map[string]any
	var userBlocks []map[string]any
	if err := json.Unmarshal(summary.Content, &summaryBlocks); err != nil {
		return summary
	}
	if err := json.Unmarshal(user.Content, &userBlocks); err != nil {
		return summary
	}
	merged := append(summaryBlocks, userBlocks...)
	return types.Message{Role: "user", Content: mustMarshalJSON(merged)}
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 || utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	return string(runes[:limit]) + "…"
}

// truncateTextToTokens trims text to at most maxTokens under the heuristic
// estimator. It is used as a final guard for summary text.
func truncateTextToTokens(value string, maxTokens int, est TokenEstimator) string {
	if maxTokens <= 0 {
		return ""
	}
	if est.EstimateText(value) <= maxTokens {
		return value
	}
	runes := []rune(value)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if est.EstimateText(string(runes[:mid])) <= maxTokens {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo <= 0 {
		return "…"
	}
	return string(runes[:lo]) + "…"
}

func (e *QueryEngine) budget() contextbudget.Budget {
	return effectiveBudget(e.config.ContextWindowTokens, e.config.ContextReserveTokens, e.config.KeepRecentTokens)
}

// compactContext performs one token-budget compaction pass. maxTargetTokens
// caps the post-compaction message budget; auto-compaction passes 0 to use the
// keepRecentTokens target, while /compact and overflow recovery pass half of
// the current message tokens so explicit compaction still makes progress.
func (e *QueryEngine) compactContext(systemPrompt string, tools []api.ToolDefinition, before ContextSnapshot, maxTargetTokens int) CompactionStats {
	budget := e.budget()
	est := e.tokenEstimator()
	prefixTokens := before.SystemTokens + before.ToolTokens + est.requestOverhead()
	messageLimit := budget.Limit - prefixTokens
	if messageLimit < minMessageTargetTokens {
		messageLimit = minMessageTargetTokens
	}
	// Auto-compaction keeps keepRecentTokens plus a summary budget. Manual
	// /compact and overflow recovery additionally cap the result at half of the
	// current message history so explicit compaction still makes progress on
	// sessions smaller than keepRecentTokens.
	maxAfter := budget.KeepRecent + compactionSummaryMaxTokens
	if maxAfter > messageLimit {
		maxAfter = messageLimit
	}
	if maxTargetTokens > 0 && maxAfter > maxTargetTokens {
		maxAfter = maxTargetTokens
	}
	if maxAfter < minCompactTargetTokens {
		maxAfter = minCompactTargetTokens
	}
	summaryBudget := maxAfter / 6
	if summaryBudget > compactionSummaryMaxTokens {
		summaryBudget = compactionSummaryMaxTokens
	}
	if summaryBudget < 64 {
		summaryBudget = 64
	}
	target := maxAfter
	if target < summaryBudget+minCompactTargetTokens {
		target = summaryBudget + minCompactTargetTokens
	}

	msgs := e.snapshotMessages()
	compacted, msgStats := compactMessagesWithEstimator(msgs, target, summaryBudget, est)
	if !msgStats.Compacted {
		e.mu.Lock()
		e.lastNoProgressMsgs = len(msgs)
		e.mu.Unlock()
		return msgStats
	}
	e.mu.Lock()
	e.lastNoProgressMsgs = 0
	e.mu.Unlock()
	stats := CompactionStats{
		Compacted:       true,
		BeforeMessages:  msgStats.BeforeMessages,
		AfterMessages:   msgStats.AfterMessages,
		RemovedMessages: msgStats.RemovedMessages,
		BeforeTokens:    before.Tokens,
		AfterTokens:     prefixTokens + msgStats.AfterTokens,
	}
	e.recordCompactionStart(before.Tokens, msgStats.BeforeMessages)
	e.mu.Lock()
	e.mutableMessages = compacted
	e.compactionCount++
	e.lastCompaction = stats
	e.contextUsage = nil
	e.contextAssistantIndex = -1
	e.contextPrefixTokens = 0
	e.mu.Unlock()
	e.recordCompactionCommit(compacted, stats)
	return stats
}

// maybeCompact compacts history when the current request would cross the
// token threshold: contextTokens > contextWindow - reserveTokens.
func (e *QueryEngine) maybeCompact(systemPrompt string, tools []api.ToolDefinition) CompactionStats {
	if e.config.DisableCompaction {
		return CompactionStats{}
	}
	budget := e.budget()
	before := e.contextSnapshot(systemPrompt, tools)
	if before.Tokens <= budget.Limit {
		return CompactionStats{}
	}
	// Zero-progress oscillation guard: skip re-estimation when the last attempt
	// removed nothing and no new messages have arrived.
	msgs := e.snapshotMessages()
	e.mu.RLock()
	noProgress := e.lastNoProgressMsgs
	e.mu.RUnlock()
	if noProgress > 0 && len(msgs) <= noProgress {
		return CompactionStats{}
	}
	return e.compactContext(systemPrompt, tools, before, 0)
}

// CompactNow forces a compaction pass (used by /compact and overflow recovery).
// It targets keepRecentTokens + summary rather than waiting for the threshold.
func (e *QueryEngine) CompactNow() CompactionStats {
	e.mu.Lock()
	e.lastNoProgressMsgs = 0
	e.mu.Unlock()
	systemPrompt := e.buildSystemPrompt()
	tools := e.convertToolsForAPI(context.Background())
	before := e.contextSnapshot(systemPrompt, tools)
	msgs := e.snapshotMessages()
	maxTarget := e.tokenEstimator().EstimateMessages(msgs) / 2
	if maxTarget < minCompactTargetTokens {
		maxTarget = minCompactTargetTokens
	}
	return e.compactContext(systemPrompt, tools, before, maxTarget)
}

// ContextStatus reports current token occupancy and the effective budget.
func (e *QueryEngine) ContextStatus() ContextStatus {
	msgs := e.snapshotMessages()
	budget := e.budget()
	systemPrompt := e.buildSystemPrompt()
	tools := e.convertToolsForAPI(context.Background())
	snapshot := e.contextSnapshot(systemPrompt, tools)
	e.mu.RLock()
	compactions := e.compactionCount
	last := e.lastCompaction
	e.mu.RUnlock()
	percent := 0
	if budget.Window > 0 {
		percent = snapshot.Tokens * 100 / budget.Window
	}
	return ContextStatus{
		Messages:         len(msgs),
		Tokens:           snapshot.Tokens,
		WindowTokens:     budget.Window,
		ReserveTokens:    budget.Reserve,
		KeepRecentTokens: budget.KeepRecent,
		LimitTokens:      budget.Limit,
		WindowSource:     e.config.ContextWindowSource,
		TokenProfile:     snapshot.Profile,
		EstimateScale:    snapshot.Scale,
		Percent:          percent,
		SystemTokens:     snapshot.SystemTokens,
		ToolTokens:       snapshot.ToolTokens,
		MessageTokens:    snapshot.MessageTokens,
		Source:           snapshot.Source,
		Compactions:      compactions,
		LastCompaction:   last,
	}
}
