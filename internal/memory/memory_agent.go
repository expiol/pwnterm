package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
)

const (
	memoryActionUpsert    = "upsert"
	memoryActionSupersede = "supersede"
	memoryActionDelete    = "delete"
	memoryActionIgnore    = "ignore"
)

const (
	defaultMaxMemoryActions      = 8
	defaultMemoryConfidenceFloor = 0.55
	defaultMemoryTimeout         = 20 * time.Second
)

type llmMemoryWriteAgent struct {
	settings Settings
	client   *api.Client
	model    string
}

type summarizerClientConfig struct {
	Provider string
	BaseURL  string
	APIKey   string
	Model    string
}

func newLLMMemoryWriteAgent(settings Settings) *llmMemoryWriteAgent {
	settings = NormalizeSettings(settings)
	config := resolveSummarizerClientConfig(settings)
	settings.SummarizerModel = config.Model
	return &llmMemoryWriteAgent{
		settings: settings,
		model:    config.Model,
		client: api.NewClient(api.Config{
			Provider: config.Provider,
			BaseURL:  config.BaseURL,
			APIKey:   config.APIKey,
			Timeout:  defaultMemoryTimeout,
		}),
	}
}

func resolveSummarizerClientConfig(settings Settings) summarizerClientConfig {
	settings = NormalizeSettings(settings)
	config := summarizerClientConfig{
		Provider: strings.TrimSpace(settings.MainProvider),
		BaseURL:  strings.TrimSpace(settings.MainBaseURL),
		APIKey:   strings.TrimSpace(settings.MainAPIKey),
		Model:    strings.TrimSpace(settings.SummarizerModel),
	}
	switch settings.SummarizerProvider {
	case EmbeddingProviderOllama:
		config.Provider = api.ProviderOpenAI
		config.BaseURL = ollamaOpenAIBaseURL(settings.EmbeddingBaseURL, settings.MainBaseURL)
		config.APIKey = ""
	case EmbeddingProviderOpenAICompatible:
		config.Provider = api.ProviderOpenAI
		config.BaseURL = ""
		config.APIKey = ""
		if strings.EqualFold(strings.TrimSpace(settings.MainProvider), api.ProviderOpenAI) {
			config.BaseURL = strings.TrimSpace(settings.MainBaseURL)
			config.APIKey = strings.TrimSpace(settings.MainAPIKey)
		}
		if baseURL := strings.TrimSpace(settings.EmbeddingBaseURL); baseURL != "" {
			config.BaseURL = strings.TrimRight(baseURL, "/")
			config.APIKey = strings.TrimSpace(settings.EmbeddingAPIKey)
		}
		if config.Model == "" && strings.EqualFold(strings.TrimSpace(settings.MainProvider), api.ProviderOpenAI) {
			config.Model = strings.TrimSpace(settings.MainModel)
		}
	case EmbeddingProviderMain:
		if config.Model == "" {
			config.Model = strings.TrimSpace(settings.MainModel)
		}
	}
	return config
}

func ollamaOpenAIBaseURL(values ...string) string {
	for _, value := range values {
		baseURL := strings.TrimRight(strings.TrimSpace(value), "/")
		if baseURL == "" {
			continue
		}
		if strings.HasSuffix(baseURL, "/v1") {
			return baseURL
		}
		return baseURL + "/v1"
	}
	return "http://127.0.0.1:11434/v1"
}

func (a *llmMemoryWriteAgent) Propose(ctx context.Context, req MemoryExtractionRequest) (MemoryExtractionResult, error) {
	if a == nil || a.client == nil {
		return MemoryExtractionResult{}, fmt.Errorf("memory write agent is not configured")
	}
	model := strings.TrimSpace(a.model)
	if model == "" {
		return MemoryExtractionResult{Degraded: true, DegradedReason: "memory model is not configured"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, defaultMemoryTimeout)
	defer cancel()
	prompt, err := buildMemoryWriterPrompt(req)
	if err != nil {
		return MemoryExtractionResult{}, err
	}
	resp, err := a.client.CreateMessage(ctx, api.MessageRequest{
		Model:     model,
		MaxTokens: 1200,
		Messages: []api.Message{{
			Role:    "user",
			Content: []api.ContentBlock{{Type: "text", Text: prompt}},
		}},
	})
	if err != nil {
		return MemoryExtractionResult{Degraded: true, DegradedReason: err.Error()}, nil
	}
	text := responseTextFromBlocks(resp.Content)
	actions, err := parseMemoryActions(text)
	if err != nil {
		return MemoryExtractionResult{Degraded: true, DegradedReason: err.Error()}, nil
	}
	return MemoryExtractionResult{Actions: actions}, nil
}

func buildMemoryWriterPrompt(req MemoryExtractionRequest) (string, error) {
	payload := map[string]any{
		"session_id":         req.SessionID,
		"cwd":                req.Cwd,
		"run_digest":         req.Digest,
		"human_rules":        req.Rules.Text,
		"existing_memories":  req.ExistingMemories,
		"max_actions":        nonZero(req.MaxActions, defaultMaxMemoryActions),
		"allowed_categories": []string{MemoryUserPreference, MemoryTaskDecision, MemorySecurityFinding, MemoryWorkflowState, MemoryEnvironmentFact},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return `You are the background memory writer for a coding/security agent.

Decide whether the compact run digest contains durable session memory worth saving.
Write memories as small atomic facts, not broad summaries.

	Return STRICT JSON only:
{"actions":[{"action":"upsert|supersede|delete|ignore","id":"","scope":"session|project|global","category":"","text":"","evidence":"","confidence":0.0,"supersedesId":"","tags":[],"reason":""}]}

Allowed categories:
- user_preference: user preferences or durable constraints
- task_decision: adopted technical approach or important conclusion
- security_finding: confirmed security fact
- workflow_state: unfinished state needed next time
- environment_fact: stable project/target/tool/config fact

	Selection rules:
	- Prefer 0-8 independent actions; one reusable fact per action.
	- Extract concrete findings from a final report instead of saving "the project was reviewed" summaries.
	- Use session scope for short-lived workflow state, project scope for repository/target facts and findings, and global scope only for explicit user preferences.
	- For security_finding, include the concrete target/file/path, observed behavior, and risk when known.
- For workflow_state, include the exact next step or blocker.
- For user_preference, require explicit user wording or a human rule.
- Use supersede when replacing an existing memory with the same meaning.
- Return ignore when there are no stable, evidenced, future-useful facts.

Do not save raw source dumps, raw tool output, temporary command noise, secrets, speculative claims, or generic conversation summaries.
Keep text under 420 chars and evidence under 220 chars. Evidence must be a short supporting phrase from the digest.

Input:
` + string(data), nil
}

func parseMemoryActions(text string) ([]MemoryWriteAction, error) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)
	var parsed struct {
		Actions []MemoryWriteAction `json:"actions"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		return nil, fmt.Errorf("parse memory proposal JSON: %w", err)
	}
	return parsed.Actions, nil
}

func (s *Service) GenerateMemoriesFromRun(ctx context.Context, req MemoryExtractionRequest) (MemoryExtractionResult, error) {
	if s == nil || !s.settings.Enabled || !s.settings.AutoGenerate {
		return MemoryExtractionResult{}, nil
	}
	if !ValidSessionID(req.SessionID) {
		return MemoryExtractionResult{}, fmt.Errorf("invalid session id")
	}
	if req.MaxActions <= 0 {
		req.MaxActions = defaultMaxMemoryActions
	}
	if len(req.ExistingMemories) == 0 && s.store != nil {
		memories, _ := s.store.ListMemories(ctx, req.SessionID)
		req.ExistingMemories = memories
	}
	result := MemoryExtractionResult{}
	if s.memoryAgent != nil {
		proposed, err := s.memoryAgent.Propose(ctx, req)
		if err != nil {
			result.Degraded = true
			result.DegradedReason = err.Error()
		} else {
			result = proposed
		}
	}
	return s.applyMemoryWriteActions(ctx, req, result), nil
}

// retireMemory soft-deletes a memory and removes its search-index entries so a
// superseded or deleted record neither surfaces in retrieval nor pollutes the
// vector/lexical top-k.
func (s *Service) retireMemory(ctx context.Context, id string) {
	if s == nil || strings.TrimSpace(id) == "" {
		return
	}
	if s.store != nil {
		_ = s.store.DeleteMemory(ctx, id)
	}
	if s.indexer != nil {
		_ = s.indexer.DeleteMemoryIndex(ctx, id)
	}
}

func (s *Service) applyMemoryWriteActions(ctx context.Context, req MemoryExtractionRequest, result MemoryExtractionResult) MemoryExtractionResult {
	batchID := "agent-" + time.Now().Format("20060102150405.000000000")
	s.auditMemoryProposal(ctx, batchID, result)
	accepted := make([]Entry, 0, len(result.Actions))
	rejected := make([]MemoryWriteAction, 0)
	limit := nonZero(req.MaxActions, defaultMaxMemoryActions)
	for _, action := range result.Actions {
		if len(accepted) >= limit {
			rejected = append(rejected, withRejectReason(action, "max actions reached"))
			continue
		}
		switch strings.ToLower(strings.TrimSpace(action.Action)) {
		case memoryActionIgnore, "":
			continue
		case memoryActionDelete:
			if action.ID != "" {
				s.retireMemory(ctx, action.ID)
			}
			continue
		case memoryActionUpsert, memoryActionSupersede:
		default:
			rejected = append(rejected, withRejectReason(action, "unsupported action"))
			continue
		}
		entry, ok, reason := s.entryFromMemoryAction(req, action)
		if !ok {
			rejected = append(rejected, withRejectReason(action, reason))
			continue
		}
		entry = s.mergeDuplicateMemory(ctx, req, entry)
		if stored, err := s.UpsertMemory(ctx, entry, batchID); err == nil {
			accepted = append(accepted, stored)
			// Retire the memory this action explicitly supersedes so stale,
			// conflicting records do not linger in storage or search.
			if action.SupersedesID != "" && action.SupersedesID != stored.ID {
				s.retireMemory(ctx, action.SupersedesID)
			}
		} else {
			rejected = append(rejected, withRejectReason(action, err.Error()))
		}
	}
	result.Accepted = accepted
	result.Rejected = append(result.Rejected, rejected...)
	s.auditAcceptedRejected(ctx, batchID, accepted, result.Rejected)
	return result
}

func (s *Service) auditMemoryProposal(ctx context.Context, batchID string, result MemoryExtractionResult) {
	if s == nil || s.db == nil {
		return
	}
	now := time.Now().UnixMilli()
	if result.Degraded || strings.TrimSpace(result.DegradedReason) != "" {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, action, detail, created_at) VALUES(?, 'proposal_degraded', ?, ?)`, batchID, RedactSensitiveText(result.DegradedReason), now)
	}
	if len(result.Actions) == 0 {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, action, detail, created_at) VALUES(?, 'proposal_empty', '', ?)`, batchID, now)
		return
	}
	data, err := json.Marshal(result.Actions)
	if err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, action, detail, created_at) VALUES(?, 'proposal', ?, ?)`, batchID, compactAuditText(RedactSensitiveText(string(data))), now)
}

func (s *Service) auditAcceptedRejected(ctx context.Context, batchID string, accepted []Entry, rejected []MemoryWriteAction) {
	if s == nil || s.db == nil {
		return
	}
	now := time.Now().UnixMilli()
	for _, entry := range accepted {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, memory_id, action, detail, created_at) VALUES(?, ?, 'accepted', ?, ?)`, batchID, entry.ID, RedactSensitiveText(entry.Text), now)
	}
	for _, action := range rejected {
		data, err := json.Marshal(action)
		if err != nil {
			continue
		}
		_, _ = s.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, action, detail, created_at) VALUES(?, 'rejected', ?, ?)`, batchID, compactAuditText(RedactSensitiveText(string(data))), now)
	}
}

func (s *Service) mergeDuplicateMemory(ctx context.Context, req MemoryExtractionRequest, entry Entry) Entry {
	memories := req.ExistingMemories
	if len(memories) == 0 && s != nil && s.store != nil {
		memories, _ = s.store.ListMemories(ctx, req.SessionID)
	}
	normalizedText := normalizeMemoryIdentity(entry.Text)
	for _, existing := range memories {
		if existing.SourceSessionID != req.SessionID || existing.Category != entry.Category {
			continue
		}
		if normalizeMemoryIdentity(existing.Text) != normalizedText {
			continue
		}
		entry.ID = existing.ID
		entry.CreatedAt = existing.CreatedAt
		entry.SupersedesID = existing.SupersedesID
		if entry.Confidence < existing.Confidence {
			entry.Confidence = existing.Confidence
		}
		return entry
	}
	return entry
}

func normalizeMemoryIdentity(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}

func compactAuditText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 1000 {
		return string(runes[:1000]) + "..."
	}
	return text
}

func (s *Service) entryFromMemoryAction(req MemoryExtractionRequest, action MemoryWriteAction) (Entry, bool, string) {
	category := strings.TrimSpace(action.Category)
	if !validMemoryCategory(category) {
		return Entry{}, false, "invalid category"
	}
	if action.Confidence < defaultMemoryConfidenceFloor {
		return Entry{}, false, "confidence below threshold"
	}
	text := compactMemoryText(action.Text)
	if strings.TrimSpace(text) == "" {
		return Entry{}, false, "empty text"
	}
	evidence := compactEvidenceText(action.Evidence)
	text, redactedText := redactSensitive(text)
	evidence, redactedEvidence := redactSensitive(evidence)
	if containsSensitive(text) || containsSensitive(evidence) {
		return Entry{}, false, "sensitive content"
	}
	status := ""
	if redactedText || redactedEvidence {
		status = "redacted"
	}
	return Entry{
		ID:              strings.TrimSpace(action.ID),
		Scope:           inferMemoryScope(action.Scope, category, req.Cwd),
		Category:        category,
		Text:            text,
		Evidence:        evidence,
		Confidence:      clampFloat(action.Confidence, 0, 1),
		SourceSessionID: req.SessionID,
		SourceTurnID:    req.Digest.TurnID,
		Cwd:             req.Cwd,
		Tags:            action.Tags,
		SupersedesID:    action.SupersedesID,
		RedactionStatus: status,
	}, true, ""
}

func inferMemoryScope(scope, category, cwd string) string {
	trimmed := strings.TrimSpace(scope)
	if trimmed != "" {
		normalized := normalizeMemoryScope(trimmed)
		if normalized == MemoryScopeProject && strings.TrimSpace(cwd) == "" {
			return MemoryScopeSession
		}
		return normalized
	}
	switch category {
	case MemoryUserPreference:
		return MemoryScopeGlobal
	case MemoryWorkflowState:
		return MemoryScopeSession
	case MemoryTaskDecision, MemorySecurityFinding, MemoryEnvironmentFact:
		if strings.TrimSpace(cwd) != "" {
			return MemoryScopeProject
		}
	}
	return MemoryScopeSession
}

func normalizeMemoryScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case MemoryScopeSession, MemoryScopeProject, MemoryScopeGlobal:
		return strings.ToLower(strings.TrimSpace(scope))
	default:
		return MemoryScopeSession
	}
}

func validMemoryCategory(category string) bool {
	switch category {
	case MemoryUserPreference, MemoryTaskDecision, MemorySecurityFinding, MemoryWorkflowState, MemoryEnvironmentFact:
		return true
	default:
		return false
	}
}

func withRejectReason(action MemoryWriteAction, reason string) MemoryWriteAction {
	action.Reason = appendReason(action.Reason, reason)
	return action
}

func responseTextFromBlocks(blocks []api.ContentBlock) string {
	var b strings.Builder
	for _, block := range blocks {
		if block.Text != "" {
			b.WriteString(block.Text)
		}
		if text, ok := block.Content.(string); ok {
			b.WriteString(text)
		}
	}
	return strings.TrimSpace(b.String())
}

func nonZero(value, fallback int) int {
	if value == 0 {
		return fallback
	}
	return value
}
