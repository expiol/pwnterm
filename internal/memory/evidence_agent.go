package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"autopentest-go/internal/api"
)

const (
	defaultMaxEvidenceItems      = 6
	defaultEvidenceConfidenceMin = 0.6
)

func (a *llmMemoryWriteAgent) ProposeEvidence(ctx context.Context, req EvidenceExtractionRequest) (EvidenceExtractionResult, error) {
	if a == nil || a.client == nil {
		return EvidenceExtractionResult{}, fmt.Errorf("evidence write agent is not configured")
	}
	model := strings.TrimSpace(a.model)
	if model == "" {
		return EvidenceExtractionResult{Degraded: true, DegradedReason: "evidence model is not configured"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, defaultMemoryTimeout)
	defer cancel()
	prompt, err := buildEvidenceWriterPrompt(req)
	if err != nil {
		return EvidenceExtractionResult{}, err
	}
	resp, err := a.client.CreateMessage(ctx, api.MessageRequest{
		Model:     model,
		MaxTokens: 900,
		Messages: []api.Message{{
			Role:    "user",
			Content: []api.ContentBlock{{Type: "text", Text: prompt}},
		}},
	})
	if err != nil {
		return EvidenceExtractionResult{Degraded: true, DegradedReason: err.Error()}, nil
	}
	items, err := parseEvidenceProposals(responseTextFromBlocks(resp.Content))
	if err != nil {
		return EvidenceExtractionResult{Degraded: true, DegradedReason: err.Error()}, nil
	}
	return EvidenceExtractionResult{Items: items}, nil
}

func buildEvidenceWriterPrompt(req EvidenceExtractionRequest) (string, error) {
	payload := map[string]any{
		"session_id":  req.SessionID,
		"cwd":         req.Cwd,
		"run_digest":  req.Digest,
		"human_rules": req.Rules.Text,
		"max_items":   nonZero(req.MaxItems, defaultMaxEvidenceItems),
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return `You are the evidence curator for a security-testing agent.

Extract only useful, user-visible evidence from the compact run digest.
Evidence records should be concise facts that help a user understand what was proven, ruled out, or should be retained for a report.

Return STRICT JSON only:
{"items":[{"title":"","evidence":"","severity":"critical|high|medium|low|info","target":"","path":"","toolName":"","source":"agent_summary","confidence":0.0}]}

Selection rules:
- Prefer 0-6 records; merge repeated commands and noisy scans into one record.
- Save confirmed findings, important exposed services, unauthenticated information disclosure, auth/token enforcement, notable negative validation, and target metadata if it affects assessment.
- Evidence must be a short summarized observation, not a raw command transcript.
- Do not save wordlists, source-code snippets, path dictionaries, repeated 401 catch-all noise, speculative exploit ideas, secrets, or generic planning.
- Use severity info for validation facts or negative findings.
- Include target/path/toolName when known.
- Keep title under 80 chars and evidence under 260 chars.

Input:
` + string(data), nil
}

func parseEvidenceProposals(text string) ([]EvidenceProposal, error) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)
	var parsed struct {
		Items []EvidenceProposal `json:"items"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		return nil, fmt.Errorf("parse evidence proposal JSON: %w", err)
	}
	return parsed.Items, nil
}

func fallbackEvidenceProposals(req EvidenceExtractionRequest) []EvidenceProposal {
	limit := nonZero(req.MaxItems, defaultMaxEvidenceItems)
	items := make([]EvidenceProposal, 0, limit)
	for _, finding := range req.Digest.Findings {
		if len(items) >= limit {
			break
		}
		addFallbackEvidenceProposal(&items, finding, "tool finding", "tool_result", limit)
	}
	secondary := append([]string{}, req.Digest.Checked...)
	secondary = append(secondary, req.Digest.Decisions...)
	secondary = append(secondary, req.Digest.Blockers...)
	for _, text := range secondary {
		if len(items) >= limit {
			break
		}
		if !hasUsefulEvidenceSignal(text) {
			continue
		}
		addFallbackEvidenceProposal(&items, text, "validated fact", "run_digest", limit)
	}
	if len(items) < limit && hasUsefulEvidenceSignal(req.Digest.FinalAnswer) {
		addFallbackEvidenceProposal(&items, req.Digest.FinalAnswer, "assessment summary", "final_answer", limit)
	}
	return items
}

func addFallbackEvidenceProposal(items *[]EvidenceProposal, text, titlePrefix, source string, limit int) {
	text = strings.TrimSpace(text)
	if text == "" || looksLikeRawToolDump(text) || looksLikeSourceOrKeywordList("", text) {
		return
	}
	evidence := compactEvidenceText(text)
	if evidence == "" {
		return
	}
	normalized := normalizeEvidenceIdentity(evidence)
	for _, item := range *items {
		if normalizeEvidenceIdentity(item.Evidence) == normalized {
			return
		}
	}
	*items = append(*items, EvidenceProposal{
		Title:      compactEvidenceTitle(titlePrefix + ": " + evidence),
		Evidence:   evidence,
		Severity:   inferSeverity(evidence),
		Target:     inferTarget(evidence),
		Path:       inferPath(evidence),
		Source:     source,
		Confidence: 0.68,
	})
	if limit > 0 && len(*items) > limit {
		*items = (*items)[:limit]
	}
}
