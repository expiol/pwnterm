package memory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/utils"
)

// EvidenceObserver is notified whenever a new evidence record is atomically
// persisted, whether from the live per-tool capture path or the end-of-run
// batch extraction. Hosts use it to surface evidence to the user in real time.
type EvidenceObserver func(EvidenceEntry)

// SetEvidenceObserver registers (or clears, with nil) the live evidence
// observer. It is safe to call at any time.
func (s *Service) SetEvidenceObserver(observer EvidenceObserver) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onEvidence = observer
	s.mu.Unlock()
}

func (s *Service) notifyEvidence(entry EvidenceEntry) {
	s.mu.Lock()
	observer := s.onEvidence
	s.mu.Unlock()
	if observer != nil {
		observer(entry)
	}
}

// RecordToolEvidence saves a single high-signal fact the instant a tool result
// is observed during a run. The save is atomic and idempotent; a newly stored
// entry is returned with ok=true and the live observer is notified.
func (s *Service) RecordToolEvidence(sessionID, turnID, toolName, toolInput, content string, isError bool) (EvidenceEntry, bool, error) {
	if !ValidSessionID(sessionID) || isError || strings.TrimSpace(content) == "" {
		return EvidenceEntry{}, false, nil
	}
	if !isLiveToolEvidence(toolName, toolInput, content) {
		return EvidenceEntry{}, false, nil
	}
	text, redacted := redactSensitive(content)
	if containsSensitive(text) && !redacted {
		return EvidenceEntry{}, false, nil
	}
	evidence := shortEvidenceText(text)
	if evidence == "" {
		return EvidenceEntry{}, false, nil
	}
	target := inferTarget(text)
	if target == "" {
		target = inferTarget(toolInput)
	}
	source := "tool_result"
	if redacted {
		source += ":redacted"
	}
	entry := EvidenceEntry{
		ID:         utils.GenerateUUID(),
		SessionID:  sessionID,
		TurnID:     turnID,
		Source:     source,
		ToolName:   strings.TrimSpace(toolName),
		Title:      evidenceTitle(toolName, evidence),
		Evidence:   evidence,
		Severity:   inferSeverity(text),
		Target:     target,
		Path:       inferPath(text),
		Timestamp:  time.Now().UnixMilli(),
		Confidence: 0.72,
	}
	inserted, err := s.insertEvidenceEntry(context.Background(), entry)
	if err != nil {
		return EvidenceEntry{}, false, err
	}
	if !inserted {
		return EvidenceEntry{}, false, nil
	}
	s.notifyEvidence(entry)
	return entry, true, nil
}

// GenerateEvidenceFromRun performs the end-of-run curation pass: it asks the
// evidence agent (or a local fallback) to summarize the run digest, then
// atomically persists any accepted records not already captured live.
func (s *Service) GenerateEvidenceFromRun(ctx context.Context, req EvidenceExtractionRequest) (EvidenceExtractionResult, error) {
	if s == nil || !s.settings.Enabled || !s.settings.AutoGenerate {
		return EvidenceExtractionResult{}, nil
	}
	if !ValidSessionID(req.SessionID) {
		return EvidenceExtractionResult{}, fmt.Errorf("invalid session id")
	}
	if req.MaxItems <= 0 {
		req.MaxItems = defaultMaxEvidenceItems
	}
	if !hasGroundedFindings(req.Digest) {
		return EvidenceExtractionResult{}, nil
	}
	result := EvidenceExtractionResult{}
	agentConfigured := s.evidenceAgent != nil
	if agentConfigured {
		proposed, err := s.evidenceAgent.ProposeEvidence(ctx, req)
		if err != nil {
			result.Degraded = true
			result.DegradedReason = err.Error()
		} else {
			result = proposed
		}
	}
	if len(result.Items) == 0 && !agentConfigured {
		fallback := fallbackEvidenceProposals(req)
		if len(fallback) > 0 {
			if result.DegradedReason != "" {
				result.DegradedReason = appendReason(result.DegradedReason, "using local evidence fallback")
			}
			result.Items = fallback
		}
	}
	return s.applyEvidenceProposals(ctx, req, result), nil
}

func (s *Service) applyEvidenceProposals(ctx context.Context, req EvidenceExtractionRequest, result EvidenceExtractionResult) EvidenceExtractionResult {
	if !hasGroundedFindings(req.Digest) {
		for _, proposal := range result.Items {
			result.Rejected = append(result.Rejected, rejectEvidenceProposal(proposal, "run has no grounded findings"))
		}
		result.Items = nil
		result.Accepted = nil
		return result
	}
	if err := s.ensureEvidenceSchema(ctx); err != nil {
		result.Degraded = true
		result.DegradedReason = appendReason(result.DegradedReason, err.Error())
		return result
	}
	existing, _ := s.loadEvidenceEntries(ctx, req.SessionID)
	accepted := make([]EvidenceEntry, 0, len(result.Items))
	rejected := make([]EvidenceProposal, 0)
	seen := map[string]bool{}
	for _, item := range existing {
		seen[evidenceIdentity(item)] = true
	}
	limit := nonZero(req.MaxItems, defaultMaxEvidenceItems)
	for _, proposal := range result.Items {
		if len(accepted) >= limit {
			rejected = append(rejected, rejectEvidenceProposal(proposal, "max evidence items reached"))
			continue
		}
		entry, ok, reason := evidenceEntryFromProposal(req, proposal)
		if !ok {
			rejected = append(rejected, rejectEvidenceProposal(proposal, reason))
			continue
		}
		identity := evidenceIdentity(entry)
		if identity == "" || seen[identity] {
			rejected = append(rejected, rejectEvidenceProposal(proposal, "duplicate evidence"))
			continue
		}
		inserted, err := s.insertEvidenceEntry(ctx, entry)
		if err != nil {
			rejected = append(rejected, rejectEvidenceProposal(proposal, err.Error()))
			continue
		}
		seen[identity] = true
		if !inserted {
			// An identical record already existed (e.g. captured live); treat
			// as a dedup rather than a new acceptance.
			rejected = append(rejected, rejectEvidenceProposal(proposal, "duplicate evidence"))
			continue
		}
		accepted = append(accepted, entry)
		s.notifyEvidence(entry)
	}
	result.Accepted = accepted
	result.Rejected = append(result.Rejected, rejected...)
	return result
}

func evidenceEntryFromProposal(req EvidenceExtractionRequest, proposal EvidenceProposal) (EvidenceEntry, bool, string) {
	evidence := compactEvidenceText(proposal.Evidence)
	title := compactEvidenceTitle(proposal.Title)
	if evidence == "" {
		return EvidenceEntry{}, false, "empty evidence"
	}
	if title == "" {
		title = evidenceTitle(proposal.ToolName, evidence)
	}
	evidence, redactedEvidence := redactSensitive(evidence)
	title, redactedTitle := redactSensitive(title)
	target, redactedTarget := redactSensitive(compactEvidenceText(proposal.Target))
	path, redactedPath := redactSensitive(compactEvidenceText(proposal.Path))
	if containsSensitive(evidence) || containsSensitive(title) || containsSensitive(target) || containsSensitive(path) {
		return EvidenceEntry{}, false, "sensitive content"
	}
	confidence := proposal.Confidence
	if confidence <= 0 {
		confidence = 0.7
	}
	if confidence < defaultEvidenceConfidenceMin {
		return EvidenceEntry{}, false, "confidence below threshold"
	}
	if target == "" {
		target = inferTarget(evidence)
	}
	if path == "" {
		path = inferPath(evidence)
	}
	severity := normalizeSeverity(proposal.Severity)
	if severity == "" {
		severity = inferSeverity(evidence)
	}
	source := strings.TrimSpace(proposal.Source)
	lowerSource := strings.ToLower(source)
	if lowerSource == "final_answer" || strings.HasPrefix(lowerSource, "final_answer:") {
		return EvidenceEntry{}, false, "unsupported evidence source"
	}
	if source == "" {
		source = "agent_summary"
	}
	toolName := strings.TrimSpace(proposal.ToolName)
	if redactedEvidence || redactedTitle || redactedTarget || redactedPath {
		source = nonEmpty(source, "agent_summary") + ":redacted"
	}
	return EvidenceEntry{
		ID:         utils.GenerateUUID(),
		SessionID:  req.SessionID,
		TurnID:     req.Digest.TurnID,
		Source:     source,
		ToolName:   toolName,
		Title:      title,
		Evidence:   evidence,
		Severity:   severity,
		Target:     target,
		Path:       path,
		Timestamp:  time.Now().UnixMilli(),
		Confidence: clampFloat(confidence, 0, 1),
	}, true, ""
}
