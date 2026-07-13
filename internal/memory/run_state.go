package memory

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"autopentest-go/internal/utils"
)

const (
	ObservationUserRequest     = "user_request"
	ObservationAssistantText   = "assistant_text"
	ObservationToolCall        = "tool_call"
	ObservationToolResult      = "tool_result"
	ObservationSecurityFinding = "security_finding"
	ObservationDecision        = "decision"
	ObservationFinalAnswer     = "final_answer"
	ObservationError           = "error"
)

type inMemoryTaskRunManager struct {
	mu       sync.Mutex
	counter  TokenCounter
	runs     map[string]*taskRunState
	maxItems int
}

type taskRunState struct {
	run          TaskRun
	observations []RunObservation
	finalAnswer  string
}

func newTaskRunMemoryManager(counter TokenCounter) *inMemoryTaskRunManager {
	if counter == nil {
		counter = roughTokenCounter{}
	}
	return &inMemoryTaskRunManager{
		counter:  counter,
		runs:     make(map[string]*taskRunState),
		maxItems: 12,
	}
}

func (m *inMemoryTaskRunManager) StartRun(_ context.Context, req StartRunRequest) (TaskRun, error) {
	if !ValidSessionID(req.SessionID) {
		return TaskRun{}, fmt.Errorf("invalid session id")
	}
	now := time.Now().UnixMilli()
	run := TaskRun{
		ID:        utils.GenerateUUID(),
		SessionID: req.SessionID,
		TurnID:    strings.TrimSpace(req.TurnID),
		Goal:      compactMemoryText(req.Goal),
		Cwd:       strings.TrimSpace(req.Cwd),
		Mode:      strings.TrimSpace(req.Mode),
		StartedAt: now,
		UpdatedAt: now,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs[run.ID] = &taskRunState{run: run}
	return run, nil
}

// normalizeObservation trims and timestamps an observation in place, returning
// the normalized copy. Shared by the in-memory and persistent managers so both
// store identical records.
func normalizeObservation(obs RunObservation) RunObservation {
	obs.Text = compactObservationText(obs.Text)
	obs.ToolInput = compactObservationText(obs.ToolInput)
	if obs.Timestamp <= 0 {
		obs.Timestamp = time.Now().UnixMilli()
	}
	return obs
}

func (m *inMemoryTaskRunManager) AddObservation(_ context.Context, runID string, obs RunObservation) error {
	if strings.TrimSpace(runID) == "" {
		return fmt.Errorf("run id is required")
	}
	obs = normalizeObservation(obs)
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.runs[runID]
	if state == nil {
		return fmt.Errorf("task run not found")
	}
	state.observations = append(state.observations, obs)
	state.run.UpdatedAt = obs.Timestamp
	if obs.Type == ObservationFinalAnswer {
		state.finalAnswer = obs.Text
	}
	return nil
}

// has reports whether a run is present in the cache.
func (m *inMemoryTaskRunManager) has(runID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.runs[runID]
	return ok
}

// hydrate seeds the cache with a run and its observations loaded from durable
// storage, so digest building can proceed after a restart.
func (m *inMemoryTaskRunManager) hydrate(run TaskRun, observations []RunObservation, finalAnswer string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs[run.ID] = &taskRunState{
		run:          run,
		observations: append([]RunObservation(nil), observations...),
		finalAnswer:  finalAnswer,
	}
}

func (m *inMemoryTaskRunManager) BuildDigest(_ context.Context, runID string) (TaskRunDigest, error) {
	m.mu.Lock()
	state := m.runs[runID]
	if state == nil {
		m.mu.Unlock()
		return TaskRunDigest{}, fmt.Errorf("task run not found")
	}
	run := state.run
	observations := append([]RunObservation(nil), state.observations...)
	finalAnswer := state.finalAnswer
	m.mu.Unlock()
	digest := TaskRunDigest{
		RunID:        run.ID,
		SessionID:    run.SessionID,
		TurnID:       run.TurnID,
		Goal:         run.Goal,
		FinalAnswer:  compactMemoryText(finalAnswer),
		ObservationN: len(observations),
		UpdatedAt:    run.UpdatedAt,
	}
	for _, obs := range observations {
		text := strings.TrimSpace(obs.Text)
		if text == "" {
			continue
		}
		switch obs.Type {
		case ObservationUserRequest:
			if digest.Goal == "" {
				digest.Goal = compactMemoryText(text)
			}
		case ObservationAssistantText:
			addDigestItem(&digest.Plan, text, m.maxItems)
		case ObservationToolCall:
			addDigestItem(&digest.Checked, compactToolSummary(obs), m.maxItems)
		case ObservationToolResult:
			addDigestItem(&digest.Checked, compactToolSummary(obs), m.maxItems)
			if isRetainableToolEvidence(obs.ToolName, obs.ToolInput, obs.Text) {
				addDigestItem(&digest.Findings, shortEvidenceText(obs.Text), m.maxItems)
			}
		case ObservationSecurityFinding:
			addDigestItem(&digest.Findings, text, m.maxItems)
		case ObservationDecision:
			addDigestItem(&digest.Decisions, text, m.maxItems)
		case ObservationError:
			addDigestItem(&digest.Blockers, text, m.maxItems)
		case ObservationFinalAnswer:
			digest.FinalAnswer = compactMemoryText(text)
		}
	}
	if len(digest.NextSteps) == 0 && len(digest.Plan) > 0 {
		addDigestItem(&digest.NextSteps, digest.Plan[len(digest.Plan)-1], 3)
	}
	redactDigestFields(&digest)
	digest.Text = formatRunDigest(digest)
	digest.TokenEstimate = m.counter.CountText(digest.Text)
	return digest, nil
}

func (m *inMemoryTaskRunManager) CompleteRun(ctx context.Context, runID string, finalAnswer string) error {
	if strings.TrimSpace(finalAnswer) != "" {
		_ = m.AddObservation(ctx, runID, RunObservation{Type: ObservationFinalAnswer, Role: "assistant", Text: finalAnswer})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.runs[runID]
	if state == nil {
		return fmt.Errorf("task run not found")
	}
	state.run.Completed = true
	state.run.UpdatedAt = time.Now().UnixMilli()
	return nil
}

func addDigestItem(items *[]string, text string, limit int) {
	text = compactObservationText(text)
	if text == "" {
		return
	}
	for _, item := range *items {
		if strings.EqualFold(item, text) {
			return
		}
	}
	*items = append(*items, text)
	if limit > 0 && len(*items) > limit {
		*items = (*items)[len(*items)-limit:]
	}
}

func compactToolSummary(obs RunObservation) string {
	prefix := strings.TrimSpace(obs.ToolName)
	if prefix == "" {
		prefix = "tool"
	}
	text := obs.Text
	if text == "" {
		text = obs.ToolInput
	}
	if looksLikeRawToolDump(text) {
		if strings.TrimSpace(obs.ToolInput) != "" {
			return prefix + ": raw output omitted; input " + compactObservationText(obs.ToolInput)
		}
		return prefix + ": raw output omitted"
	}
	return prefix + ": " + compactObservationText(text)
}

func compactObservationText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 360 {
		return string(runes[:360]) + "..."
	}
	return text
}

func formatRunDigest(d TaskRunDigest) string {
	var b strings.Builder
	b.WriteString("<run_state>\n")
	writeDigestLine(&b, "goal", d.Goal)
	writeDigestList(&b, "plan", d.Plan)
	writeDigestList(&b, "checked", d.Checked)
	writeDigestList(&b, "findings", d.Findings)
	writeDigestList(&b, "decisions", d.Decisions)
	writeDigestList(&b, "blockers", d.Blockers)
	writeDigestList(&b, "next_steps", d.NextSteps)
	writeDigestLine(&b, "final_answer", d.FinalAnswer)
	b.WriteString("</run_state>")
	return b.String()
}

func writeDigestLine(b *strings.Builder, label, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	b.WriteString(label)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\n")
}

func writeDigestList(b *strings.Builder, label string, values []string) {
	if len(values) == 0 {
		return
	}
	b.WriteString(label)
	b.WriteString(":\n")
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		b.WriteString("- ")
		b.WriteString(value)
		b.WriteString("\n")
	}
}
