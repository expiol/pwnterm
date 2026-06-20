package state

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

const (
	GoalModeKeyword = "keyword"
	GoalModeRegex   = "regex"
	GoalModeCommand = "command"
)

const defaultMaxGoalBlocks = 3

// Goal stores the active stop condition for goal mode.
type Goal struct {
	Text      string `json:"text"`
	Mode      string `json:"mode"`
	Pattern   string `json:"pattern,omitempty"`
	Command   string `json:"command,omitempty"`
	MaxBlocks int    `json:"maxBlocks,omitempty"`
}

// GoalEvaluation describes whether a stop should be blocked.
type GoalEvaluation struct {
	Block  bool
	Reason string
	Goal   Goal
}

// GoalManager owns the current persistent goal and its stop guard counter.
type GoalManager struct {
	mu          sync.Mutex
	current     *Goal
	blockCounts map[string]int
}

// NewGoalManager creates an empty goal manager.
func NewGoalManager() *GoalManager {
	return &GoalManager{blockCounts: make(map[string]int)}
}

// Set installs a goal, normalizing empty fields.
func (m *GoalManager) Set(goal Goal) Goal {
	m.mu.Lock()
	defer m.mu.Unlock()

	goal.Text = strings.TrimSpace(goal.Text)
	goal.Mode = strings.TrimSpace(goal.Mode)
	goal.Pattern = strings.TrimSpace(goal.Pattern)
	goal.Command = strings.TrimSpace(goal.Command)
	if goal.Mode == "" {
		goal.Mode = GoalModeKeyword
	}
	if goal.Pattern == "" && goal.Mode != GoalModeCommand {
		goal.Pattern = goal.Text
	}
	if goal.MaxBlocks <= 0 {
		goal.MaxBlocks = defaultMaxGoalBlocks
	}
	m.current = &goal
	m.blockCounts = make(map[string]int)
	return goal
}

// SetText installs a keyword goal from free text.
func (m *GoalManager) SetText(text string) Goal {
	return m.Set(Goal{Text: text, Mode: GoalModeKeyword, Pattern: text})
}

// Clear removes the active goal.
func (m *GoalManager) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.current = nil
	m.blockCounts = make(map[string]int)
}

// Current returns a copy of the active goal.
func (m *GoalManager) Current() (Goal, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return Goal{}, false
	}
	return *m.current, true
}

// ShouldBlockStop evaluates the active goal against the transcript text.
func (m *GoalManager) ShouldBlockStop(ctx context.Context, sessionID, transcript string) GoalEvaluation {
	m.mu.Lock()
	goalPtr := m.current
	if goalPtr == nil {
		m.mu.Unlock()
		return GoalEvaluation{}
	}
	goal := *goalPtr
	m.mu.Unlock()

	satisfied, reason := evaluateGoal(ctx, goal, transcript)
	if satisfied {
		m.Clear()
		return GoalEvaluation{Block: false, Goal: goal}
	}
	if reason == "" {
		reason = "goal condition is not satisfied"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blockCounts == nil {
		m.blockCounts = make(map[string]int)
	}
	if sessionID == "" {
		sessionID = "default"
	}
	m.blockCounts[sessionID]++
	count := m.blockCounts[sessionID]
	limit := goal.MaxBlocks
	if limit <= 0 {
		limit = defaultMaxGoalBlocks
	}
	if count > limit {
		m.current = nil
		delete(m.blockCounts, sessionID)
		return GoalEvaluation{
			Block:  false,
			Goal:   goal,
			Reason: fmt.Sprintf("goal stop guard reached %d consecutive blocks; goal cleared", limit),
		}
	}
	return GoalEvaluation{
		Block:  true,
		Goal:   goal,
		Reason: fmt.Sprintf("%s (%d/%d)", reason, count, limit),
	}
}

func evaluateGoal(ctx context.Context, goal Goal, transcript string) (bool, string) {
	switch goal.Mode {
	case GoalModeRegex:
		pattern := goal.Pattern
		if pattern == "" {
			pattern = goal.Text
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return false, "invalid goal regex: " + err.Error()
		}
		if re.MatchString(transcript) {
			return true, ""
		}
		return false, "regex did not match transcript"
	case GoalModeCommand:
		if goal.Command == "" {
			return false, "goal command is empty"
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", goal.Command)
		cmd.Stdin = strings.NewReader(transcript)
		if err := cmd.Run(); err != nil {
			return false, "goal command exited non-zero"
		}
		return true, ""
	default:
		pattern := goal.Pattern
		if pattern == "" {
			pattern = goal.Text
		}
		if pattern == "" {
			return true, ""
		}
		if strings.Contains(strings.ToLower(transcript), strings.ToLower(pattern)) {
			return true, ""
		}
		return false, "keyword not found in transcript"
	}
}

// GoalContinuationPrompt is injected when goal mode blocks a stop.
func GoalContinuationPrompt(eval GoalEvaluation) string {
	goalText := strings.TrimSpace(eval.Goal.Text)
	if goalText == "" {
		goalText = strings.TrimSpace(eval.Goal.Pattern)
	}
	return fmt.Sprintf(`Goal mode stop check blocked completion. Continue the loop until the goal is satisfied.

Goal: %s
Reason: %s

Loop instructions:
1. Re-evaluate the latest evidence and identify the smallest next action that can move the goal forward.
2. Use tools to inspect, change, or verify as appropriate for that next action.
3. After each action, compare the observed result against the goal.
4. Do not provide a final summary or stop again until there is concrete evidence that the goal is satisfied, a real external blocker prevents progress, or the user clears the goal.`, goalText, eval.Reason)
}

// TranscriptFromJSONMessages extracts readable text from internal message JSON.
func TranscriptFromJSONMessages(messages []json.RawMessage) string {
	var b strings.Builder
	for _, raw := range messages {
		if len(raw) == 0 {
			continue
		}
		var blocks []map[string]any
		if err := json.Unmarshal(raw, &blocks); err == nil {
			for _, block := range blocks {
				if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
					b.WriteString(text)
					b.WriteByte('\n')
				}
				if content, ok := block["content"].(string); ok && strings.TrimSpace(content) != "" {
					b.WriteString(content)
					b.WriteByte('\n')
				}
			}
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err == nil && strings.TrimSpace(value) != "" {
			b.WriteString(value)
			b.WriteByte('\n')
			continue
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String()
}
