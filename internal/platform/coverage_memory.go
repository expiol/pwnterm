package platform

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ProbeEndpoint summarizes captured HTTP traffic for one method+host+path.
// Query strings are deliberately excluded: the memory is about tested
// endpoints, and query values can contain payloads or secrets.
type ProbeEndpoint struct {
	Method         string      `json:"method"`
	Host           string      `json:"host"`
	Path           string      `json:"path"`
	Count          int         `json:"count"`
	StatusCounts   map[int]int `json:"statusCounts,omitempty"`
	LastStatus     int         `json:"lastStatus,omitempty"`
	LastTrafficID  string      `json:"lastTrafficId,omitempty"`
	LastObservedAt time.Time   `json:"lastObservedAt,omitempty"`
}

// FactMemory is a compact projection of a durable graph fact, carried into new
// sessions so a fresh conversation does not lose confirmed observations.
type FactMemory struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail,omitempty"`
	Trust       string    `json:"trust,omitempty"`
	EvidenceRef string    `json:"evidenceRef,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt,omitempty"`
}

// CoverageMemory is a compact, durable view of what has already been probed on
// an engagement. Prior includes traffic from earlier runs; Current includes
// traffic created since the active run started (when it can be resolved).
type CoverageMemory struct {
	PriorTotal       int             `json:"priorTotal"`
	PriorEndpoints   int             `json:"priorEndpoints"`
	PriorTop         []ProbeEndpoint `json:"priorTop,omitempty"`
	CurrentTotal     int             `json:"currentTotal"`
	CurrentEndpoints int             `json:"currentEndpoints"`
	CurrentTop       []ProbeEndpoint `json:"currentTop,omitempty"`
	FactCount        int             `json:"factCount"`
	RecentFacts      []FactMemory    `json:"recentFacts,omitempty"`
	MemoryNotes      []MemoryNote    `json:"memoryNotes,omitempty"`
	PriorRunID       string          `json:"priorRunId,omitempty"`
	PriorRunStatus   string          `json:"priorRunStatus,omitempty"`
	PriorRunSummary  string          `json:"priorRunSummary,omitempty"`
}

// BuildCoverageMemory groups stored traffic for taskID into prior-run and
// current-run endpoint summaries. currentRunID may be empty; in that case all
// traffic is treated as prior memory. maxEndpoints caps each top list.
func (s *Store) BuildCoverageMemory(ctx context.Context, taskID, currentRunID string, maxEndpoints int) (CoverageMemory, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return CoverageMemory{}, nil
	}
	if maxEndpoints <= 0 {
		maxEndpoints = 6
	}
	if maxEndpoints > 12 {
		maxEndpoints = 12
	}
	var runStart time.Time
	if rid := strings.TrimSpace(currentRunID); rid != "" {
		if run, err := s.GetRun(ctx, rid); err == nil {
			runStart = run.CreatedAt
		}
	}
	rows, err := s.ListTrafficAll(ctx, taskID, 10000)
	if err != nil {
		return CoverageMemory{}, err
	}
	priorGroups := map[string]*ProbeEndpoint{}
	currentGroups := map[string]*ProbeEndpoint{}
	out := CoverageMemory{}
	for _, tr := range rows {
		method := strings.ToUpper(strings.TrimSpace(tr.Method))
		if method == "" {
			method = "GET"
		}
		host := strings.ToLower(strings.TrimSpace(tr.Host))
		path := strings.TrimSpace(tr.Path)
		if host == "" || path == "" {
			if parsed, perr := url.Parse(strings.TrimSpace(tr.URL)); perr == nil {
				if host == "" {
					host = strings.ToLower(parsed.Host)
				}
				if path == "" {
					path = parsed.Path
				}
			}
		}
		if path == "" {
			path = "/"
		}
		current := !runStart.IsZero() && !tr.CreatedAt.Before(runStart)
		if current {
			out.CurrentTotal++
		} else {
			out.PriorTotal++
		}
		groups := priorGroups
		if current {
			groups = currentGroups
		}
		key := method + "\x00" + host + "\x00" + path
		ep := groups[key]
		if ep == nil {
			ep = &ProbeEndpoint{Method: method, Host: host, Path: path, StatusCounts: map[int]int{}}
			groups[key] = ep
		}
		ep.Count++
		ep.StatusCounts[tr.StatusCode]++
		ep.LastStatus = tr.StatusCode
		ep.LastTrafficID = tr.ID
		if tr.CreatedAt.After(ep.LastObservedAt) {
			ep.LastObservedAt = tr.CreatedAt
		}
	}
	out.PriorEndpoints = len(priorGroups)
	out.CurrentEndpoints = len(currentGroups)
	out.PriorTop = topProbeEndpoints(priorGroups, maxEndpoints)
	out.CurrentTop = topProbeEndpoints(currentGroups, maxEndpoints)
	if graph, gerr := s.GetGraph(ctx, taskID); gerr == nil {
		facts := make([]FactMemory, 0)
		for _, node := range graph.Nodes {
			if node.Kind != NodeFact {
				continue
			}
			fact := FactMemory{ID: node.ID, Title: node.Title, Trust: node.Status, UpdatedAt: node.UpdatedAt}
			if node.Payload != nil {
				if detail, ok := node.Payload["detail"].(string); ok {
					fact.Detail = strings.TrimSpace(detail)
				}
				if trust, ok := node.Payload["trust_tier"].(string); ok && strings.TrimSpace(trust) != "" {
					fact.Trust = trust
				}
				if ref, ok := node.Payload["evidence_ref"].(string); ok {
					fact.EvidenceRef = ref
				}
			}
			facts = append(facts, fact)
		}
		out.FactCount = len(facts)
		sort.SliceStable(facts, func(i, j int) bool {
			if !facts[i].UpdatedAt.Equal(facts[j].UpdatedAt) {
				return facts[i].UpdatedAt.After(facts[j].UpdatedAt)
			}
			return facts[i].ID > facts[j].ID
		})
		if len(facts) > 4 {
			facts = facts[:4]
		}
		out.RecentFacts = facts
	}
	if runID, status, summary, ok := s.latestPriorRunSummary(ctx, taskID, currentRunID); ok {
		out.PriorRunID = runID
		out.PriorRunStatus = status
		out.PriorRunSummary = summary
	}
	if notes, nerr := s.ListActiveMemoryNotes(ctx, taskID, "all", time.Now().UTC(), 3); nerr == nil {
		out.MemoryNotes = notes
	}
	return out, nil
}

// latestPriorRunSummary extracts the final visible assistant text from the most
// recent non-current main run that finished cleanly (completed/partial). It is
// read from durable RunEvents, not from ResultMessage.Result (which is empty on
// success), so a fresh session or a restarted process can recover the prior
// conclusion and next steps without replaying the whole transcript.
func (s *Store) latestPriorRunSummary(ctx context.Context, taskID, currentRunID string) (runID, status, summary string, ok bool) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, status, updated_at FROM runs
		WHERE task_id = ? AND id <> ? AND kind = ? AND status IN (?, ?)
		ORDER BY updated_at DESC LIMIT 12`, taskID, strings.TrimSpace(currentRunID), RunKindMain, RunStatusCompleted, RunStatusPartial)
	if err != nil {
		return "", "", "", false
	}
	defer rows.Close()
	for rows.Next() {
		var id, st string
		var updated int64
		if err := rows.Scan(&id, &st, &updated); err != nil {
			continue
		}
		events, eerr := s.ListRunEvents(ctx, id, 1, 0)
		if eerr != nil {
			continue
		}
		for i := len(events) - 1; i >= 0; i-- {
			if events[i].Type != "assistant_message" {
				continue
			}
			text := assistantTextFromRunEvent(events[i].Data)
			if text == "" {
				continue
			}
			return id, st, truncateCoverageSummary(text, 700), true
		}
	}
	return "", "", "", false
}

func assistantTextFromRunEvent(data string) string {
	var payload struct {
		Message struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		return ""
	}
	var parts []string
	for _, block := range payload.Message.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func truncateCoverageSummary(text string, maxRunes int) string {
	normalized := strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	runes := []rune(normalized)
	if len(runes) <= maxRunes {
		return normalized
	}
	return string(runes[:maxRunes-1]) + "…"
}

func topProbeEndpoints(groups map[string]*ProbeEndpoint, max int) []ProbeEndpoint {
	if len(groups) == 0 {
		return nil
	}
	items := make([]ProbeEndpoint, 0, len(groups))
	for _, ep := range groups {
		copied := *ep
		copied.StatusCounts = make(map[int]int, len(ep.StatusCounts))
		for k, v := range ep.StatusCounts {
			copied.StatusCounts[k] = v
		}
		items = append(items, copied)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		if !items[i].LastObservedAt.Equal(items[j].LastObservedAt) {
			return items[i].LastObservedAt.After(items[j].LastObservedAt)
		}
		if items[i].Method != items[j].Method {
			return items[i].Method < items[j].Method
		}
		if items[i].Host != items[j].Host {
			return items[i].Host < items[j].Host
		}
		return items[i].Path < items[j].Path
	})
	if len(items) > max {
		items = items[:max]
	}
	return items
}
