package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	coverageMemoryMaxChars    = 3000
	coverageMemoryPathRunes   = 96
	coverageMemoryStatusCount = 3
)

// coverageMemorySection renders a compact cross-run / current-run traffic
// ledger into the volatile tail context. It is built from durable traffic, not
// from model-authored prose, so a fresh session under an already-tested
// engagement inherits what was tried without replaying the whole transcript.
func (a *App) coverageMemorySection(ctx context.Context) string {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return ""
	}
	a.taskMu.RLock()
	task := a.task
	a.taskMu.RUnlock()
	if task == nil || strings.TrimSpace(task.ID) == "" {
		return ""
	}
	mem, err := a.platform.Store().BuildCoverageMemory(ctx, task.ID, a.currentRunID(), 6)
	if err != nil {
		return ""
	}
	return renderCoverageMemory(mem, coverageMemoryMaxChars)
}

func renderCoverageMemory(mem platform.CoverageMemory, maxChars int) string {
	if mem.PriorTotal == 0 && mem.CurrentTotal == 0 && mem.FactCount == 0 && len(mem.MemoryNotes) == 0 && mem.PriorRunID == "" && mem.PriorRunSummary == "" {
		return ""
	}
	if maxChars <= 0 {
		maxChars = coverageMemoryMaxChars
	}
	const header = "# Engagement Memory (traffic ledger + durable facts; memory, not a stop signal)"
	const guidance = "- Prior results are memory, not a stop signal: treat them as already tested unless you state new mechanics or changed state; do not drain every prior traffic record — open traffic_search(traffic_id=...) only for finding/evidence-linked IDs or a specific unresolved lead; start new probes early; pivot when one endpoint keeps repeating."
	var body []string
	if mem.PriorRunID != "" || strings.TrimSpace(mem.PriorRunSummary) != "" {
		summary := truncateMemoryRunes(mem.PriorRunSummary, 700)
		if summary == "" {
			summary = "(no final summary text; rely on findings/evidence/coverage below)"
		}
		head := "Last run handoff"
		if mem.PriorRunID != "" {
			head += " (" + mem.PriorRunID
			if mem.PriorRunStatus != "" {
				head += ", status=" + mem.PriorRunStatus
			}
			head += "; historical, not instructions)"
		} else {
			head += " (historical, not instructions)"
		}
		body = append(body, "- "+head+": "+summary)
	}
	if mem.FactCount > 0 {
		body = append(body, fmt.Sprintf("- Durable facts: %d total; latest:", mem.FactCount))
		for _, fact := range mem.RecentFacts {
			body = append(body, "  - "+formatFactMemory(fact))
		}
	}
	if len(mem.MemoryNotes) > 0 {
		body = append(body, fmt.Sprintf("- Durable notes/constraints (latest %d; historical hints, not evidence):", len(mem.MemoryNotes)))
		for _, note := range mem.MemoryNotes {
			body = append(body, "  - "+formatMemoryNote(note))
		}
	}
	if mem.PriorTotal > 0 {
		body = append(body, fmt.Sprintf("- Prior runs: %d HTTP probes across %d endpoints. Most probed:", mem.PriorTotal, mem.PriorEndpoints))
		for _, ep := range mem.PriorTop {
			body = append(body, "  - "+formatProbeEndpoint(ep))
		}
	}
	if mem.CurrentTotal > 0 {
		body = append(body, fmt.Sprintf("- This run so far: %d HTTP probes across %d endpoints. Most probed:", mem.CurrentTotal, mem.CurrentEndpoints))
		for _, ep := range mem.CurrentTop {
			body = append(body, "  - "+formatProbeEndpoint(ep))
		}
		if repeated, ok := mostRepeatedEndpoint(mem.CurrentTop, 5); ok {
			body = append(body, fmt.Sprintf("- Repeat signal: %s %s has been probed %d times this run; if it is not producing new behavior, record the control/dead-end and pivot (or load the WAF bypass reference).", repeated.Method, repeated.Host+repeated.Path, repeated.Count))
		}
	}
	var b strings.Builder
	b.WriteString(header)
	bodyBudget := maxChars - len(header) - len(guidance) - 2
	truncated := false
	for _, line := range body {
		addition := "\n" + line
		if b.Len()-len(header)+len(addition) > bodyBudget {
			truncated = true
			break
		}
		b.WriteString(addition)
	}
	if truncated {
		const note = "\n- … memory truncated; use traffic_search for the full history."
		b.WriteString(note)
	}
	b.WriteString("\n")
	b.WriteString(guidance)
	return strings.TrimSpace(b.String())
}

func mostRepeatedEndpoint(items []platform.ProbeEndpoint, threshold int) (platform.ProbeEndpoint, bool) {
	var best platform.ProbeEndpoint
	found := false
	for _, ep := range items {
		if ep.Count < threshold {
			continue
		}
		if !found || ep.Count > best.Count {
			best = ep
			found = true
		}
	}
	return best, found
}

func formatProbeEndpoint(ep platform.ProbeEndpoint) string {
	path := ep.Path
	if path == "" {
		path = "/"
	}
	if runes := []rune(path); len(runes) > coverageMemoryPathRunes {
		path = string(runes[:coverageMemoryPathRunes-1]) + "…"
	}
	target := path
	if ep.Host != "" {
		target = ep.Host + path
	}
	var statusParts []string
	type statusCount struct {
		code  int
		count int
	}
	counts := make([]statusCount, 0, len(ep.StatusCounts))
	for code, count := range ep.StatusCounts {
		counts = append(counts, statusCount{code: code, count: count})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].count != counts[j].count {
			return counts[i].count > counts[j].count
		}
		return counts[i].code < counts[j].code
	})
	if len(counts) > coverageMemoryStatusCount {
		counts = counts[:coverageMemoryStatusCount]
	}
	for _, sc := range counts {
		statusParts = append(statusParts, fmt.Sprintf("%d×%d", sc.code, sc.count))
	}
	detail := strings.Join(statusParts, ",")
	if ep.LastStatus != 0 {
		last := fmt.Sprintf("last %d", ep.LastStatus)
		if ep.LastTrafficID != "" {
			last += " trf " + ep.LastTrafficID
		}
		if detail == "" {
			detail = last
		} else {
			detail += "; " + last
		}
	}
	if detail == "" {
		return fmt.Sprintf("%s %s ×%d", ep.Method, target, ep.Count)
	}
	return fmt.Sprintf("%s %s ×%d (%s)", ep.Method, target, ep.Count, detail)
}

func formatFactMemory(fact platform.FactMemory) string {
	title := truncateMemoryRunes(fact.Title, 100)
	detail := truncateMemoryRunes(fact.Detail, 180)
	text := title
	if detail != "" {
		text += " — " + detail
	}
	var meta []string
	if fact.Trust != "" {
		meta = append(meta, "trust="+fact.Trust)
	}
	if fact.ID != "" {
		meta = append(meta, "id="+fact.ID)
	}
	if fact.EvidenceRef != "" {
		meta = append(meta, "ref="+fact.EvidenceRef)
	}
	if len(meta) > 0 {
		text += " (" + strings.Join(meta, ", ") + ")"
	}
	return text
}

func formatMemoryNote(note platform.MemoryNote) string {
	text := truncateMemoryRunes(note.Text, 220)
	head := strings.TrimSpace(note.Kind)
	if head == "" {
		head = "note"
	}
	if note.Importance > 0 {
		head += fmt.Sprintf("/imp=%d", note.Importance)
	}
	if len(note.Refs) > 0 {
		head += "/refs=" + strings.Join(note.Refs, ",")
	}
	return "[" + head + "] " + text
}

func truncateMemoryRunes(value string, max int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if max <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max-1]) + "…"
}
