package memory

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type sessionRetriever struct {
	store    MemoryStore
	indexer  MemoryIndexer
	reranker Reranker
	clock    func() time.Time
}

func newSessionRetriever(store MemoryStore, indexer MemoryIndexer, reranker Reranker) *sessionRetriever {
	return &sessionRetriever{
		store:    store,
		indexer:  indexer,
		reranker: reranker,
		clock:    time.Now,
	}
}

func (r *sessionRetriever) Retrieve(ctx context.Context, req RetrieveRequest) ([]RankedMemory, error) {
	if r == nil || r.store == nil || !ValidSessionID(req.SessionID) {
		return nil, nil
	}
	query := normalizeRetrieveQuery(req)
	if strings.TrimSpace(query) == "" {
		return nil, nil
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 30
	}

	hits := make(map[string]RankedMemory)
	var degraded []string
	if r.indexer != nil {
		if vectorHits, err := r.indexer.SearchVector(ctx, req.SessionID, query, limit, req.Cwd); err == nil {
			mergeRankedHits(hits, vectorHits)
		} else {
			degraded = append(degraded, "vector search: "+err.Error())
		}
		if lexicalHits, err := r.indexer.SearchLexical(ctx, req.SessionID, query, limit, req.Cwd); err == nil {
			mergeRankedHits(hits, lexicalHits)
		} else {
			degraded = append(degraded, "lexical search: "+err.Error())
		}
	}

	if len(hits) == 0 {
		recent, err := r.listVisibleFallback(ctx, req)
		if err != nil {
			return nil, err
		}
		for _, entry := range recent {
			hits[entry.ID] = RankedMemory{
				Entry:        Entry{ID: entry.ID, SourceSessionID: entry.SourceSessionID, Scope: entry.Scope},
				LexicalScore: lexicalOverlapScore(query, entry.Text+" "+entry.Summary+" "+entry.Evidence),
				Source:       "recent",
			}
			if len(hits) >= limit {
				break
			}
		}
	}

	ids := make([]string, 0, len(hits))
	for id := range hits {
		ids = append(ids, id)
	}
	entries, err := r.store.GetMemories(ctx, req, ids)
	if err != nil {
		return nil, err
	}
	ranked := make([]RankedMemory, 0, len(entries))
	for _, entry := range entries {
		if !memoryVisibleForRetrieve(req, entry) {
			continue
		}
		item := hits[entry.ID]
		item.Entry = entry
		item.ConfidenceScore = clampFloat(entry.Confidence, 0, 1)
		item.RecencyScore = recencyScore(entry.UpdatedAt, r.now())
		item.CategoryPriority = categoryPriority(entry.Category)
		item.Score = fusedMemoryScore(item)
		ranked = append(ranked, item)
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Score == ranked[j].Score {
			return ranked[i].Entry.UpdatedAt > ranked[j].Entry.UpdatedAt
		}
		return ranked[i].Score > ranked[j].Score
	})
	if r.reranker != nil {
		if reranked, err := r.reranker.Rerank(ctx, query, ranked, minInt(len(ranked), 8)); err == nil && len(reranked) > 0 {
			ranked = reranked
		}
	}
	if len(degraded) > 0 && len(ranked) == 0 {
		// Surface the failure instead of silently returning no memories, so the
		// context preparer/coordinator can flag the turn as degraded rather than
		// making a search outage look like an empty memory store.
		return nil, fmt.Errorf("memory retrieval degraded: %s", strings.Join(degraded, "; "))
	}
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked, nil
}

func (r *sessionRetriever) listVisibleFallback(ctx context.Context, req RetrieveRequest) ([]Entry, error) {
	if store, ok := r.store.(*sqliteStore); ok && store != nil && store.service != nil {
		return store.service.listVisibleMemories(ctx, req.SessionID, req.Cwd)
	}
	return r.store.ListMemories(ctx, req.SessionID)
}

func memoryVisibleForRetrieve(req RetrieveRequest, entry Entry) bool {
	switch normalizeMemoryScope(entry.Scope) {
	case MemoryScopeGlobal:
		return true
	case MemoryScopeProject:
		return projectMemoryMatchesCwd(entry.Cwd, req.Cwd)
	default:
		return entry.SourceSessionID == req.SessionID
	}
}

func projectMemoryMatchesCwd(memoryCwd, reqCwd string) bool {
	memoryCwd = normalizedCwd(memoryCwd)
	reqCwd = normalizedCwd(reqCwd)
	if memoryCwd == "" || reqCwd == "" {
		return false
	}
	return reqCwd == memoryCwd || strings.HasPrefix(reqCwd, memoryCwd+"/") || strings.HasPrefix(memoryCwd, reqCwd+"/")
}

func (r *sessionRetriever) now() time.Time {
	if r != nil && r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

func normalizeRetrieveQuery(req RetrieveRequest) string {
	parts := []string{
		req.Query,
		req.Cwd,
		req.Mode,
		req.Goal,
		strings.Join(req.Paths, " "),
		strings.Join(req.Tools, " "),
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func mergeRankedHits(dst map[string]RankedMemory, src []RankedMemory) {
	for _, hit := range src {
		if hit.Entry.ID == "" {
			continue
		}
		existing := dst[hit.Entry.ID]
		if hit.Entry.SourceSessionID != "" {
			existing.Entry.SourceSessionID = hit.Entry.SourceSessionID
		}
		existing.Entry.ID = hit.Entry.ID
		existing.SemanticScore = maxFloat(existing.SemanticScore, hit.SemanticScore)
		existing.LexicalScore = maxFloat(existing.LexicalScore, hit.LexicalScore)
		if existing.Source == "" {
			existing.Source = hit.Source
		} else if hit.Source != "" && !strings.Contains(existing.Source, hit.Source) {
			existing.Source += "+" + hit.Source
		}
		dst[hit.Entry.ID] = existing
	}
}

func fusedMemoryScore(hit RankedMemory) float64 {
	return hit.SemanticScore*0.38 +
		hit.LexicalScore*0.24 +
		hit.ConfidenceScore*0.16 +
		hit.RecencyScore*0.14 +
		hit.CategoryPriority*0.08
}

func recencyScore(updatedAt int64, now time.Time) float64 {
	if updatedAt <= 0 {
		return 0.2
	}
	ageHours := float64(now.UnixMilli()-updatedAt) / float64(time.Hour/time.Millisecond)
	if ageHours < 0 {
		ageHours = 0
	}
	return 1 / (1 + math.Max(ageHours/720, 0))
}

func categoryPriority(category string) float64 {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case MemoryUserPreference, "preference":
		return 1
	case MemoryTaskDecision, "decision":
		return 0.88
	case MemorySecurityFinding:
		return 0.84
	case MemoryWorkflowState:
		return 0.78
	case MemoryEnvironmentFact:
		return 0.72
	case "summary":
		return 0.74
	case "tooling":
		return 0.7
	case "session_fact":
		return 0.62
	default:
		return 0.5
	}
}

func lexicalOverlapScore(query, text string) float64 {
	queryTerms := tokenPattern.FindAllString(strings.ToLower(query), -1)
	if len(queryTerms) == 0 {
		return 0
	}
	textTerms := tokenPattern.FindAllString(strings.ToLower(text), -1)
	if len(textTerms) == 0 {
		return 0
	}
	textSet := make(map[string]bool, len(textTerms))
	for _, term := range textTerms {
		textSet[term] = true
	}
	seen := make(map[string]bool, len(queryTerms))
	var overlap float64
	var total float64
	for _, term := range queryTerms {
		if len([]rune(term)) < 2 || seen[term] {
			continue
		}
		seen[term] = true
		total++
		if textSet[term] {
			overlap++
		}
	}
	if total == 0 {
		return 0
	}
	return overlap / total
}
