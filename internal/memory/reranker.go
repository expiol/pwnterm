package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type rerankResult struct {
	Index int
	Score float64
}

type Reranker interface {
	Rerank(ctx context.Context, query string, entries []RankedMemory, limit int) ([]RankedMemory, error)
}

type httpReranker struct {
	settings Settings
}

func newHTTPReranker(settings Settings) *httpReranker {
	return &httpReranker{settings: NormalizeSettings(settings)}
}

func (r *httpReranker) Rerank(ctx context.Context, query string, entries []RankedMemory, limit int) ([]RankedMemory, error) {
	if r == nil || !r.settings.RerankEnabled || limit <= 0 || len(entries) <= 1 {
		return entries, nil
	}
	topN := minInt(len(entries), 30)
	results, err := r.callRerank(ctx, query, entries[:topN], minInt(limit, topN))
	if err != nil || len(results) == 0 {
		return entries, err
	}
	seen := make(map[int]bool)
	out := make([]RankedMemory, 0, limit)
	for _, result := range results {
		if result.Index < 0 || result.Index >= topN || seen[result.Index] {
			continue
		}
		item := entries[result.Index]
		if result.Score > 0 {
			item.Score = result.Score
		}
		out = append(out, item)
		seen[result.Index] = true
		if len(out) >= limit {
			break
		}
	}
	for i, item := range entries {
		if len(out) >= limit {
			break
		}
		if i < topN && seen[i] {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func (r *httpReranker) callRerank(ctx context.Context, query string, entries []RankedMemory, limit int) ([]rerankResult, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(r.settings.RerankBaseURL), "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(strings.TrimSpace(r.settings.EmbeddingBaseURL), "/")
	}
	if baseURL == "" {
		return nil, fmt.Errorf("rerank base URL is not configured")
	}
	model := strings.TrimSpace(r.settings.RerankModel)
	if model == "" {
		model = strings.TrimSpace(r.settings.EmbeddingModel)
	}
	if model == "" {
		return nil, fmt.Errorf("rerank model is not configured")
	}
	documents := make([]string, 0, len(entries))
	for _, entry := range entries {
		documents = append(documents, entry.Entry.Text+"\n"+entry.Entry.Summary+"\n"+entry.Entry.Evidence)
	}
	// The rerank endpoint is an external HTTP service; scrub secrets from the
	// query and documents at this egress boundary as defense in depth over
	// storage-time redaction.
	redactStrings(documents)
	body, _ := json.Marshal(map[string]any{
		"model":     model,
		"query":     RedactSensitiveText(query),
		"documents": documents,
		"top_n":     limit,
	})
	endpoints := []string{baseURL + "/rerank"}
	if r.settings.RerankProvider == EmbeddingProviderOllama {
		endpoints = []string{baseURL + "/api/rerank", baseURL + "/rerank"}
	}
	var lastErr error
	client := &http.Client{Timeout: 30 * time.Second}
	for _, endpoint := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if key := strings.TrimSpace(r.settings.RerankAPIKey); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("api-key", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		results, err := decodeRerankResponse(resp)
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		sort.Slice(results, func(i, j int) bool {
			return results[i].Score > results[j].Score
		})
		return results, nil
	}
	return nil, lastErr
}

func decodeRerankResponse(resp *http.Response) ([]rerankResult, error) {
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rerank request failed: %s", resp.Status)
	}
	var parsed struct {
		Results []struct {
			Index          int     `json:"index"`
			RelevanceScore float64 `json:"relevance_score"`
			Score          float64 `json:"score"`
		} `json:"results"`
		Data []struct {
			Index          int     `json:"index"`
			RelevanceScore float64 `json:"relevance_score"`
			Score          float64 `json:"score"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	items := parsed.Results
	if len(items) == 0 {
		items = parsed.Data
	}
	out := make([]rerankResult, 0, len(items))
	for _, item := range items {
		score := item.RelevanceScore
		if score == 0 {
			score = item.Score
		}
		out = append(out, rerankResult{Index: item.Index, Score: score})
	}
	return out, nil
}
