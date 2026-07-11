package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	qdrantMemoryCollection  = "autopentest_memories"
	qdrantSummaryCollection = "autopentest_summaries"
)

type QdrantVectorStore struct {
	baseURL    string
	apiKey     string
	dimensions int
	client     *http.Client
	once       sync.Once
	initErr    error
}

func NewQdrantVectorStore(baseURL, apiKey string, dimensions int) *QdrantVectorStore {
	if dimensions <= 0 {
		dimensions = DefaultEmbeddingDimensions
	}
	return &QdrantVectorStore{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:     strings.TrimSpace(apiKey),
		dimensions: dimensions,
		client:     &http.Client{Timeout: 30 * time.Second},
	}
}

func (s *QdrantVectorStore) Available() bool {
	return s != nil && s.baseURL != ""
}

func (s *QdrantVectorStore) UpsertMemory(ctx context.Context, memoryID string, vector []float32) error {
	if !s.Available() {
		return nil
	}
	if err := s.ensureCollections(ctx); err != nil {
		return err
	}
	return s.upsertPoint(ctx, qdrantMemoryCollection, memoryID, vector)
}

func (s *QdrantVectorStore) UpsertSummary(ctx context.Context, summaryID string, vector []float32) error {
	if !s.Available() {
		return nil
	}
	if err := s.ensureCollections(ctx); err != nil {
		return err
	}
	return s.upsertPoint(ctx, qdrantSummaryCollection, summaryID, vector)
}

func (s *QdrantVectorStore) SearchMemories(ctx context.Context, vector []float32, limit int) ([]VectorHit, error) {
	if !s.Available() || limit <= 0 {
		return nil, nil
	}
	if err := s.ensureCollections(ctx); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{
		"vector":       adjustDimensions(vector, s.dimensions),
		"limit":        limit,
		"with_payload": false,
	})
	req, err := s.request(ctx, http.MethodPost, fmt.Sprintf("/collections/%s/points/search", qdrantMemoryCollection), body)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("qdrant search failed: %s", resp.Status)
	}
	var parsed struct {
		Result []struct {
			ID    string  `json:"id"`
			Score float64 `json:"score"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	out := make([]VectorHit, 0, len(parsed.Result))
	for _, item := range parsed.Result {
		out = append(out, VectorHit{ID: item.ID, Score: item.Score, Distance: 1 - item.Score})
	}
	return out, nil
}

// DeleteMemory removes a memory point from the Qdrant collection so deleted
// records stop appearing in similarity search.
func (s *QdrantVectorStore) DeleteMemory(ctx context.Context, memoryID string) error {
	return s.deletePoint(ctx, qdrantMemoryCollection, memoryID)
}

func (s *QdrantVectorStore) DeleteSummary(ctx context.Context, summaryID string) error {
	return s.deletePoint(ctx, qdrantSummaryCollection, summaryID)
}

func (s *QdrantVectorStore) deletePoint(ctx context.Context, collection, pointID string) error {
	if !s.Available() {
		return nil
	}
	if err := s.ensureCollections(ctx); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"points": []string{pointID}})
	req, err := s.request(ctx, http.MethodPost, fmt.Sprintf("/collections/%s/points/delete?wait=true", collection), body)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("qdrant delete failed: %s", resp.Status)
	}
	return nil
}

func (s *QdrantVectorStore) ensureCollections(ctx context.Context) error {
	s.once.Do(func() {
		s.initErr = s.ensureCollection(ctx, qdrantMemoryCollection)
		if s.initErr != nil {
			return
		}
		s.initErr = s.ensureCollection(ctx, qdrantSummaryCollection)
	})
	return s.initErr
}

func (s *QdrantVectorStore) ensureCollection(ctx context.Context, collection string) error {
	body, _ := json.Marshal(map[string]any{
		"vectors": map[string]any{
			"size":     s.dimensions,
			"distance": "Cosine",
		},
	})
	req, err := s.request(ctx, http.MethodPut, "/collections/"+collection, body)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("qdrant create collection %s failed: %s", collection, resp.Status)
	}
	return nil
}

func (s *QdrantVectorStore) upsertPoint(ctx context.Context, collection, id string, vector []float32) error {
	body, _ := json.Marshal(map[string]any{
		"points": []map[string]any{
			{
				"id":     id,
				"vector": adjustDimensions(vector, s.dimensions),
			},
		},
	})
	req, err := s.request(ctx, http.MethodPut, "/collections/"+collection+"/points?wait=true", body)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("qdrant upsert failed: %s", resp.Status)
	}
	return nil
}

func (s *QdrantVectorStore) request(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.apiKey != "" {
		req.Header.Set("api-key", s.apiKey)
	}
	return req, nil
}
