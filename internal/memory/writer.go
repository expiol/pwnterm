package memory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/utils"
)

type MemoryWriter interface {
	Upsert(ctx context.Context, entry Entry, batchID string) (Entry, error)
}

type durableMemoryWriter struct {
	store   MemoryStore
	indexer MemoryIndexer
}

func newDurableMemoryWriter(store MemoryStore, indexer MemoryIndexer) *durableMemoryWriter {
	return &durableMemoryWriter{store: store, indexer: indexer}
}

func (w *durableMemoryWriter) Upsert(ctx context.Context, entry Entry, batchID string) (Entry, error) {
	if w == nil || w.store == nil {
		return Entry{}, fmt.Errorf("memory writer is not configured")
	}
	if strings.TrimSpace(entry.Text) == "" {
		return Entry{}, fmt.Errorf("memory text is required")
	}
	text, redacted := redactSensitive(entry.Text)
	summary, summaryRedacted := redactSensitive(entry.Summary)
	evidence, evidenceRedacted := redactSensitive(entry.Evidence)
	if containsSensitive(text) {
		return Entry{}, fmt.Errorf("memory contains sensitive content")
	}
	entry.Text = text
	entry.Summary = summary
	entry.Evidence = evidence
	if redacted || summaryRedacted || evidenceRedacted {
		entry.RedactionStatus = nonEmpty(entry.RedactionStatus, "redacted")
	}
	if entry.ID == "" {
		entry.ID = utils.GenerateUUID()
	}
	entry.Scope = normalizeMemoryScope(entry.Scope)
	if entry.Scope == MemoryScopeSession && strings.TrimSpace(entry.SourceSessionID) == "" {
		return Entry{}, fmt.Errorf("session memory requires source session id")
	}
	if entry.Category == "" {
		entry.Category = "session_fact"
	}
	if entry.Confidence <= 0 {
		entry.Confidence = 0.55
	}
	entry.Confidence = clampFloat(entry.Confidence, 0, 1)
	now := time.Now().UnixMilli()
	if entry.CreatedAt <= 0 {
		entry.CreatedAt = now
	}
	entry.UpdatedAt = now
	if batchID == "" {
		batchID = "batch-" + time.Now().Format("20060102150405.000000000")
	}
	stored, err := w.store.UpsertMemory(ctx, entry, batchID)
	if err != nil {
		return Entry{}, err
	}
	if w.indexer != nil {
		_ = w.indexer.IndexMemory(ctx, stored)
	}
	return stored, nil
}
