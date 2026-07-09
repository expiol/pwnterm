package memory

import (
	"context"
	"math"
	"strings"
)

type sqliteIndexer struct {
	service *Service
}

func newSQLiteIndexer(service *Service) *sqliteIndexer {
	return &sqliteIndexer{service: service}
}

func (i *sqliteIndexer) Available() FeatureStatus {
	if i == nil || i.service == nil {
		return FeatureStatus{Degraded: true, DegradedReason: "memory indexer is not configured"}
	}
	return i.service.features
}

func (i *sqliteIndexer) IndexMemory(ctx context.Context, entry Entry) error {
	if i == nil || i.service == nil {
		return nil
	}
	_, _ = i.service.db.ExecContext(ctx, `DELETE FROM memory_fts WHERE memory_id = ?`, entry.ID)
	_, _ = i.service.db.ExecContext(ctx, `INSERT INTO memory_fts(memory_id, text, summary, evidence) VALUES(?, ?, ?, ?)`, entry.ID, entry.Text, entry.Summary, entry.Evidence)
	if i.service.embedding == nil || i.service.vectorStore == nil {
		return nil
	}
	vectors, err := i.service.embedding.Embed(ctx, []string{entry.Text + "\n" + entry.Summary + "\n" + entry.Evidence})
	if err != nil || len(vectors) != 1 {
		if err != nil {
			_, _ = i.service.db.ExecContext(ctx, `INSERT INTO embedding_jobs(memory_id, status, error, attempts, created_at, updated_at) VALUES(?, 'failed', ?, 1, strftime('%s','now') * 1000, strftime('%s','now') * 1000)`, entry.ID, err.Error())
		}
		return nil
	}
	if err := i.service.vectorStore.UpsertMemory(ctx, entry.ID, vectors[0]); err != nil {
		_, _ = i.service.db.ExecContext(ctx, `INSERT INTO embedding_jobs(memory_id, status, error, attempts, created_at, updated_at) VALUES(?, 'failed', ?, 1, strftime('%s','now') * 1000, strftime('%s','now') * 1000)`, entry.ID, err.Error())
	}
	return nil
}

func (i *sqliteIndexer) DeleteMemoryIndex(ctx context.Context, memoryID string) error {
	if i == nil || i.service == nil {
		return nil
	}
	_, _ = i.service.db.ExecContext(ctx, `DELETE FROM memory_fts WHERE memory_id = ?`, memoryID)
	_, _ = i.service.db.ExecContext(ctx, `DELETE FROM memory_vec WHERE memory_id = ?`, memoryID)
	// Also purge the configured vector backend (e.g. Qdrant) whose vectors do
	// not live in the local memory_vec table.
	if i.service.vectorStore != nil {
		_ = i.service.vectorStore.DeleteMemory(ctx, memoryID)
	}
	return nil
}

func (i *sqliteIndexer) SearchLexical(ctx context.Context, sessionID string, query string, limit int) ([]RankedMemory, error) {
	if i == nil || i.service == nil || !i.service.features.FTS5 || limit <= 0 {
		return nil, nil
	}
	ftsQuery := ftsQuery(query)
	if ftsQuery == "" {
		return nil, nil
	}
	rows, err := i.service.db.QueryContext(ctx, `SELECT f.memory_id, bm25(memory_fts) AS score
			FROM memory_fts f
			JOIN memories m ON m.id = f.memory_id
			WHERE memory_fts MATCH ? AND m.deleted_at = 0
			  AND (
				(m.scope = 'session' AND m.source_session_id = ?)
				OR m.scope = 'global'
				OR m.scope = 'project'
			  )
			ORDER BY score LIMIT ?`, ftsQuery, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RankedMemory
	for rows.Next() {
		var id string
		var bm25 float64
		if err := rows.Scan(&id, &bm25); err != nil {
			return nil, err
		}
		out = append(out, RankedMemory{
			Entry:        Entry{ID: id, SourceSessionID: sessionID},
			LexicalScore: 1 / (1 + math.Abs(bm25)),
			Source:       "fts",
		})
	}
	return out, rows.Err()
}

func (i *sqliteIndexer) SearchVector(ctx context.Context, sessionID string, query string, limit int) ([]RankedMemory, error) {
	if i == nil || i.service == nil || i.service.embedding == nil || i.service.vectorStore == nil || !i.service.vectorStore.Available() || limit <= 0 {
		return nil, nil
	}
	vectors, err := i.service.embedding.Embed(ctx, []string{query})
	if err != nil || len(vectors) != 1 {
		return nil, err
	}
	hits, err := i.service.vectorStore.SearchMemories(ctx, vectors[0], limit*3)
	if err != nil {
		return nil, err
	}
	if len(hits) == 0 {
		return nil, nil
	}
	out := make([]RankedMemory, 0, minInt(len(hits), limit))
	for _, hit := range hits {
		out = append(out, RankedMemory{
			Entry:         Entry{ID: hit.ID},
			SemanticScore: hit.Score,
			Source:        "vector",
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (i *sqliteIndexer) Reindex(ctx context.Context, sessionID string) error {
	if i == nil || i.service == nil {
		return nil
	}
	memories, err := i.service.listMemoriesForSession(ctx, sessionID)
	if err != nil {
		if !ValidSessionID(sessionID) {
			memories, err = i.service.ListMemories()
		}
		if err != nil {
			return err
		}
	}
	for _, entry := range memories {
		if err := i.IndexMemory(ctx, entry); err != nil {
			return err
		}
	}
	return nil
}

func ftsQuery(text string) string {
	terms := tokenPattern.FindAllString(strings.ToLower(text), -1)
	filtered := make([]string, 0, len(terms))
	seen := make(map[string]bool)
	for _, term := range terms {
		if len([]rune(term)) < 2 || seen[term] {
			continue
		}
		seen[term] = true
		filtered = append(filtered, `"`+strings.ReplaceAll(term, `"`, `""`)+`"`)
		if len(filtered) >= 8 {
			break
		}
	}
	return strings.Join(filtered, " OR ")
}
