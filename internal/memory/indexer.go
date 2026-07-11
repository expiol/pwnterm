package memory

import (
	"context"
	"math"
	"strings"

	"autopentest-go/internal/utils"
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
	// Keep the FTS row in step with the memories row. Do the delete+insert in a
	// transaction so the lexical index can't be left half-updated, and surface
	// failures instead of dropping them silently.
	if err := i.reindexFTS(ctx, entry); err != nil {
		utils.Warnf("memory FTS index failed for %s: %v", entry.ID, err)
		return err
	}
	if i.service.embedding == nil || i.service.vectorStore == nil {
		return nil
	}
	vectors, err := i.service.embedding.Embed(ctx, []string{entry.Text + "\n" + entry.Summary + "\n" + entry.Evidence})
	if err != nil || len(vectors) != 1 {
		if err != nil {
			// Embedding failure is non-fatal: lexical search still works and a
			// later Reindex re-attempts. Surface it in logs rather than an
			// embedding_jobs row that nothing consumed.
			utils.Warnf("memory embedding failed for %s: %v", entry.ID, err)
		}
		return nil
	}
	if err := i.service.vectorStore.UpsertMemory(ctx, entry.ID, vectors[0]); err != nil {
		utils.Warnf("memory vector upsert failed for %s: %v", entry.ID, err)
	}
	return nil
}

func (i *sqliteIndexer) reindexFTS(ctx context.Context, entry Entry) error {
	tx, err := i.service.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_fts WHERE memory_id = ?`, entry.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memory_fts(memory_id, text, summary, evidence) VALUES(?, ?, ?, ?)`, entry.ID, entry.Text, entry.Summary, entry.Evidence); err != nil {
		return err
	}
	return tx.Commit()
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

func (i *sqliteIndexer) SearchLexical(ctx context.Context, sessionID string, query string, limit int, cwd string) ([]RankedMemory, error) {
	if i == nil || i.service == nil || !i.service.features.FTS5 || limit <= 0 {
		return nil, nil
	}
	ftsQuery := ftsQuery(query)
	if ftsQuery == "" {
		return nil, nil
	}
	cleanCwd := normalizedCwd(cwd)
	rows, err := i.service.db.QueryContext(ctx, `SELECT f.memory_id, bm25(memory_fts) AS score
			FROM memory_fts f
			JOIN memories m ON m.id = f.memory_id
			WHERE memory_fts MATCH ? AND m.deleted_at = 0
			  AND (
				(m.scope = 'session' AND m.source_session_id = ?)
				OR m.scope = 'global'
				OR (m.scope = 'project' AND ? != '' AND (replace(m.cwd, '\', '/') = ? OR replace(m.cwd, '\', '/') LIKE ? OR ? LIKE replace(m.cwd, '\', '/') || '/%'))
			  )
			ORDER BY score LIMIT ?`, ftsQuery, sessionID, cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd, limit)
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

// scopedVectorSearcher is implemented by vector stores that can restrict a
// similarity search to a session's visible scope before ranking. Stores that
// cannot (e.g. Qdrant, which holds no scope payload) are filtered afterwards.
type scopedVectorSearcher interface {
	SearchMemoriesScoped(ctx context.Context, vector []float32, limit int, sessionID, cwd string) ([]VectorHit, error)
}

func (i *sqliteIndexer) SearchVector(ctx context.Context, sessionID string, query string, limit int, cwd string) ([]RankedMemory, error) {
	if i == nil || i.service == nil || i.service.embedding == nil || i.service.vectorStore == nil || !i.service.vectorStore.Available() || limit <= 0 {
		return nil, nil
	}
	vectors, err := i.service.embedding.Embed(ctx, []string{query})
	if err != nil || len(vectors) != 1 {
		return nil, err
	}

	var hits []VectorHit
	if scoped, ok := i.service.vectorStore.(scopedVectorSearcher); ok {
		// Pre-rank scope filtering: only in-scope, non-deleted vectors compete
		// for the top-k slots.
		hits, err = scoped.SearchMemoriesScoped(ctx, vectors[0], limit, sessionID, cwd)
	} else {
		// Backend cannot pre-filter: over-fetch generously, then drop
		// out-of-scope / deleted hits using the memories table so they do not
		// crowd out visible results.
		var raw []VectorHit
		raw, err = i.service.vectorStore.SearchMemories(ctx, vectors[0], limit*8)
		if err == nil {
			hits, err = i.filterVisibleHits(ctx, sessionID, cwd, raw, limit)
		}
	}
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

// filterVisibleHits keeps only the hits whose memory is visible in sessionID's
// scope (deleted rows and other sessions' session-scoped memories excluded),
// preserving the incoming score order, up to limit.
func (i *sqliteIndexer) filterVisibleHits(ctx context.Context, sessionID, cwd string, hits []VectorHit, limit int) ([]VectorHit, error) {
	if len(hits) == 0 {
		return nil, nil
	}
	cleanCwd := normalizedCwd(cwd)
	rows, err := i.service.db.QueryContext(ctx, `SELECT id FROM memories
		WHERE deleted_at = 0
		  AND (
			(scope = 'session' AND source_session_id = ?)
			OR scope = 'global'
			OR (scope = 'project' AND ? != '' AND (replace(cwd, '\', '/') = ? OR replace(cwd, '\', '/') LIKE ? OR ? LIKE replace(cwd, '\', '/') || '/%'))
		  )`, sessionID, cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	visible := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		visible[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]VectorHit, 0, minInt(len(hits), limit))
	for _, hit := range hits {
		if !visible[hit.ID] {
			continue
		}
		out = append(out, hit)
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
	// Index every memory even if one fails, but remember the first error so a
	// bulk reindex still surfaces a problem instead of aborting the rest.
	var firstErr error
	for _, entry := range memories {
		if err := i.IndexMemory(ctx, entry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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
