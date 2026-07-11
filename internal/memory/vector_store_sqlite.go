package memory

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"sort"
	"time"
)

type VectorHit struct {
	ID       string
	Score    float64
	Distance float64
}

type VectorStore interface {
	UpsertMemory(ctx context.Context, memoryID string, vector []float32) error
	UpsertSummary(ctx context.Context, summaryID string, vector []float32) error
	SearchMemories(ctx context.Context, vector []float32, limit int) ([]VectorHit, error)
	DeleteMemory(ctx context.Context, memoryID string) error
	Available() bool
}

type summaryVectorDeleter interface {
	DeleteSummary(ctx context.Context, summaryID string) error
}

type LocalVectorStore struct {
	db         *sql.DB
	dimensions int
	available  bool
}

func NewLocalVectorStore(db *sql.DB, dimensions int, available bool) *LocalVectorStore {
	return &LocalVectorStore{db: db, dimensions: dimensions, available: available}
}

func (s *LocalVectorStore) Available() bool {
	return s != nil && s.db != nil && s.available
}

func (s *LocalVectorStore) UpsertMemory(ctx context.Context, memoryID string, vector []float32) error {
	if !s.Available() {
		return nil
	}
	adjusted := adjustDimensions(vector, s.dimensions)
	blob, err := serializeFloat32(adjusted)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO memory_vec(memory_id, embedding, dimensions, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(memory_id) DO UPDATE SET embedding = excluded.embedding, dimensions = excluded.dimensions, updated_at = excluded.updated_at`,
		memoryID, blob, len(adjusted), time.Now().UnixMilli())
	return err
}

func (s *LocalVectorStore) UpsertSummary(ctx context.Context, summaryID string, vector []float32) error {
	if !s.Available() {
		return nil
	}
	adjusted := adjustDimensions(vector, s.dimensions)
	blob, err := serializeFloat32(adjusted)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO summary_vec(summary_id, embedding, dimensions, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(summary_id) DO UPDATE SET embedding = excluded.embedding, dimensions = excluded.dimensions, updated_at = excluded.updated_at`,
		summaryID, blob, len(adjusted), time.Now().UnixMilli())
	return err
}

// DeleteMemory removes a memory's vector so deleted records no longer occupy
// nearest-neighbour slots during search.
func (s *LocalVectorStore) DeleteMemory(ctx context.Context, memoryID string) error {
	if !s.Available() {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM memory_vec WHERE memory_id = ?`, memoryID)
	return err
}

func (s *LocalVectorStore) DeleteSummary(ctx context.Context, summaryID string) error {
	if !s.Available() {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM summary_vec WHERE summary_id = ?`, summaryID)
	return err
}

func (s *LocalVectorStore) SearchMemories(ctx context.Context, vector []float32, limit int) ([]VectorHit, error) {
	if !s.Available() || limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT memory_id, embedding FROM memory_vec`)
	if err != nil {
		return nil, fmt.Errorf("local vector memory search: %w", err)
	}
	defer rows.Close()
	return s.rankRows(rows, adjustDimensions(vector, s.dimensions), limit)
}

// SearchMemoriesScoped ranks only vectors whose backing memory is visible in
// the given session's scope, applying the deleted/scope predicate in SQL before
// ranking so out-of-scope or deleted memories never occupy a top-k slot (and
// the scan touches fewer rows than a full-table scan).
func (s *LocalVectorStore) SearchMemoriesScoped(ctx context.Context, vector []float32, limit int, sessionID, cwd string) ([]VectorHit, error) {
	if !s.Available() || limit <= 0 {
		return nil, nil
	}
	cleanCwd := normalizedCwd(cwd)
	rows, err := s.db.QueryContext(ctx, `SELECT v.memory_id, v.embedding
		FROM memory_vec v
		JOIN memories m ON m.id = v.memory_id
		WHERE m.deleted_at = 0
		  AND (
			(m.scope = 'session' AND m.source_session_id = ?)
			OR m.scope = 'global'
			OR (m.scope = 'project' AND ? != '' AND (replace(m.cwd, '\', '/') = ? OR replace(m.cwd, '\', '/') LIKE ? OR ? LIKE replace(m.cwd, '\', '/') || '/%'))
		  )`, sessionID, cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd)
	if err != nil {
		return nil, fmt.Errorf("local scoped vector memory search: %w", err)
	}
	defer rows.Close()
	return s.rankRows(rows, adjustDimensions(vector, s.dimensions), limit)
}

// rankRows scores each (memory_id, embedding) row against query, returning the
// top-limit hits by cosine similarity.
func (s *LocalVectorStore) rankRows(rows *sql.Rows, query []float32, limit int) ([]VectorHit, error) {
	var hits []VectorHit
	for rows.Next() {
		var id string
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			return nil, err
		}
		vec, err := deserializeFloat32(blob)
		if err != nil || len(vec) == 0 {
			continue
		}
		score := cosine(query, adjustDimensions(vec, s.dimensions))
		hits = append(hits, VectorHit{ID: id, Score: score, Distance: 1 - score})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(hits, func(i, j int) bool {
		return hits[i].Score > hits[j].Score
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func serializeFloat32(vector []float32) ([]byte, error) {
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, vector); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func deserializeFloat32(blob []byte) ([]float32, error) {
	if len(blob)%4 != 0 {
		return nil, fmt.Errorf("invalid float32 vector blob length")
	}
	out := make([]float32, len(blob)/4)
	if err := binary.Read(bytes.NewReader(blob), binary.LittleEndian, out); err != nil {
		return nil, err
	}
	return out, nil
}
