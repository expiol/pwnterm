package memory

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"autopentest-go/internal/utils"

	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

// Service is the single source of truth for chat sessions, compact summaries,
// durable memories, full-text search, and vector search.
type Service struct {
	mu              sync.Mutex
	db              *sql.DB
	path            string
	settings        Settings
	features        FeatureStatus
	embedding       EmbeddingProvider
	vectorStore     VectorStore
	store           *sqliteStore
	indexer         MemoryIndexer
	writer          MemoryWriter
	evidenceAgent   EvidenceWriteAgent
	retriever       MemoryRetriever
	builder         ContextBuilder
	ruleStore       RuleStore
	runManager      TaskRunMemoryManager
	memoryAgent     MemoryWriteAgent
	contextPreparer ContextPreparer
	coordinator     Coordinator
	currentID       string
	onEvidence      EvidenceObserver
}

type ServiceConfig struct {
	Path     string
	Settings Settings
}

func NewService(config ServiceConfig) (*Service, error) {
	settings := NormalizeSettings(config.Settings)
	path := strings.TrimSpace(config.Path)
	if path == "" {
		return nil, fmt.Errorf("memory database path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	db, err := driver.Open("file:"+filepath.ToSlash(path)+"?_txlock=immediate&_pragma=busy_timeout(10000)", fts5.Register)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := initializeSchema(context.Background(), db, settings.EmbeddingDimensions); err != nil {
		_ = db.Close()
		return nil, err
	}
	features, err := probeFeatures(context.Background(), db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	service := &Service{
		db:       db,
		path:     path,
		settings: settings,
		features: features,
	}
	service.rebuildPipelineLocked(settings)
	return service, nil
}

func MustNewService(config ServiceConfig) *Service {
	service, err := NewService(config)
	if err != nil {
		panic(err)
	}
	return service
}

func (s *Service) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Service) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *Service) FeatureStatus() FeatureStatus {
	if s == nil {
		return FeatureStatus{}
	}
	return s.features
}

func (s *Service) UpdateSettings(settings Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = NormalizeSettings(settings)
	s.rebuildPipelineLocked(s.settings)
}

func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

func (s *Service) Reset() {
	s.setCurrentSessionID("")
}

func (s *Service) ClearHistory() error {
	s.mu.Lock()
	s.currentID = ""
	vectorStore := s.vectorStore
	s.mu.Unlock()
	ctx := context.Background()
	var firstErr error

	// External vector backends are not covered by the SQLite DELETE statements.
	// Capture their point IDs before deleting the source rows, then explicitly
	// purge both durable memories and session summaries.
	memoryIDs, err := stringColumn(ctx, s.db, `SELECT id FROM memories`)
	if err != nil {
		firstErr = fmt.Errorf("list memory vectors for history clear: %w", err)
	}
	summaryIDs, err := stringColumn(ctx, s.db, `SELECT id FROM session_summaries`)
	if err != nil && firstErr == nil {
		firstErr = fmt.Errorf("list summary vectors for history clear: %w", err)
	}
	if vectorStore != nil {
		for _, id := range memoryIDs {
			if err := vectorStore.DeleteMemory(ctx, id); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("delete memory vector %s: %w", id, err)
			}
		}
		if deleter, ok := vectorStore.(summaryVectorDeleter); ok {
			for _, id := range summaryIDs {
				if err := deleter.DeleteSummary(ctx, id); err != nil && firstErr == nil {
					firstErr = fmt.Errorf("delete summary vector %s: %w", id, err)
				}
			}
		}
	}
	// Keep the SQLite source rows when an external purge fails. They preserve
	// the point IDs needed to retry ClearHistory instead of making orphaned
	// remote vectors impossible to identify on the next attempt.
	if firstErr != nil {
		return firstErr
	}

	// Clear every table that can hold session-derived or sensitive data. Missing
	// any of these leaves evidence, tool artifacts, usage, or audit trails on
	// disk after the user asked to wipe history. Statements are literals (no
	// concatenation) so this stays injection-free.
	statements := []struct {
		table string
		sql   string
	}{
		{"memory_fts", `DELETE FROM memory_fts`},
		{"memory_vec", `DELETE FROM memory_vec`},
		{"summary_vec", `DELETE FROM summary_vec`},
		{"memories", `DELETE FROM memories`},
		{"memory_edges", `DELETE FROM memory_edges`},
		{"memory_audit", `DELETE FROM memory_audit`},
		{"session_summaries", `DELETE FROM session_summaries`},
		{"message_artifacts", `DELETE FROM message_artifacts`},
		{"messages", `DELETE FROM messages`},
		{"evidence_entries", `DELETE FROM evidence_entries`},
		{"usage_events", `DELETE FROM usage_events`},
		{"run_observations", `DELETE FROM run_observations`},
		{"task_runs", `DELETE FROM task_runs`},
		{"sessions", `DELETE FROM sessions`},
	}
	for _, stmt := range statements {
		exists, err := sqliteTableExists(ctx, s.db, stmt.table)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("check history table %s: %w", stmt.table, err)
			}
			continue
		}
		if !exists {
			continue
		}
		if _, err := s.db.ExecContext(ctx, stmt.sql); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("clear history (%s): %w", stmt.sql, err)
		}
	}
	return firstErr
}

func sqliteTableExists(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var exists int
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)`, table).Scan(&exists)
	return exists == 1, err
}

func stringColumn(ctx context.Context, db *sql.DB, query string) ([]string, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

func (s *Service) CurrentSessionID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentID
}

func (s *Service) setCurrentSessionID(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentID = id
}

func (s *Service) newEmbeddingProvider(settings Settings) EmbeddingProvider {
	switch settings.EmbeddingProvider {
	case EmbeddingProviderOllama:
		return NewOllamaEmbeddingProvider(settings.EmbeddingBaseURL, settings.EmbeddingModel, settings.EmbeddingDimensions)
	case EmbeddingProviderOpenAICompatible, EmbeddingProviderMain:
		return NewOpenAICompatibleEmbeddingProvider(settings.EmbeddingBaseURL, settings.EmbeddingAPIKey, settings.EmbeddingModel, settings.EmbeddingDimensions)
	default:
		return NewBuiltinEmbeddingProvider(settings.EmbeddingDimensions)
	}
}

func (s *Service) newVectorStore(settings Settings) VectorStore {
	if settings.VectorBackend == VectorBackendQdrant {
		return NewQdrantVectorStore(settings.QdrantURL, settings.QdrantAPIKey, settings.EmbeddingDimensions)
	}
	return NewLocalVectorStore(s.db, settings.EmbeddingDimensions, s.features.LocalVector)
}

func (s *Service) rebuildPipelineLocked(settings Settings) {
	counter := roughTokenCounter{}
	s.embedding = s.newEmbeddingProvider(settings)
	s.vectorStore = s.newVectorStore(settings)
	if s.store == nil {
		s.store = newSQLiteStore(s)
	}
	if s.ruleStore == nil {
		s.ruleStore = newFilesystemRuleStore(counter)
	}
	if s.runManager == nil {
		if s.db != nil {
			// Persist the run timeline so mid-task observations survive restarts.
			s.runManager = newSQLiteTaskRunManager(s.db, counter)
		} else {
			s.runManager = newTaskRunMemoryManager(counter)
		}
	}
	s.indexer = newSQLiteIndexer(s)
	s.writer = newDurableMemoryWriter(s.store, s.indexer)
	reranker := Reranker(nil)
	if settings.RerankEnabled {
		reranker = newHTTPReranker(settings)
	}
	s.retriever = newSessionRetriever(s.store, s.indexer, reranker)
	s.builder = newBudgetedContextBuilder(settings, counter)
	writeAgent := newLLMMemoryWriteAgent(settings)
	s.memoryAgent = writeAgent
	s.evidenceAgent = writeAgent
	s.contextPreparer = newContextPreparer(settings, s.retriever, s.builder, counter)
	s.coordinator = newMemoryCoordinator(settings, s.store, s.store, s.writer, s.retriever, s.builder, s.ExtractMemories)
}

func (s *Service) TestEmbedding(ctx context.Context) error {
	if s == nil || s.embedding == nil {
		return fmt.Errorf("embedding provider is not configured")
	}
	vectors, err := s.embedding.Embed(ctx, []string{"memory probe"})
	if err != nil {
		return err
	}
	if len(vectors) != 1 || len(vectors[0]) != s.embedding.Dimensions() {
		return fmt.Errorf("embedding dimension mismatch")
	}
	return nil
}

func (s *Service) SaveCompactSummary(ctx context.Context, sessionID, summary string, beforeTokens, afterTokens int) error {
	summary = RedactSensitiveText(summary)
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(summary) == "" {
		return nil
	}
	now := time.Now().UnixMilli()
	id := utils.GenerateUUID()
	if err := s.ensureSession(ctx, sessionID, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO session_summaries(id, session_id, summary, source, before_tokens, after_tokens, created_at, updated_at) VALUES(?, ?, ?, 'compact', ?, ?, ?, ?)`,
		id, sessionID, summary, beforeTokens, afterTokens, now, now); err != nil {
		return err
	}
	if s.embedding != nil && s.vectorStore != nil {
		if vectors, err := s.embedding.Embed(ctx, []string{summary}); err == nil && len(vectors) == 1 {
			_ = s.vectorStore.UpsertSummary(ctx, id, vectors[0])
		}
	}
	return nil
}

func (s *Service) ReindexMemories(ctx context.Context) error {
	if s == nil || s.indexer == nil {
		return fmt.Errorf("memory indexer is not configured")
	}
	return s.indexer.Reindex(ctx, s.CurrentSessionID())
}
