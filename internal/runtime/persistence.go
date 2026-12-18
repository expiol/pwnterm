package runtime

import (
	"context"
	"time"
)

// BackendKind identifies the execution adapter backing an interactive session.
type BackendKind string

const (
	BackendAuto BackendKind = "auto"
	BackendPipe BackendKind = "pipe"
	BackendPTY  BackendKind = "pty"
	BackendTmux BackendKind = "tmux"
)

// Session status lifecycle constants.
const (
	SessionStatusRunning  = "running"
	SessionStatusTakeover = "operator_takeover"
	SessionStatusExited   = "exited"
	SessionStatusDead     = "dead"
	SessionStatusClosed   = "closed"
)

// SessionRecord is the persistence DTO stored in SQLite (`sessions` table).
type SessionRecord struct {
	ID          string
	TaskID      string
	OwnerRunID  string
	Backend     string
	TargetScope string // "local" | "remote_target"
	Name        string
	Purpose     string
	Command     string
	TmuxSession string
	PID         int
	PGID        int
	Rows        int
	Cols        int
	Status      string
	ExitCode    int
	LastSeq     int64
	LastSeen    time.Time
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// ChunkRecord represents one coalesced stream chunk (`session_chunks` table).
type ChunkRecord struct {
	SessionID    string
	Seq          int64
	StartOffset  int64
	EndOffset    int64
	RawBlobRef   string
	SHA256       string
	StrippedText string
	EventsJSON   string
	CreatedAt    time.Time
}

// ListenerRecord tracks an async callback / tunnel listener (`listeners` table).
type ListenerRecord struct {
	ID         string
	TaskID     string
	RunID      string
	SessionID  string
	Protocol   string // "tcp" | "tls" | "http_callback" | "ssh_tunnel"
	BindAddr   string
	Port       int
	PID        int
	Status     string // "open" | "connected" | "closed" | "error"
	EventsJSON string
	CreatedAt  time.Time
	ClosedAt   time.Time
}

// Persistence is the structural storage port used by SessionManager v2 so
// internal/runtime remains decoupled from internal/platform. When nil,
// SessionManager operates purely in-memory (fast unit-test mode).
type Persistence interface {
	PutBlob(ctx context.Context, raw []byte) (blobRef string, sha256Hex string, err error)
	UpsertSessionRecord(ctx context.Context, rec SessionRecord) error
	ListSessionRecords(ctx context.Context, taskID string) ([]SessionRecord, error)
	AppendSessionChunkRecord(ctx context.Context, chunk ChunkRecord) (seq int64, err error)
	ReadSessionChunkRecords(ctx context.Context, sessionID string, afterSeq int64, limit int) ([]ChunkRecord, error)
	UpsertListenerRecord(ctx context.Context, rec ListenerRecord) error
	ListListenerRecords(ctx context.Context, taskID string) ([]ListenerRecord, error)
}
