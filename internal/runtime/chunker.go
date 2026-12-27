package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/sanitize"
)

const (
	// SessionChunkWindow is the maximum coalescing window for terminal output.
	SessionChunkWindow = 250 * time.Millisecond
	// SessionChunkMaxBytes is the size threshold that flushes a chunk early.
	SessionChunkMaxBytes = 32 * 1024

	maxRetainedChunks         = 128
	maxRetainedChunkTextBytes = 1 << 20
)

// sessionChunker coalesces raw backend output into chunks at 250ms or 32KiB,
// runs the shared streaming sanitizer across chunk boundaries, writes raw
// bytes to the CAS blob store before appending the chunk row, and keeps a
// bounded in-memory ring for fast reads.
type sessionChunker struct {
	mu        sync.Mutex
	m         *SessionManager
	sess      *managedSession
	sanitizer *sanitize.StreamSanitizer

	pendingRaw  []byte
	pendingText strings.Builder
	timer       *time.Timer
	timerGen    uint64
	closed      bool
}

func newSessionChunker(m *SessionManager, sess *managedSession) *sessionChunker {
	return &sessionChunker{
		m:         m,
		sess:      sess,
		sanitizer: sanitize.NewStreamSanitizer(),
	}
}

func (c *sessionChunker) Add(p []byte) {
	if len(p) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	for len(p) > 0 {
		space := SessionChunkMaxBytes - len(c.pendingRaw)
		if space <= 0 {
			raw, stripped := c.takeLocked()
			c.emitLocked(raw, stripped)
			continue
		}
		n := len(p)
		if n > space {
			n = space
		}
		c.pendingRaw = append(c.pendingRaw, p[:n]...)
		if text := c.sanitizer.Feed(p[:n]); text != "" {
			c.pendingText.WriteString(text)
		}
		p = p[n:]
		if len(c.pendingRaw) >= SessionChunkMaxBytes {
			raw, stripped := c.takeLocked()
			c.emitLocked(raw, stripped)
		} else if c.timer == nil {
			c.timerGen++
			gen := c.timerGen
			c.timer = time.AfterFunc(SessionChunkWindow, func() {
				c.onTimer(gen)
			})
		}
	}
}

func (c *sessionChunker) onTimer(gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || gen != c.timerGen {
		return
	}
	c.timer = nil
	raw, stripped := c.takeLocked()
	c.emitLocked(raw, stripped)
}

// Flush forces the currently buffered output into a chunk without resetting
// the streaming sanitizer state (escape sequences may span chunks).
func (c *sessionChunker) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, stripped := c.takeLocked()
	c.emitLocked(raw, stripped)
}

// Close flushes the final pending bytes and prevents future adds.
func (c *sessionChunker) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	raw, stripped := c.takeLocked()
	c.emitLocked(raw, stripped)
	_ = c.sanitizer.Flush()
}

func (c *sessionChunker) takeLocked() ([]byte, string) {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.timerGen++
	raw := c.pendingRaw
	stripped := c.pendingText.String()
	c.pendingRaw = nil
	c.pendingText.Reset()
	return raw, stripped
}

func (c *sessionChunker) emitLocked(raw []byte, stripped string) {
	if len(raw) == 0 {
		return
	}
	s := c.sess
	s.mu.Lock()
	seq := s.lastSeq + 1
	start := s.rawOffset
	end := start + int64(len(raw))
	s.rawOffset = end
	sessionID := s.info.ID
	s.mu.Unlock()

	sum := sha256.Sum256(raw)
	rec := ChunkRecord{
		SessionID:    sessionID,
		Seq:          seq,
		StartOffset:  start,
		EndOffset:    end,
		SHA256:       hex.EncodeToString(sum[:]),
		StrippedText: stripped,
		EventsJSON:   "[]",
		CreatedAt:    time.Now(),
	}
	if sigs := sanitize.DetectInjectionSignals(stripped); len(sigs) > 0 {
		if b, err := json.Marshal(sigs); err == nil {
			rec.EventsJSON = string(b)
		}
	}

	if p := c.m.persistenceRef(); p != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		blobRef, blobSHA, blobErr := p.PutBlob(ctx, raw)
		cancel()
		if blobErr == nil {
			rec.RawBlobRef = blobRef
			if blobSHA != "" {
				rec.SHA256 = blobSHA
			}
		}
		// Raw bytes must be written to CAS before the chunk row is appended.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = p.AppendSessionChunkRecord(ctx2, rec)
		cancel2()
	}

	s.mu.Lock()
	s.chunks = append(s.chunks, rec)
	s.trimChunksLocked()
	if stripped != "" {
		s.consecutiveEmptyReads = 0
		s.appendTrailingOutputLocked(stripped)
	}
	s.lastSeq = rec.Seq
	s.info.LastSeq = rec.Seq
	s.info.LastUsed = time.Now()
	s.markChangedLocked()
	sessionRec := s.recordLocked()
	s.mu.Unlock()
	if p := c.m.persistenceRef(); p != nil {
		_ = p.UpsertSessionRecord(context.Background(), sessionRec)
	}
}

func (s *managedSession) trimChunksLocked() {
	if len(s.chunks) > maxRetainedChunks {
		drop := len(s.chunks) - maxRetainedChunks
		trimmed := make([]ChunkRecord, len(s.chunks)-drop)
		copy(trimmed, s.chunks[drop:])
		s.chunks = trimmed
	}
	total := 0
	for _, ch := range s.chunks {
		total += len(ch.StrippedText)
	}
	for len(s.chunks) > 1 && total > maxRetainedChunkTextBytes {
		total -= len(s.chunks[0].StrippedText)
		s.chunks = s.chunks[1:]
	}
}
