package memory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"autopentest-go/internal/api"
	"autopentest-go/internal/services"
)

const (
	messageArtifactPreviewChars = 12000
	messageArtifactKindChatTool = "chat_tool_result"
	messageArtifactKindAPITool  = "api_tool_result"
)

type messageArtifactExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type pendingMessageArtifact struct {
	ID            string
	MessageID     string
	Kind          string
	ToolName      string
	ToolUseID     string
	BlockIndex    int
	Content       string
	ContentJSON   string
	MimeType      string
	OriginalChars int
	OriginalBytes int
	PreviewChars  int
	SHA256        string
	CreatedAt     int64
}

func prepareChatMessageForStorage(message ChatMessage) (ChatMessage, []pendingMessageArtifact) {
	message = redactChatMessageForStorage(message)
	if message.Type != "tool" || !shouldLayerMessageArtifact(message.Content) {
		return message, nil
	}
	full := message.Content
	preview := toolArtifactPreview(full)
	artifact := newPendingMessageArtifact(messageArtifactKindChatTool, full, "", message.Timestamp)
	artifact.MessageID = message.ID
	artifact.ToolName = message.ToolName
	artifact.ToolUseID = message.ToolUseID
	artifact.PreviewChars = utf8.RuneCountInString(preview)

	message.Content = preview
	message.ArtifactID = artifact.ID
	message.ArtifactKind = artifact.Kind
	message.ArtifactChars = artifact.OriginalChars
	message.ArtifactBytes = artifact.OriginalBytes
	message.ArtifactPreviewChars = artifact.PreviewChars
	message.ContentTruncated = true
	return message, []pendingMessageArtifact{artifact}
}

func prepareAPIMessageForStorage(message api.Message, timestamp int64) (api.Message, []pendingMessageArtifact) {
	stored := redactAPIMessageForStorage(message)
	var artifacts []pendingMessageArtifact
	for i := range stored.Content {
		block := &stored.Content[i]
		if block.Type != "tool_result" {
			continue
		}
		text, ok := block.Content.(string)
		if !ok || !shouldLayerMessageArtifact(text) {
			continue
		}
		preview := toolArtifactPreview(text)
		artifact := newPendingMessageArtifact(messageArtifactKindAPITool, text, "", timestamp)
		artifact.ToolUseID = block.ToolUseID
		artifact.BlockIndex = i
		artifact.PreviewChars = utf8.RuneCountInString(preview)
		block.Content = preview
		artifacts = append(artifacts, artifact)
	}
	return stored, artifacts
}

func newPendingMessageArtifact(kind, content, contentJSON string, timestamp int64) pendingMessageArtifact {
	if timestamp <= 0 {
		timestamp = time.Now().UnixMilli()
	}
	hash := sha256.Sum256([]byte(content + contentJSON))
	return pendingMessageArtifact{
		ID:            newMessageArtifactID(),
		Kind:          kind,
		Content:       content,
		ContentJSON:   contentJSON,
		OriginalChars: utf8.RuneCountInString(content + contentJSON),
		OriginalBytes: len([]byte(content + contentJSON)),
		SHA256:        hex.EncodeToString(hash[:]),
		CreatedAt:     timestamp,
	}
}

func shouldLayerMessageArtifact(content string) bool {
	return utf8.RuneCountInString(content) > messageArtifactPreviewChars
}

func toolArtifactPreview(content string) string {
	return services.TruncateToolResultContent(content, messageArtifactPreviewChars)
}

func insertPendingMessageArtifacts(ctx context.Context, exec messageArtifactExecutor, sessionID string, rowID int64, artifacts []pendingMessageArtifact) error {
	for _, artifact := range artifacts {
		if strings.TrimSpace(artifact.ID) == "" {
			continue
		}
		if _, err := exec.ExecContext(ctx, `INSERT OR REPLACE INTO message_artifacts(
			id, session_id, message_row_id, message_id, kind, tool_name, tool_use_id, block_index,
			content, content_json, mime_type, original_chars, original_bytes, preview_chars, sha256, created_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			artifact.ID, sessionID, rowID, artifact.MessageID, artifact.Kind, artifact.ToolName, artifact.ToolUseID, artifact.BlockIndex,
			artifact.Content, artifact.ContentJSON, artifact.MimeType, artifact.OriginalChars, artifact.OriginalBytes, artifact.PreviewChars, artifact.SHA256, artifact.CreatedAt,
		); err != nil {
			return err
		}
	}
	return nil
}

func newMessageArtifactID() string {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err == nil {
		return fmt.Sprintf("artifact-%d-%s", time.Now().UnixNano(), hex.EncodeToString(suffix[:]))
	}
	return fmt.Sprintf("artifact-%d", time.Now().UnixNano())
}

func (s *Service) LoadMessageArtifact(sessionID, artifactID string) (MessageArtifact, error) {
	if !ValidSessionID(sessionID) {
		return MessageArtifact{}, fmt.Errorf("invalid session id")
	}
	if !ValidSessionID(artifactID) {
		return MessageArtifact{}, fmt.Errorf("invalid artifact id")
	}
	var artifact MessageArtifact
	err := s.db.QueryRowContext(context.Background(), `SELECT
		id, session_id, message_row_id, message_id, kind, tool_name, tool_use_id, block_index,
		content, content_json, mime_type, original_chars, original_bytes, preview_chars, sha256, created_at
		FROM message_artifacts WHERE session_id = ? AND id = ?`, sessionID, artifactID).Scan(
		&artifact.ID, &artifact.SessionID, &artifact.MessageRowID, &artifact.MessageID, &artifact.Kind, &artifact.ToolName, &artifact.ToolUseID, &artifact.BlockIndex,
		&artifact.Content, &artifact.ContentJSON, &artifact.MimeType, &artifact.OriginalChars, &artifact.OriginalBytes, &artifact.PreviewChars, &artifact.SHA256, &artifact.CreatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return MessageArtifact{}, fmt.Errorf("message artifact not found")
		}
		return MessageArtifact{}, err
	}
	return artifact, nil
}

func migrateLargeToolMessagesToArtifacts(ctx context.Context, db *sql.DB) error {
	migrated, err := migrateLargeChatToolMessagesToArtifacts(ctx, db)
	if err != nil {
		return err
	}
	apiMigrated, err := migrateLargeAPIToolMessagesToArtifacts(ctx, db)
	if err != nil {
		return err
	}
	if migrated || apiMigrated {
		return rebuildMessageFTS(ctx, db)
	}
	return nil
}

func migrateLargeChatToolMessagesToArtifacts(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, session_id, message_id, content, chat_json, tool_name, tool_use_id, timestamp
		FROM messages
		WHERE kind = 'chat' AND message_type = 'tool' AND length(content) > ?`, messageArtifactPreviewChars)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	type rowData struct {
		rowID     int64
		sessionID string
		messageID string
		content   string
		raw       string
		toolName  string
		toolUseID string
		timestamp int64
	}
	var candidates []rowData
	for rows.Next() {
		var item rowData
		if err := rows.Scan(&item.rowID, &item.sessionID, &item.messageID, &item.content, &item.raw, &item.toolName, &item.toolUseID, &item.timestamp); err != nil {
			return false, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}

	migrated := false
	for _, item := range candidates {
		var exists int
		_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM message_artifacts WHERE message_row_id = ?`, item.rowID).Scan(&exists)
		if exists > 0 {
			continue
		}
		var message ChatMessage
		if err := json.Unmarshal([]byte(item.raw), &message); err != nil {
			continue
		}
		if message.Content == "" {
			message.Content = item.content
		}
		message.ToolName = firstNonEmpty(message.ToolName, item.toolName)
		message.ToolUseID = firstNonEmpty(message.ToolUseID, item.toolUseID)
		message.Timestamp = maxInt64(message.Timestamp, item.timestamp)
		stored, artifacts := prepareChatMessageForStorage(message)
		if len(artifacts) == 0 {
			continue
		}
		data, err := json.Marshal(stored)
		if err != nil {
			return false, err
		}
		if _, err := db.ExecContext(ctx, `UPDATE messages SET content = ?, chat_json = ? WHERE id = ?`, stored.Content, string(data), item.rowID); err != nil {
			return false, err
		}
		if err := insertPendingMessageArtifacts(ctx, db, item.sessionID, item.rowID, artifacts); err != nil {
			return false, err
		}
		migrated = true
	}
	return migrated, nil
}

func migrateLargeAPIToolMessagesToArtifacts(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, session_id, api_json, timestamp
		FROM messages
		WHERE kind = 'api' AND length(api_json) > ?`, messageArtifactPreviewChars)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	type rowData struct {
		rowID     int64
		sessionID string
		raw       string
		timestamp int64
	}
	var candidates []rowData
	for rows.Next() {
		var item rowData
		if err := rows.Scan(&item.rowID, &item.sessionID, &item.raw, &item.timestamp); err != nil {
			return false, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}

	migrated := false
	for _, item := range candidates {
		var exists int
		_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM message_artifacts WHERE message_row_id = ?`, item.rowID).Scan(&exists)
		if exists > 0 {
			continue
		}
		var message api.Message
		if err := json.Unmarshal([]byte(item.raw), &message); err != nil {
			continue
		}
		stored, artifacts := prepareAPIMessageForStorage(message, item.timestamp)
		if len(artifacts) == 0 {
			continue
		}
		data, err := json.Marshal(stored)
		if err != nil {
			return false, err
		}
		text := apiMessageText(stored)
		if _, err := db.ExecContext(ctx, `UPDATE messages SET content = ?, api_json = ? WHERE id = ?`, text, string(data), item.rowID); err != nil {
			return false, err
		}
		if err := insertPendingMessageArtifacts(ctx, db, item.sessionID, item.rowID, artifacts); err != nil {
			return false, err
		}
		migrated = true
	}
	return migrated, nil
}

func rebuildMessageFTS(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM message_fts`); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `INSERT INTO message_fts(session_id, message_id, content)
		SELECT session_id, message_id, content FROM messages WHERE content != ''`)
	return err
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
