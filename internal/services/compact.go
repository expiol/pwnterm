package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
)

// =============================================================================
// Compact Service - Conversation Compaction
// =============================================================================

const (
	// PostCompactMaxFilesToRestore is the maximum number of files to restore after compaction
	PostCompactMaxFilesToRestore = 5
	// PostCompactTokenBudget is the token budget for post-compact file attachments
	PostCompactTokenBudget = 50000
	// PostCompactMaxTokensPerFile is the max tokens per file for post-compact restoration
	PostCompactMaxTokensPerFile = 5000
	// PostCompactMaxTokensPerSkill is the max tokens per skill for post-compact restoration
	PostCompactMaxTokensPerSkill = 5000
	// PostCompactSkillsTokenBudget is the total token budget for skills
	PostCompactSkillsTokenBudget = 25000
	// MaxCompactStreamingRetries is the max retries for compact streaming
	MaxCompactStreamingRetries = 2
	// MaxPTLRetries is the max retries for prompt-too-long errors
	MaxPTLRetries = 3
	// DefaultCompactThresholdTokens is the default estimated context size that
	// triggers automatic compaction.
	DefaultCompactThresholdTokens = 80000
	// DefaultRecentMessagesToKeep is the number of latest messages preserved
	// verbatim after compacting the older prefix.
	DefaultRecentMessagesToKeep = 12
	// DefaultCompactMaxTokens is the maximum summary response size.
	DefaultCompactMaxTokens = 4096
)

// Error messages
const (
	ErrorMessageNotEnoughMessages  = "not enough messages to compact"
	ErrorMessagePromptTooLong      = "Conversation too long. Press esc twice to go up a few messages and try again."
	ErrorMessageUserAbort          = "API Error: Request was aborted."
	ErrorMessageIncompleteResponse = "Compaction interrupted · This may be due to network issues — please try again."
)

// PTLRetryMarker is the marker for prompt-too-long retry
const PTLRetryMarker = "[earlier conversation truncated for compaction retry]"

// CompactDirection represents the direction of partial compaction
type CompactDirection string

const (
	CompactDirectionFrom CompactDirection = "from"
	CompactDirectionUpTo CompactDirection = "up_to"
)

// CompactTrigger represents the trigger type for compaction
type CompactTrigger string

const (
	CompactTriggerAuto   CompactTrigger = "auto"
	CompactTriggerManual CompactTrigger = "manual"
)

// CompactMessage represents a message in the compact system
type CompactMessage struct {
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	ID        string          `json:"id,omitempty"`
	Type      string          `json:"type,omitempty"`
	UUID      string          `json:"uuid,omitempty"`
	IsMeta    bool            `json:"isMeta,omitempty"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	Timestamp float64         `json:"timestamp,omitempty"`
}

// CompactionResult represents the result of a compaction operation
type CompactionResult struct {
	BoundaryMarker            *CompactMessage
	SummaryMessages           []*CompactMessage
	Attachments               []*CompactMessage
	HookResults               []*CompactMessage
	MessagesToKeep            []*CompactMessage
	UserDisplayMessage        string
	PreCompactTokenCount      int
	PostCompactTokenCount     int
	TruePostCompactTokenCount int
	CompactionUsage           *TokenUsage
}

// CompactEvent is emitted while model context memory is being compacted.
type CompactEvent struct {
	SessionID    string `json:"sessionId,omitempty"`
	Phase        string `json:"phase"`
	Running      bool   `json:"running"`
	BeforeTokens int    `json:"beforeTokens,omitempty"`
	AfterTokens  int    `json:"afterTokens,omitempty"`
	Error        string `json:"error,omitempty"`
	Timestamp    int64  `json:"timestamp"`
}

// TokenUsage represents token usage information
type TokenUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens,omitempty"`
}

// RecompactionInfo contains diagnosis context for auto-compact
type RecompactionInfo struct {
	IsRecompactionInChain     bool
	TurnsSincePreviousCompact int
	PreviousCompactTurnID     string
	AutoCompactThreshold      int
	QuerySource               string
}

// CompactService handles conversation compaction
type CompactService struct {
	mu                sync.RWMutex
	readFileState     map[string]*FileState
	loadedMemoryPaths map[string]bool
	sessionTranscript SessionTranscriptWriter
	hookExecutor      HookExecutor
	tokenEstimator    TokenEstimator
	summaryProvider   SummaryProvider
}

// FileState tracks file read state
type FileState struct {
	Content   string
	Timestamp int64
}

// SessionTranscriptWriter is an interface for writing session transcripts
type SessionTranscriptWriter interface {
	WriteSegment(messages []*CompactMessage) error
}

// HookExecutor is an interface for executing hooks
type HookExecutor interface {
	ExecutePreCompact(ctx context.Context, trigger CompactTrigger, customInstructions string) (*PreCompactHookResult, error)
	ExecutePostCompact(ctx context.Context, trigger CompactTrigger, summary string) (*PostCompactHookResult, error)
	ExecuteSessionStart(ctx context.Context, model string) ([]*CompactMessage, error)
}

// PreCompactHookResult is the result of pre-compact hooks
type PreCompactHookResult struct {
	NewCustomInstructions string
	UserDisplayMessage    string
}

// PostCompactHookResult is the result of post-compact hooks
type PostCompactHookResult struct {
	UserDisplayMessage string
}

// TokenEstimator estimates token counts
type TokenEstimator interface {
	EstimateTokens(content string) int
	EstimateTokensForMessages(messages []*CompactMessage) int
}

// SummaryProvider generates a compact summary using the configured model layer.
type SummaryProvider interface {
	Summarize(ctx context.Context, messages []*CompactMessage, customInstructions string) (string, error)
}

// NewCompactService creates a new compact service
func NewCompactService() *CompactService {
	return &CompactService{
		readFileState:     make(map[string]*FileState),
		loadedMemoryPaths: make(map[string]bool),
		tokenEstimator:    NewExtendedTokenEstimator(),
	}
}

// CompactConversation creates a compact version of a conversation
func (s *CompactService) CompactConversation(
	ctx context.Context,
	messages []*CompactMessage,
	customInstructions string,
	isAutoCompact bool,
	recompactionInfo *RecompactionInfo,
	onProgress func(progress any),
) (*CompactionResult, error) {
	if len(messages) == 0 {
		return nil, errors.New(ErrorMessageNotEnoughMessages)
	}
	if s.tokenEstimator == nil {
		s.tokenEstimator = NewExtendedTokenEstimator()
	}

	preCompactTokenCount := s.tokenEstimator.EstimateTokensForMessages(messages)

	// Execute pre-compact hooks
	if s.hookExecutor != nil {
		hookResult, err := s.hookExecutor.ExecutePreCompact(ctx, CompactTriggerManual, customInstructions)
		if err != nil {
			return nil, fmt.Errorf("pre-compact hook failed: %w", err)
		}
		if hookResult != nil {
			customInstructions = mergeHookInstructions(customInstructions, hookResult.NewCustomInstructions)
		}
	}

	// Strip images from messages for compaction
	strippedMessages := stripImagesFromMessages(messages)
	strippedMessages = stripReinjectedAttachments(strippedMessages)

	// Generate compact summary
	summary, err := s.streamCompactSummary(ctx, strippedMessages, customInstructions)
	if err != nil {
		return nil, err
	}

	if summary == "" {
		return nil, fmt.Errorf("failed to generate conversation summary")
	}

	// Clear file state cache
	s.mu.Lock()
	s.readFileState = make(map[string]*FileState)
	s.loadedMemoryPaths = make(map[string]bool)
	s.mu.Unlock()

	// Create post-compact attachments within the dedicated post-compact budget
	// (not the pre-compact conversation size, which would defeat compaction by
	// re-injecting far more file content than intended).
	fileAttachments := s.createPostCompactFileAttachments(PostCompactTokenBudget)

	// Create boundary marker
	boundaryMarker := createCompactBoundaryMessage(
		CompactTriggerManual,
		preCompactTokenCount,
		messages[len(messages)-1].UUID,
	)

	// Create summary message
	summaryMessages := []*CompactMessage{
		createCompactUserMessage(summary, true, true),
	}

	// Execute session start hooks
	var hookMessages []*CompactMessage
	if s.hookExecutor != nil {
		hookMessages, _ = s.hookExecutor.ExecuteSessionStart(ctx, "default")
	}

	// Execute post-compact hooks
	var userDisplayMessage string
	if s.hookExecutor != nil {
		postResult, _ := s.hookExecutor.ExecutePostCompact(ctx, CompactTriggerManual, summary)
		if postResult != nil {
			userDisplayMessage = postResult.UserDisplayMessage
		}
	}

	return &CompactionResult{
		BoundaryMarker:        boundaryMarker,
		SummaryMessages:       summaryMessages,
		Attachments:           fileAttachments,
		HookResults:           hookMessages,
		UserDisplayMessage:    userDisplayMessage,
		PreCompactTokenCount:  preCompactTokenCount,
		PostCompactTokenCount: s.tokenEstimator.EstimateTokens(summary),
	}, nil
}

// PartialCompactConversation performs a partial compaction around a pivot index
func (s *CompactService) PartialCompactConversation(
	ctx context.Context,
	allMessages []*CompactMessage,
	pivotIndex int,
	direction CompactDirection,
	userFeedback string,
	customInstructions string,
	onProgress func(progress any),
) (*CompactionResult, error) {
	// Guard the pivot before any slicing or lookups: an out-of-range index
	// would otherwise panic on allMessages[:pivotIndex] / allMessages[pivotIndex:]
	// and on findLastNonProgressUUID's tail dereference.
	if len(allMessages) == 0 {
		return nil, errors.New(ErrorMessageNotEnoughMessages)
	}
	if pivotIndex < 0 || pivotIndex > len(allMessages) {
		return nil, fmt.Errorf("partial compaction pivot index %d out of range [0, %d]", pivotIndex, len(allMessages))
	}

	var messagesToSummarize []*CompactMessage
	var messagesToKeep []*CompactMessage

	if direction == CompactDirectionUpTo {
		messagesToSummarize = allMessages[:pivotIndex]
		// Filter out old compact boundaries and summaries for 'up_to' direction
		for _, m := range allMessages[pivotIndex:] {
			if m.Type != "progress" && !isCompactBoundaryMessage(m) && !isCompactSummaryMessage(m) {
				messagesToKeep = append(messagesToKeep, m)
			}
		}
	} else {
		messagesToSummarize = allMessages[pivotIndex:]
		for _, m := range allMessages[:pivotIndex] {
			if m.Type != "progress" {
				messagesToKeep = append(messagesToKeep, m)
			}
		}
	}

	if len(messagesToSummarize) == 0 {
		return nil, fmt.Errorf("nothing to summarize %s the selected message",
			map[CompactDirection]string{
				CompactDirectionUpTo: "before",
				CompactDirectionFrom: "after",
			}[direction])
	}
	if s.tokenEstimator == nil {
		s.tokenEstimator = NewExtendedTokenEstimator()
	}

	preCompactTokenCount := s.tokenEstimator.EstimateTokensForMessages(allMessages)

	// Merge user feedback with custom instructions
	if userFeedback != "" {
		if customInstructions != "" {
			customInstructions = fmt.Sprintf("%s\n\nUser context: %s", customInstructions, userFeedback)
		} else {
			customInstructions = fmt.Sprintf("User context: %s", userFeedback)
		}
	}

	// Generate partial compact summary
	summary, err := s.streamCompactSummary(ctx, messagesToSummarize, customInstructions)
	if err != nil {
		return nil, err
	}

	// Create boundary marker
	boundaryMarker := createCompactBoundaryMessage(
		CompactTriggerManual,
		preCompactTokenCount,
		findLastNonProgressUUID(allMessages, pivotIndex, direction),
	)

	// Create summary message
	summaryMessages := []*CompactMessage{
		createCompactUserMessage(summary, true, len(messagesToKeep) > 0),
	}

	return &CompactionResult{
		BoundaryMarker:       boundaryMarker,
		SummaryMessages:      summaryMessages,
		MessagesToKeep:       messagesToKeep,
		PreCompactTokenCount: preCompactTokenCount,
	}, nil
}

// streamCompactSummary streams the compact summary
func (s *CompactService) streamCompactSummary(
	ctx context.Context,
	messages []*CompactMessage,
	customInstructions string,
) (string, error) {
	if s.summaryProvider == nil {
		return "", fmt.Errorf("compact summary provider is not configured")
	}
	return s.summaryProvider.Summarize(ctx, messages, customInstructions)
}

// createPostCompactFileAttachments creates file attachments for post-compact restoration
func (s *CompactService) createPostCompactFileAttachments(tokenBudget int) []*CompactMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var attachments []*CompactMessage
	usedTokens := 0

	// Get recent files sorted by timestamp
	recentFiles := make([]struct {
		path      string
		content   string
		timestamp int64
	}, 0, len(s.readFileState))

	for path, state := range s.readFileState {
		recentFiles = append(recentFiles, struct {
			path      string
			content   string
			timestamp int64
		}{path, state.Content, state.Timestamp})
	}

	// Sort by timestamp descending
	for i := 0; i < len(recentFiles); i++ {
		for j := i + 1; j < len(recentFiles); j++ {
			if recentFiles[j].timestamp > recentFiles[i].timestamp {
				recentFiles[i], recentFiles[j] = recentFiles[j], recentFiles[i]
			}
		}
	}

	// Create attachments within budget. A single file may never exceed the
	// per-file cap so one large file cannot consume the whole budget.
	for i := 0; i < len(recentFiles) && i < PostCompactMaxFilesToRestore; i++ {
		tokens := s.tokenEstimator.EstimateTokens(recentFiles[i].content)
		if tokens > PostCompactMaxTokensPerFile {
			continue
		}
		if usedTokens+tokens <= tokenBudget {
			contentBytes, _ := json.Marshal(recentFiles[i].content)
			metadataBytes, _ := json.Marshal(map[string]string{"file_path": recentFiles[i].path})
			attachments = append(attachments, &CompactMessage{
				Type:     "attachment",
				Content:  contentBytes,
				Metadata: metadataBytes,
			})
			usedTokens += tokens
		}
	}

	return attachments
}

// SetReadFileState sets the file read state
func (s *CompactService) SetReadFileState(path, content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readFileState[path] = &FileState{
		Content:   content,
		Timestamp: time.Now().UnixNano(),
	}
}

// GetReadFileState gets the file read state
func (s *CompactService) GetReadFileState(path string) (*FileState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.readFileState[path]
	return state, ok
}

// ClearReadFileState clears all file read state
func (s *CompactService) ClearReadFileState() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readFileState = make(map[string]*FileState)
}

// SetHookExecutor sets the hook executor
func (s *CompactService) SetHookExecutor(executor HookExecutor) {
	s.hookExecutor = executor
}

// SetTokenEstimator sets the token estimator
func (s *CompactService) SetTokenEstimator(estimator TokenEstimator) {
	s.tokenEstimator = estimator
}

// SetSummaryProvider sets the model-backed summary provider.
func (s *CompactService) SetSummaryProvider(provider SummaryProvider) {
	s.summaryProvider = provider
}

// SetSessionTranscript sets the session transcript writer
func (s *CompactService) SetSessionTranscript(writer SessionTranscriptWriter) {
	s.sessionTranscript = writer
}

// ConvertToCompactMessages converts types.Message to CompactMessage
func ConvertToCompactMessages(messages []*types.Message) []*CompactMessage {
	result := make([]*CompactMessage, len(messages))
	for i, msg := range messages {
		result[i] = &CompactMessage{
			Role:      msg.Role,
			Content:   msg.Content,
			ID:        msg.Id,
			Timestamp: msg.Timestamp,
		}
	}
	return result
}

// ConvertFromCompactMessages converts CompactMessage to types.Message
func ConvertFromCompactMessages(messages []*CompactMessage) []*types.Message {
	result := make([]*types.Message, len(messages))
	for i, msg := range messages {
		result[i] = &types.Message{
			Role:      msg.Role,
			Content:   msg.Content,
			Id:        msg.ID,
			Timestamp: msg.Timestamp,
		}
	}
	return result
}

// =============================================================================
// Helper Functions
// =============================================================================

// stripImagesFromMessages strips image blocks from messages
func stripImagesFromMessages(messages []*CompactMessage) []*CompactMessage {
	result := make([]*CompactMessage, len(messages))
	for i, msg := range messages {
		if msg.Role != "user" {
			result[i] = msg
			continue
		}

		// Process content to strip images
		var contentStr string
		if err := json.Unmarshal(msg.Content, &contentStr); err == nil {
			result[i] = msg
			continue
		}

		var contentArr []any
		if err := json.Unmarshal(msg.Content, &contentArr); err == nil {
			newContent := make([]any, 0, len(contentArr))
			for _, block := range contentArr {
				if blockMap, ok := block.(map[string]any); ok {
					if blockType, ok := blockMap["type"].(string); ok {
						if blockType == "image" {
							newContent = append(newContent, map[string]any{
								"type": "text",
								"text": "[image]",
							})
							continue
						}
						if blockType == "document" {
							newContent = append(newContent, map[string]any{
								"type": "text",
								"text": "[document]",
							})
							continue
						}
					}
				}
				newContent = append(newContent, block)
			}
			if data, err := json.Marshal(newContent); err == nil {
				newMsg := *msg
				newMsg.Content = json.RawMessage(data)
				result[i] = &newMsg
				continue
			}
		}

		result[i] = msg
	}
	return result
}

// stripReinjectedAttachments strips attachments that will be re-injected
func stripReinjectedAttachments(messages []*CompactMessage) []*CompactMessage {
	result := make([]*CompactMessage, 0, len(messages))
	for _, msg := range messages {
		if msg.Type == "attachment" {
			var metadata map[string]any
			if err := json.Unmarshal(msg.Metadata, &metadata); err == nil {
				if attType, ok := metadata["type"].(string); ok {
					if attType == "skill_discovery" || attType == "skill_listing" {
						continue
					}
				}
			}
		}
		result = append(result, msg)
	}
	return result
}

// mergeHookInstructions merges user and hook instructions
func mergeHookInstructions(userInstructions, hookInstructions string) string {
	if hookInstructions == "" {
		return userInstructions
	}
	if userInstructions == "" {
		return hookInstructions
	}
	return userInstructions + "\n\n" + hookInstructions
}

// createCompactBoundaryMessage creates a compact boundary message
func createCompactBoundaryMessage(trigger CompactTrigger, tokenCount int, lastUUID string) *CompactMessage {
	content := map[string]any{
		"type":                    "compact_boundary",
		"trigger":                 string(trigger),
		"pre_compact_token_count": tokenCount,
		"last_message_uuid":       lastUUID,
	}
	contentBytes, _ := json.Marshal(content)
	return &CompactMessage{
		Type:    "system",
		Content: contentBytes,
		UUID:    utils.GenerateUUID(),
	}
}

// createCompactUserMessage creates a user message
func createCompactUserMessage(content string, isCompactSummary bool, isVisibleInTranscriptOnly bool) *CompactMessage {
	contentBytes, _ := json.Marshal(content)
	msg := &CompactMessage{
		Role:    "user",
		Content: contentBytes,
		UUID:    utils.GenerateUUID(),
	}
	if isCompactSummary {
		metadata := map[string]any{
			"is_compact_summary":            true,
			"is_visible_in_transcript_only": isVisibleInTranscriptOnly,
		}
		metadataBytes, _ := json.Marshal(metadata)
		msg.Metadata = metadataBytes
	}
	return msg
}

// isCompactBoundaryMessage checks if a message is a compact boundary
func isCompactBoundaryMessage(msg *CompactMessage) bool {
	if msg.Type != "system" {
		return false
	}
	var content map[string]any
	if err := json.Unmarshal(msg.Content, &content); err == nil {
		if t, ok := content["type"].(string); ok && t == "compact_boundary" {
			return true
		}
	}
	return false
}

// isCompactSummaryMessage checks if a message is a compact summary
func isCompactSummaryMessage(msg *CompactMessage) bool {
	if msg.Role != "user" {
		return false
	}
	var metadata map[string]any
	if err := json.Unmarshal(msg.Metadata, &metadata); err == nil {
		if isSummary, ok := metadata["is_compact_summary"].(bool); ok && isSummary {
			return true
		}
	}
	return false
}

// findLastNonProgressUUID finds the last non-progress message UUID
func findLastNonProgressUUID(messages []*CompactMessage, pivotIndex int, direction CompactDirection) string {
	if direction == CompactDirectionUpTo {
		for i := pivotIndex - 1; i >= 0; i-- {
			if messages[i].Type != "progress" {
				return messages[i].UUID
			}
		}
		return ""
	}

	// For 'from' direction
	for i := pivotIndex; i < len(messages); i++ {
		if messages[i].Type != "progress" {
			return messages[i].UUID
		}
	}
	return messages[len(messages)-1].UUID
}
