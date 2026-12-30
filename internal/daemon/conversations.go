package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	defaultConversationLimit = 100
	maxConversationLimit     = 200
	defaultRunLimit          = 100
	maxRunLimit              = 200
)

func queryLimit(r *http.Request, def, max int) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// decodeOptionalJSON decodes a JSON body, treating an empty body as "no
// fields supplied". All fields on the conversation request bodies are optional.
func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func nonNilConversations(items []platform.Conversation) []platform.Conversation {
	if items == nil {
		return []platform.Conversation{}
	}
	return items
}

func nonNilRuns(items []platform.Run) []platform.Run {
	if items == nil {
		return []platform.Run{}
	}
	return items
}

// handleConversations serves the conversation collection:
//
//	GET  /api/v1/conversations?task_id=&limit= -> {"items": []Conversation}
//	POST /api/v1/conversations {title?, taskId?, runtimeId?} -> Conversation (201)
func (s *Server) handleConversations(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	switch r.Method {
	case http.MethodGet:
		taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
		limit := queryLimit(r, defaultConversationLimit, maxConversationLimit)
		items, err := store.ListConversations(r.Context(), taskID, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": nonNilConversations(items)})
	case http.MethodPost:
		var body struct {
			Title     string `json:"title"`
			TaskID    string `json:"taskId"`
			RuntimeID string `json:"runtimeId"`
		}
		if err := decodeOptionalJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		conv, err := store.CreateConversation(r.Context(), platform.Conversation{
			Title:     strings.TrimSpace(body.Title),
			TaskID:    strings.TrimSpace(body.TaskID),
			RuntimeID: strings.TrimSpace(body.RuntimeID),
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, conv)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// handleConversationSubroutes serves:
//
//	GET   /api/v1/conversations/{id}
//	PATCH /api/v1/conversations/{id} {title?}
//	GET   /api/v1/conversations/{id}/runs?limit= -> {"items": []Run}
func (s *Server) handleConversationSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/conversations/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing conversation id"})
		return
	}
	convID := strings.TrimSpace(parts[0])
	store := s.cfg.Platform.Store()

	if len(parts) == 2 && parts[1] == "runs" {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
			return
		}
		if _, err := store.GetConversation(r.Context(), convID); err != nil {
			if errors.Is(err, platform.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			}
			return
		}
		limit := queryLimit(r, defaultRunLimit, maxRunLimit)
		runs, err := store.ListRunsForConversation(r.Context(), convID, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": nonNilRuns(runs)})
		return
	}
	if len(parts) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "expected /api/v1/conversations/{id} or /api/v1/conversations/{id}/runs"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		conv, err := store.GetConversation(r.Context(), convID)
		if err != nil {
			if errors.Is(err, platform.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			}
			return
		}
		writeJSON(w, http.StatusOK, conv)
	case http.MethodPatch:
		var body struct {
			Title *string `json:"title"`
		}
		if err := decodeOptionalJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if body.Title == nil {
			conv, err := store.GetConversation(r.Context(), convID)
			if err != nil {
				if errors.Is(err, platform.ErrNotFound) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				} else {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				}
				return
			}
			writeJSON(w, http.StatusOK, conv)
			return
		}
		conv, err := store.UpdateConversationTitle(r.Context(), convID, strings.TrimSpace(*body.Title))
		if err != nil {
			if errors.Is(err, platform.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
			return
		}
		writeJSON(w, http.StatusOK, conv)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or PATCH required"})
	}
}

// handleRuns lists durable runs:
//
//	GET /api/v1/runs?task_id=&session_id=&status=&limit= -> {"items": []Run}
func (s *Server) handleRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	store := s.cfg.Platform.Store()
	q := r.URL.Query()
	taskID := strings.TrimSpace(q.Get("task_id"))
	sessionID := strings.TrimSpace(q.Get("session_id"))
	status := strings.TrimSpace(q.Get("status"))
	limit := queryLimit(r, defaultRunLimit, maxRunLimit)
	if taskID != "" {
		if task, terr := store.GetTask(r.Context(), taskID); terr == nil {
			taskID = task.ID
		}
	}

	var (
		runs []platform.Run
		err  error
	)
	if sessionID != "" {
		// ListRunsForConversation is the authoritative conversation filter;
		// narrow further by task/status here so all filters compose.
		runs, err = store.ListRunsForConversation(r.Context(), sessionID, maxRunLimit)
		if err == nil {
			taskFilter := taskID
			filtered := make([]platform.Run, 0, len(runs))
			for _, run := range runs {
				if taskFilter != "" && run.TaskID != taskFilter {
					continue
				}
				if status != "" && run.Status != status {
					continue
				}
				filtered = append(filtered, run)
			}
			runs = filtered
			if limit > 0 && len(runs) > limit {
				runs = runs[:limit]
			}
		}
	} else {
		runs, err = store.ListRunsFiltered(r.Context(), taskID, status, limit)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": nonNilRuns(runs)})
}

// handleRunSubroutes serves:
//
//	GET /api/v1/runs/{id}/transcript -> {"run": Run, "transcript": []LiveTurnEntry}
func (s *Server) handleRunSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/runs/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing run id"})
		return
	}
	if len(parts) != 2 || parts[1] != "transcript" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "expected /api/v1/runs/{id}/transcript"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	runID := strings.TrimSpace(parts[0])
	store := s.cfg.Platform.Store()
	run, err := store.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		return
	}
	events, err := store.ListRunEvents(r.Context(), run.ID, 0, 0)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	issueKey := ""
	if taskID := strings.TrimSpace(run.TaskID); taskID != "" {
		if task, terr := store.GetTask(r.Context(), taskID); terr == nil {
			issueKey = task.IssueKey
		}
	}
	transcript := ProjectRunTranscript(events, TranscriptOptions{TaskID: run.TaskID, IssueKey: issueKey})
	if transcript == nil {
		transcript = []LiveTurnEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "transcript": transcript})
}

// handleCLIConversation switches the active conversation for a runtime:
//
//	POST /api/v1/cli/conversation {conversationId} (optional runtimeId)
func (s *Server) handleCLIConversation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		RuntimeID      string `json:"runtimeId"`
		ConversationID string `json:"conversationId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	convID := strings.TrimSpace(body.ConversationID)
	if convID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "conversationId is required"})
		return
	}
	rtID := strings.TrimSpace(body.RuntimeID)
	if s.isLocalLiveRuntime(rtID) {
		if err := s.switchLocalConversation(r.Context(), convID, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"switched": true, "conversationId": convID})
		return
	}
	if s.runtimeHub != nil {
		if err := s.runtimeHub.DispatchCommand(r.Context(), rtID, RuntimeCommand{
			Action:         "conversation",
			ConversationID: convID,
		}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"switched": true, "conversationId": convID})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no connected CLI runtime"})
}

// switchLocalConversation opens conversationID on the embedded live controller.
// When onlyIfDifferent is true the controller is left alone if the requested
// conversation is already active (prompt path); the explicit switch endpoint
// always delegates so the runtime can refresh its view.
func (s *Server) switchLocalConversation(ctx context.Context, conversationID string, onlyIfDifferent bool) error {
	if s == nil || s.cfg.LiveController == nil {
		return errors.New("no connected CLI runtime")
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return errors.New("conversationId is required")
	}
	cc, ok := s.cfg.LiveController.(ConversationController)
	if !ok {
		return errors.New("live controller does not support conversation switching")
	}
	if onlyIfDifferent && strings.TrimSpace(cc.CurrentConversationID()) == conversationID {
		return nil
	}
	return cc.OpenConversation(ctx, conversationID)
}

// applyConversationToSnapshot fills the active conversation fields of a local
// live snapshot when the controller implements ConversationController. The
// conversation title is read from the durable store so snapshots stay correct
// even when the runtime only tracks the active ID.
func (s *Server) applyConversationToSnapshot(snap *CLISnapshot) {
	if s == nil || snap == nil || s.cfg.LiveController == nil {
		return
	}
	cc, ok := s.cfg.LiveController.(ConversationController)
	if !ok {
		return
	}
	id := strings.TrimSpace(cc.CurrentConversationID())
	if id == "" {
		id = strings.TrimSpace(snap.ConversationID)
	}
	if id == "" {
		return
	}
	snap.ConversationID = id
	if strings.TrimSpace(snap.ConversationTitle) != "" || s.cfg.Platform == nil {
		return
	}
	if conv, err := s.cfg.Platform.Store().GetConversation(context.Background(), id); err == nil {
		snap.ConversationTitle = conv.Title
	}
}
