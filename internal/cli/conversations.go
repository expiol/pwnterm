package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// App is the live controller the daemon talks to for conversation switching.
var _ daemon.ConversationController = (*App)(nil)

// =============================================================================
// Durable conversations (Sessions) — CLI side of the v3.12 refactor.
//
// App.sessionID is the durable conversation ID (`ses_...` for new chats). The
// conversation is created lazily on first need (first prompt/run or an explicit
// bind) and is never destroyed by an engagement switch.
// =============================================================================

// localRuntimeID identifies the execution node that owns local runs. It matches
// the ID used by the live transcript buffer so snapshots and runs agree.
func (a *App) localRuntimeID() string {
	if a == nil {
		return "local"
	}
	a.webMu.Lock()
	buf := a.liveBuffer
	a.webMu.Unlock()
	if buf != nil {
		if id := strings.TrimSpace(buf.RuntimeID()); id != "" {
			return id
		}
	}
	host, _ := os.Hostname()
	id := "rt_" + sanitizeIdentifier(host)
	if id == "rt_" {
		id = "rt_local"
	}
	return id
}

// currentConversationID returns the durable conversation ID for this App.
func (a *App) currentConversationID() string {
	if a == nil {
		return ""
	}
	a.convMu.RLock()
	defer a.convMu.RUnlock()
	return strings.TrimSpace(a.sessionID)
}

// CurrentConversationID implements daemon.ConversationController.
func (a *App) CurrentConversationID() string { return a.currentConversationID() }

func (a *App) cacheConversation(conv platform.Conversation) {
	if a == nil || strings.TrimSpace(conv.ID) == "" {
		return
	}
	a.convMu.Lock()
	c := conv
	a.conversation = &c
	a.convMu.Unlock()
}

// activeConversationSnapshot returns the active conversation record, loading it
// from the store when the cache is cold. ok is false when no durable
// conversation has been persisted yet (a brand-new chat is still lazy).
func (a *App) activeConversationSnapshot(ctx context.Context) (platform.Conversation, bool) {
	if a == nil {
		return platform.Conversation{}, false
	}
	id := a.currentConversationID()
	if id == "" {
		return platform.Conversation{}, false
	}
	a.convMu.RLock()
	cached := a.conversation
	a.convMu.RUnlock()
	if cached != nil && cached.ID == id {
		return *cached, true
	}
	if a.platform != nil && a.platform.Store() != nil {
		if conv, err := a.platform.Store().GetConversation(ctx, id); err == nil {
			a.cacheConversation(conv)
			return conv, true
		}
	}
	return platform.Conversation{}, false
}

// activeConversationTitle returns the title of the active conversation, or "".
func (a *App) activeConversationTitle() string {
	if a == nil {
		return ""
	}
	id := a.currentConversationID()
	a.convMu.RLock()
	cached := a.conversation
	a.convMu.RUnlock()
	if cached != nil && cached.ID == id && strings.TrimSpace(cached.Title) != "" {
		return strings.TrimSpace(cached.Title)
	}
	if a.platform != nil && a.platform.Store() != nil && id != "" {
		if conv, err := a.platform.Store().GetConversation(context.Background(), id); err == nil {
			a.cacheConversation(conv)
			return strings.TrimSpace(conv.Title)
		}
	}
	return ""
}

// ensureConversation returns the active durable conversation, creating it (and
// binding it to the active engagement when one is set) on first need.
func (a *App) ensureConversation(ctx context.Context) (platform.Conversation, error) {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return platform.Conversation{}, fmt.Errorf("workspace database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.convMu.Lock()
	defer a.convMu.Unlock()
	return a.ensureConversationLocked(ctx)
}

func (a *App) ensureConversationLocked(ctx context.Context) (platform.Conversation, error) {
	store := a.platform.Store()
	id := strings.TrimSpace(a.sessionID)
	if id != "" && a.conversation != nil && a.conversation.ID == id {
		return *a.conversation, nil
	}
	if id != "" {
		conv, err := store.GetConversation(ctx, id)
		if err == nil {
			a.conversation = &conv
			return conv, nil
		}
		if !errors.Is(err, platform.ErrNotFound) {
			return platform.Conversation{}, err
		}
	} else {
		id = utils.GeneratePrefixedID(platform.ConversationIDPrefix)
		a.sessionID = id
	}
	taskID := a.activeTaskID()
	runtimeID := a.localRuntimeID()
	conv, err := store.CreateConversation(ctx, platform.Conversation{
		ID:        id,
		TaskID:    taskID,
		RuntimeID: runtimeID,
	})
	if err != nil {
		return platform.Conversation{}, err
	}
	a.sessionID = conv.ID
	a.conversation = &conv
	return conv, nil
}

// activateConversation makes conv the active conversation. When reset is true
// the query engine is rebuilt with a fresh message surface (and taint/loaded
// tools are cleared); callers that need history then seed it explicitly.
func (a *App) activateConversation(conv platform.Conversation, reset bool) error {
	if a == nil {
		return nil
	}
	a.convMu.Lock()
	a.sessionID = conv.ID
	c := conv
	a.conversation = &c
	a.convMu.Unlock()
	if !reset {
		return nil
	}
	a.resetSessionTaint()
	if a.toolLoader != nil {
		a.toolLoader.ResetLoaded()
	}
	if a.queryEngine != nil {
		return a.resetEngine()
	}
	return nil
}

// initializeConversation resolves --session / --continue / --fork / --task in
// that order after the workspace store is open and before the engine is built.
func (a *App) initializeConversation() error {
	if a == nil || a.platform == nil {
		return nil
	}
	ctx := context.Background()
	if a.config != nil && a.config.SessionContinuous {
		fmt.Fprintln(os.Stderr, "warning: --session-continuous is deprecated; conversations are preserved by default and engagement switches open the target engagement's own conversation. It now maps to --fork semantics.")
	}
	sessionID := ""
	if a.config != nil {
		sessionID = strings.TrimSpace(a.config.SessionID)
	}
	// Capture the requested engagement before bindTask (called for --session)
	// rewrites Config.TaskID to the conversation's own engagement.
	requestedTaskRef := ""
	if a.config != nil {
		requestedTaskRef = strings.TrimSpace(a.config.TaskID)
	}
	seeded := false

	// 1. --session opens an existing conversation.
	if sessionID != "" {
		conv, err := a.platform.Store().GetConversation(ctx, sessionID)
		if err != nil {
			if !errors.Is(err, platform.ErrNotFound) {
				return fmt.Errorf("open conversation %s: %w", sessionID, err)
			}
			if a.config.OpenExistingSession {
				return fmt.Errorf("conversation %q not found", sessionID)
			}
			// Legacy explicit Config.SessionID: honor the caller's ID and create
			// the conversation record on first need.
			conv, err = a.platform.Store().CreateConversation(ctx, platform.Conversation{
				ID:        sessionID,
				RuntimeID: a.localRuntimeID(),
			})
			if err != nil {
				return err
			}
		}
		if err := a.activateConversation(conv, false); err != nil {
			return err
		}
		if strings.TrimSpace(conv.TaskID) != "" {
			if err := a.bindTask(conv.TaskID); err != nil {
				return err
			}
		}
	}

	// 2. --continue opens the latest conversation for the bound engagement, or
	// the latest conversation globally when no engagement is bound.
	if a.config != nil && a.config.ContinueSession && sessionID == "" {
		conv, err := a.latestConversationForContinue(ctx)
		switch {
		case err == nil:
			if aerr := a.activateConversation(conv, false); aerr != nil {
				return aerr
			}
			if strings.TrimSpace(conv.TaskID) != "" {
				if berr := a.bindTask(conv.TaskID); berr != nil {
					return berr
				}
			}
		case errors.Is(err, platform.ErrNotFound):
			fmt.Fprintln(os.Stderr, "No saved conversations to continue — starting a new conversation.")
		default:
			return err
		}
	}

	// 3. --fork creates a new conversation under the target engagement seeded
	// with the current message surface; the source conversation is preserved.
	if a.config != nil && a.config.ForkSession {
		var source *platform.Conversation
		if cur, ok := a.activeConversationSnapshot(ctx); ok {
			c := cur
			source = &c
		}
		targetRef := requestedTaskRef
		if targetRef == "" && source != nil {
			targetRef = source.TaskID
		}
		if _, ferr := a.forkConversation(ctx, source, targetRef, ""); ferr != nil {
			return ferr
		}
		seeded = true
	}

	// 4. --task binds/opens the engagement. If the active conversation belongs
	// to another engagement it is kept and the target engagement's latest
	// conversation (or a fresh one) becomes active.
	if a.config != nil {
		if taskRef := requestedTaskRef; taskRef != "" {
			task, err := a.platform.Store().GetTask(ctx, taskRef)
			if err != nil {
				return fmt.Errorf("load task %s: %w", taskRef, err)
			}
			cur := a.Task()
			if cur == nil || cur.ID != task.ID {
				if berr := a.bindTask(task.ID); berr != nil {
					return berr
				}
			}
		}
	}

	// 5. Seed the query engine with the active conversation's durable message
	// surface so --session / --continue / /session open continue the chat.
	if !seeded {
		a.seedEngineMessages(a.conversationSurface(ctx, a.currentConversationID()))
	}
	return nil
}

func (a *App) latestConversationForContinue(ctx context.Context) (platform.Conversation, error) {
	store := a.platform.Store()
	if a.config != nil {
		if taskRef := strings.TrimSpace(a.config.TaskID); taskRef != "" {
			task, err := store.GetTask(ctx, taskRef)
			if err != nil {
				return platform.Conversation{}, fmt.Errorf("load task %s: %w", taskRef, err)
			}
			return store.LatestConversationForTask(ctx, task.ID)
		}
	}
	convs, err := store.ListConversations(ctx, "", 1)
	if err != nil {
		return platform.Conversation{}, err
	}
	if len(convs) == 0 {
		return platform.Conversation{}, platform.ErrNotFound
	}
	return convs[0], nil
}

// forkConversation creates a new conversation under targetRef (or the source
// conversation's engagement) and seeds it with the source message surface.
// The source conversation is never modified.
func (a *App) forkConversation(ctx context.Context, source *platform.Conversation, targetRef, title string) (platform.Conversation, error) {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return platform.Conversation{}, fmt.Errorf("workspace database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	store := a.platform.Store()
	targetTaskID := ""
	if ref := strings.TrimSpace(targetRef); ref != "" {
		task, err := store.GetTask(ctx, ref)
		if err != nil {
			return platform.Conversation{}, fmt.Errorf("load task %s: %w", ref, err)
		}
		targetTaskID = task.ID
	} else if source != nil {
		targetTaskID = source.TaskID
	} else {
		targetTaskID = a.activeTaskID()
	}
	seed := []types.Message(nil)
	if source != nil {
		seed = a.conversationSurface(ctx, source.ID)
	}
	if strings.TrimSpace(title) == "" && source != nil {
		label := strings.TrimSpace(source.Title)
		if label == "" {
			label = source.ID
		}
		title = "Fork of " + label
	}
	conv, err := store.CreateConversation(ctx, platform.Conversation{
		TaskID:    targetTaskID,
		RuntimeID: a.localRuntimeID(),
		Title:     title,
	})
	if err != nil {
		return platform.Conversation{}, err
	}
	a.closeActiveRunOnTaskChange("conversation_forked")
	if err := a.activateConversation(conv, true); err != nil {
		return platform.Conversation{}, err
	}
	if targetTaskID != "" {
		if err := a.bindTask(targetTaskID); err != nil {
			return platform.Conversation{}, err
		}
	}
	a.seedEngineMessages(seed)
	return conv, nil
}

// OpenConversation implements daemon.ConversationController: it switches the
// active conversation, adopts its engagement, closes the previous run and
// restores the durable message surface.
func (a *App) OpenConversation(ctx context.Context, conversationID string) error {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return fmt.Errorf("workspace database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id := strings.TrimSpace(conversationID)
	if id == "" {
		return fmt.Errorf("conversation id is required")
	}
	store := a.platform.Store()
	conv, err := store.GetConversation(ctx, id)
	if err != nil {
		return fmt.Errorf("open conversation %s: %w", id, err)
	}
	if a.currentConversationID() == conv.ID {
		// Already active: refresh the cache/binding and make sure the durable
		// surface is loaded (idempotent for repeated switches).
		if err := a.activateConversation(conv, false); err != nil {
			return err
		}
		if strings.TrimSpace(conv.TaskID) != "" {
			if cur := a.Task(); cur == nil || cur.ID != conv.TaskID {
				if berr := a.bindTask(conv.TaskID); berr != nil {
					return berr
				}
			}
		}
		a.seedEngineMessages(a.conversationSurface(ctx, conv.ID))
		a.refreshLiveTranscriptForConversation(ctx, conv.ID)
		return nil
	}
	a.closeActiveRunOnTaskChange("conversation_switched")
	if err := a.activateConversation(conv, true); err != nil {
		return err
	}
	if strings.TrimSpace(conv.TaskID) != "" {
		if berr := a.bindTask(conv.TaskID); berr != nil {
			return berr
		}
	} else if tid := a.activeTaskID(); tid != "" {
		// Opening an unbound conversation while an engagement is bound attaches
		// it to that engagement (conversation binding is immutable once set).
		if bound, berr := store.BindConversationToTask(ctx, conv.ID, tid, a.localRuntimeID()); berr == nil {
			_ = a.activateConversation(bound, false)
		}
	}
	a.seedEngineMessages(a.conversationSurface(ctx, conv.ID))
	a.refreshLiveTranscriptForConversation(ctx, conv.ID)
	return nil
}

// refreshLiveTranscriptForConversation replaces the live memory tail with the
// durable RunEvent transcript for conversationID. Session switches must update
// both the engine surface and the Web console view; otherwise the context bar
// names the new session while the visible transcript still belongs to the old.
func (a *App) refreshLiveTranscriptForConversation(ctx context.Context, conversationID string) {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return
	}
	a.webMu.Lock()
	buf := a.liveBuffer
	a.webMu.Unlock()
	if buf == nil {
		return
	}
	store := a.platform.Store()
	runs, err := store.ListRunsForConversation(ctx, strings.TrimSpace(conversationID), 20)
	if err != nil {
		return
	}
	buf.Restore(a.projectTranscriptRuns(ctx, store, runs))
}

// NewConversation implements daemon.ConversationController: create a fresh
// conversation under taskRef (or the active engagement) and make it active.
func (a *App) NewConversation(ctx context.Context, taskRef, title string) (platform.Conversation, error) {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return platform.Conversation{}, fmt.Errorf("workspace database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	store := a.platform.Store()
	taskID := a.activeTaskID()
	if ref := strings.TrimSpace(taskRef); ref != "" {
		task, err := store.GetTask(ctx, ref)
		if err != nil {
			return platform.Conversation{}, fmt.Errorf("load task %s: %w", ref, err)
		}
		taskID = task.ID
	}
	conv, err := store.CreateConversation(ctx, platform.Conversation{
		TaskID:    taskID,
		RuntimeID: a.localRuntimeID(),
		Title:     strings.TrimSpace(title),
	})
	if err != nil {
		return platform.Conversation{}, err
	}
	a.closeActiveRunOnTaskChange("conversation_switched")
	if err := a.activateConversation(conv, true); err != nil {
		return platform.Conversation{}, err
	}
	if taskID != "" {
		if berr := a.bindTask(taskID); berr != nil {
			return platform.Conversation{}, berr
		}
	}
	a.refreshLiveTranscriptForConversation(ctx, conv.ID)
	return conv, nil
}

// runEventEnvelopes converts durable RunEvent rows into the query event shape
// consumed by FoldSurface.
func runEventEnvelopes(events []platform.RunEvent) []query.EventEnvelope {
	out := make([]query.EventEnvelope, 0, len(events))
	for _, ev := range events {
		out = append(out, query.EventEnvelope{
			RunID:           ev.RunID,
			Seq:             ev.Seq,
			Type:            ev.Type,
			Time:            ev.Time,
			Trust:           ev.Trust,
			Tool:            ev.Tool,
			Technique:       ev.Technique,
			IdempotencyKey:  ev.IdempotencyKey,
			InputHash:       ev.InputHash,
			StopReason:      ev.StopReason,
			ResultRefs:      ev.ResultRefs,
			WorldRev:        ev.WorldRev,
			SurfaceOp:       ev.SurfaceOp,
			DecisionContext: ev.DecisionContext,
			Data:            ev.Data,
		})
	}
	return out
}

// conversationSurface folds the newest main run of a conversation into the
// model-visible message surface. It returns nil when the conversation has no
// recorded turns yet.
func (a *App) conversationSurface(ctx context.Context, conversationID string) []types.Message {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return nil
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil
	}
	store := a.platform.Store()
	runs, err := store.ListRunsForConversation(ctx, conversationID, 20)
	if err != nil {
		return nil
	}
	for _, run := range runs {
		if run.Kind != "" && run.Kind != platform.RunKindMain {
			continue
		}
		events, eerr := store.ListRunEvents(ctx, run.ID, 1, 0)
		if eerr != nil || len(events) == 0 {
			continue
		}
		surface, _ := query.FoldSurface(runEventEnvelopes(events))
		if len(surface) > 0 {
			return surface
		}
	}
	return nil
}

// seedEngineMessages imports a message surface into the live query engine, or
// stashes it until the engine is built during Initialize.
func (a *App) seedEngineMessages(messages []types.Message) {
	if a == nil || len(messages) == 0 {
		return
	}
	if eng := a.QueryEngine(); eng != nil {
		state := eng.ExportState()
		state.Messages = messages
		eng.ImportState(state)
		return
	}
	a.pendingSeedMsgs = messages
}

func (a *App) applyPendingSeedMessages() {
	if a == nil || len(a.pendingSeedMsgs) == 0 {
		return
	}
	msgs := a.pendingSeedMsgs
	a.pendingSeedMsgs = nil
	a.seedEngineMessages(msgs)
}

// foldRunEventsIntoEngine rebuilds the engine's message surface from a durable
// run's RunEvent log (used by interactive /resume).
func (a *App) foldRunEventsIntoEngine(ctx context.Context, runID string) error {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return nil
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil
	}
	events, err := a.platform.Store().ListRunEvents(ctx, runID, 1, 0)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	surface, _ := query.FoldSurface(runEventEnvelopes(events))
	if len(surface) == 0 {
		return nil
	}
	a.seedEngineMessages(surface)
	return nil
}

// recordConversationUserPrompt titles a brand-new conversation from its first
// prompt so banners and /sessions show something recognizable.
func (a *App) recordConversationUserPrompt(prompt string) {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return
	}
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return
	}
	conv, err := a.ensureConversation(context.Background())
	if err != nil || conv.ID == "" || strings.TrimSpace(conv.Title) != "" {
		return
	}
	title := oneLine(prompt)
	if title == "" {
		return
	}
	if n := platform.MaxConversationTitleRunes; n > 0 {
		title = truncateRunes(title, n)
	}
	if updated, uerr := a.platform.Store().UpdateConversationTitle(context.Background(), conv.ID, title); uerr == nil {
		a.cacheConversation(updated)
	}
}

// engagementLabel returns the short engagement label used by banners/prompts.
func (a *App) engagementLabel() string {
	if a == nil {
		return ""
	}
	a.taskMu.RLock()
	defer a.taskMu.RUnlock()
	if a.task == nil {
		return ""
	}
	if key := strings.TrimSpace(a.task.IssueKey); key != "" {
		return key
	}
	return a.task.ID
}

// bannerSessionLine renders the session row (title and/or durable ID).
func (a *App) bannerSessionLine() string {
	id := a.currentConversationID()
	title := a.activeConversationTitle()
	switch {
	case title != "" && id != "":
		return title + " · " + id
	case title != "":
		return title
	default:
		return id
	}
}

// promptContextLine renders the compact engagement/session/run context shown
// above the composer (and on the plain cooked-mode prompt).
func (a *App) promptContextLine(width int) string {
	if width < 10 {
		width = 10
	}
	eng := a.engagementLabel()
	if eng == "" {
		eng = "unscoped, no RoE"
	}
	parts := []string{"engagement " + eng}
	if id := a.currentConversationID(); id != "" {
		if title := a.activeConversationTitle(); title != "" {
			parts = append(parts, "session "+title+" ("+id+")")
		} else {
			parts = append(parts, "session "+id)
		}
	}
	if runID := a.currentRunID(); runID != "" {
		parts = append(parts, "run "+runID)
	} else {
		parts = append(parts, "run none")
	}
	line := strings.Join(parts, " · ")
	if truncateRunes(line, width) != line {
		line = truncateRunes(line, width)
	}
	return line
}

// =============================================================================
// Slash commands: /sessions, /session, /new
// =============================================================================

// sessionsCommand lists durable conversations and can open one by index or ID.
func (a *App) sessionsCommand(args []string) string {
	if a.platform == nil || a.platform.Store() == nil {
		return "workspace unavailable"
	}
	ctx := context.Background()
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		convs, err := a.listSessions(ctx)
		if err != nil {
			return err.Error()
		}
		if id := a.resolveSessionArg(convs, args[0]); id != "" {
			if oerr := a.OpenConversation(ctx, id); oerr != nil {
				return oerr.Error()
			}
			return a.sessionOpenedMessage(id)
		}
	}
	convs, err := a.listSessions(ctx)
	if err != nil {
		return err.Error()
	}
	if len(convs) == 0 {
		return "No conversations yet. Send a message or run `/session new` to start one."
	}
	active := a.currentConversationID()
	scope := "all engagements"
	if key := a.engagementLabel(); key != "" {
		scope = "engagement " + key
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Sessions (%s, %d):\n", scope, len(convs))
	for i, conv := range convs {
		mark := " "
		if conv.ID == active {
			mark = "*"
		}
		title := strings.TrimSpace(conv.Title)
		if title == "" {
			title = "(untitled)"
		}
		taskLabel := strings.TrimSpace(conv.TaskID)
		if taskLabel == "" {
			taskLabel = "unscoped"
		}
		fmt.Fprintf(&b, "%s [%d] %-28s %s  task=%s  updated=%s\n",
			mark, i+1, title, conv.ID, taskLabel, conv.UpdatedAt.Local().Format("2006-01-02 15:04"))
	}
	b.WriteString("Open with `/session open <id>` or `/sessions <index|id>`; `/session new [title]` starts a fresh conversation.")
	return b.String()
}

func (a *App) listSessions(ctx context.Context) ([]platform.Conversation, error) {
	taskID := ""
	if a.Task() != nil {
		taskID = a.activeTaskID()
	}
	return a.platform.Store().ListConversations(ctx, taskID, 50)
}

func (a *App) resolveSessionArg(convs []platform.Conversation, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx, err := parseSessionIndex(raw); err == nil && idx >= 1 && idx <= len(convs) {
		return convs[idx-1].ID
	}
	for _, conv := range convs {
		if conv.ID == raw {
			return conv.ID
		}
	}
	// Allow an ID that is not in the current engagement's list to be opened
	// directly (the store validates existence).
	return raw
}

func parseSessionIndex(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	n := 0
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not an index")
		}
		n = n*10 + int(r-'0')
	}
	if raw == "" {
		return 0, fmt.Errorf("empty")
	}
	return n, nil
}

func (a *App) sessionOpenedMessage(id string) string {
	conv, err := a.platform.Store().GetConversation(context.Background(), id)
	if err != nil {
		return fmt.Sprintf("opened conversation %s", id)
	}
	title := strings.TrimSpace(conv.Title)
	if title == "" {
		title = "(untitled)"
	}
	eng := strings.TrimSpace(conv.TaskID)
	if eng == "" {
		eng = "unscoped"
	}
	msg := fmt.Sprintf("opened session %s (%s) — engagement %s", title, conv.ID, eng)
	if runID := a.currentRunID(); runID != "" {
		msg += " · run " + runID
	}
	return msg
}

// sessionCommand handles `/session [open <id>|new [title]|rename <title>]`.
func (a *App) sessionCommand(args []string) string {
	if a.platform == nil || a.platform.Store() == nil {
		return "workspace unavailable"
	}
	ctx := context.Background()
	sub := "show"
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "show", "status", "":
		conv, ok := a.activeConversationSnapshot(ctx)
		if !ok {
			return fmt.Sprintf("current session: %s (not persisted yet — it is created on your first prompt)", a.currentConversationID())
		}
		title := strings.TrimSpace(conv.Title)
		if title == "" {
			title = "(untitled)"
		}
		eng := strings.TrimSpace(conv.TaskID)
		if eng == "" {
			eng = "unscoped"
		}
		msg := fmt.Sprintf("session: %s\nid: %s\nengagement: %s\nruntime: %s\nupdated: %s",
			title, conv.ID, eng, emptyDash(conv.RuntimeID), conv.UpdatedAt.Local().Format("2006-01-02 15:04:05"))
		if runID := a.currentRunID(); runID != "" {
			msg += "\nrun: " + runID
		}
		return msg
	case "open":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return "usage: /session open <id>"
		}
		convs, _ := a.listSessions(ctx)
		id := a.resolveSessionArg(convs, args[1])
		if err := a.OpenConversation(ctx, id); err != nil {
			return err.Error()
		}
		return a.sessionOpenedMessage(id)
	case "new":
		title := strings.TrimSpace(strings.Join(args[1:], " "))
		conv, err := a.NewConversation(ctx, "", title)
		if err != nil {
			return err.Error()
		}
		return a.newSessionMessage(conv)
	case "fork":
		return a.forkSessionCommand(args[1:])
	case "rename":
		title := strings.TrimSpace(strings.Join(args[1:], " "))
		if title == "" {
			return "usage: /session rename <title>"
		}
		conv, err := a.ensureConversation(ctx)
		if err != nil {
			return err.Error()
		}
		updated, uerr := a.platform.Store().UpdateConversationTitle(ctx, conv.ID, title)
		if uerr != nil {
			return uerr.Error()
		}
		a.cacheConversation(updated)
		return fmt.Sprintf("renamed session %s to %q", updated.ID, updated.Title)
	default:
		return "usage: /session [show | open <id> | new [title] | rename <title>]"
	}
}

func (a *App) newSessionMessage(conv platform.Conversation) string {
	title := strings.TrimSpace(conv.Title)
	if title == "" {
		title = "(untitled)"
	}
	eng := strings.TrimSpace(conv.TaskID)
	if eng == "" {
		eng = "unscoped"
	}
	return fmt.Sprintf("started new session %s (%s) — engagement %s", title, conv.ID, eng)
}

// forkCommand implements `/session fork [title]` (and `/new --fork`).
func (a *App) forkSessionCommand(args []string) string {
	if a.platform == nil || a.platform.Store() == nil {
		return "workspace unavailable"
	}
	ctx := context.Background()
	var source *platform.Conversation
	if cur, ok := a.activeConversationSnapshot(ctx); ok {
		c := cur
		source = &c
	}
	title := strings.TrimSpace(strings.Join(args, " "))
	conv, err := a.forkConversation(ctx, source, "", title)
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("forked session into %s (%s) — engagement %s; the source conversation is preserved",
		emptyDash(conv.Title), conv.ID, emptyDash(conv.TaskID))
}
