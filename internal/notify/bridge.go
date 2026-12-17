// Package notify provides bidirectional remote awareness and operator control:
//   - Outbound signed Webhooks (using platform notify_channels + notify_deliveries)
//   - Telegram Bot via Long Polling (no public IP required): streams findings and
//     progress updates, renders interactive Approve/Deny inline buttons for frozen L3
//     hypothesis branches, and routes operator text replies directly into the
//     orchestrator's Steering Inbox.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

// Controller abstracts the autonomous scheduler actions triggered by remote IM commands.
type Controller interface {
	StartTask(ctx context.Context, taskID string) error
	StopTask(taskID string) bool
	ActiveTaskIDs() []string
	Steer(ctx context.Context, taskID, source, author, instruction string) (platform.SteeringMessage, error)
	ResolveApproval(ctx context.Context, approvalID, decision, by, feedback string) (platform.Approval, *platform.Hypothesis, error)
}

// Config configures the notification and bidirectional Telegram bridge.
type Config struct {
	Platform       *platform.Service
	Controller     Controller
	TelegramToken  string
	TelegramChatID string // Required to authorize incoming Telegram steering/approvals
	TelegramAPIURL string // Defaults to https://api.telegram.org
	HTTPClient     *http.Client
}

// Bridge manages outbound webhook/Telegram dispatches and inbound Telegram long-polling.
type Bridge struct {
	cfg    Config
	client *http.Client
}

// NewBridge constructs a notification & remote-steering bridge.
func NewBridge(cfg Config) *Bridge {
	if cfg.TelegramAPIURL == "" {
		cfg.TelegramAPIURL = "https://api.telegram.org"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 35 * time.Second}
	}
	return &Bridge{cfg: cfg, client: client}
}

// DispatchNotifyEvent delivers a platform NotifyEvent to all matching webhook channels
// and to Telegram when configured.
func (b *Bridge) DispatchNotifyEvent(ctx context.Context, ev platform.NotifyEvent) {
	b.dispatchWebhooks(ctx, ev)
	if b.telegramEnabled() {
		b.sendTelegramEvent(ctx, ev)
	}
}

// StartTelegramPolling runs the zero-public-IP Telegram getUpdates loop until ctx is cancelled.
func (b *Bridge) StartTelegramPolling(ctx context.Context) {
	if !b.telegramEnabled() {
		return
	}
	var offset int64
	for ctx.Err() == nil {
		nextOffset, err := b.pollTelegramOnce(ctx, offset, 25)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}
		offset = nextOffset
	}
}

func (b *Bridge) telegramEnabled() bool {
	return strings.TrimSpace(b.cfg.TelegramToken) != "" && strings.TrimSpace(b.cfg.TelegramChatID) != ""
}

func (b *Bridge) dispatchWebhooks(ctx context.Context, ev platform.NotifyEvent) {
	if b.cfg.Platform == nil {
		return
	}
	store := b.cfg.Platform.Store()
	channels, err := store.ListNotifyChannels(ctx)
	if err != nil || len(channels) == 0 {
		return
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	for _, ch := range channels {
		if !ch.Enabled || !channelMatchesEvent(ch.Events, ev.Kind) {
			continue
		}
		body := payload
		if ch.Kind == "feishu" {
			body, _ = json.Marshal(map[string]any{
				"msg_type": "text",
				"content":  map[string]string{"text": formatPlainEvent(ev)},
			})
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, ch.URL, bytes.NewReader(body))
		if rerr != nil {
			_, _ = store.AddNotifyDelivery(ctx, platform.NotifyDelivery{ChannelID: ch.ID, Event: ev.Kind, Status: "failed", Error: rerr.Error()})
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if ch.Secret != "" {
			mac := hmac.New(sha256.New, []byte(ch.Secret))
			_, _ = mac.Write(body)
			req.Header.Set("X-PwnTerm-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, derr := b.client.Do(req)
		if derr != nil {
			_, _ = store.AddNotifyDelivery(ctx, platform.NotifyDelivery{ChannelID: ch.ID, Event: ev.Kind, Status: "failed", Error: derr.Error()})
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_, _ = store.AddNotifyDelivery(ctx, platform.NotifyDelivery{ChannelID: ch.ID, Event: ev.Kind, Status: "delivered"})
		} else {
			_, _ = store.AddNotifyDelivery(ctx, platform.NotifyDelivery{ChannelID: ch.ID, Event: ev.Kind, Status: "failed", Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
		}
	}
}

func channelMatchesEvent(events []string, kind string) bool {
	if len(events) == 0 {
		return true
	}
	for _, e := range events {
		if e == "all" || e == "*" || strings.EqualFold(e, kind) {
			return true
		}
	}
	return false
}

func formatPlainEvent(ev platform.NotifyEvent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[PwnTerm] %s\n", ev.Title)
	if ev.TaskID != "" {
		fmt.Fprintf(&b, "Task: %s\n", ev.TaskID)
	}
	if ev.Text != "" {
		b.WriteString(ev.Text + "\n")
	}
	if ev.ApprovalID != "" {
		fmt.Fprintf(&b, "Approval ID: %s\nReply /approve %s or /deny %s", ev.ApprovalID, ev.ApprovalID, ev.ApprovalID)
	}
	return strings.TrimSpace(b.String())
}

// ---------------------------------------------------------------------------
// Telegram Bot Integration

type tgUpdateResponse struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message,omitempty"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Text      string `json:"text"`
	Chat      struct {
		ID int64 `json:"id"`
	} `json:"chat"`
	From struct {
		Username string `json:"username"`
	} `json:"from"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	Data    string     `json:"data"`
	Message *tgMessage `json:"message,omitempty"`
	From    struct {
		Username string `json:"username"`
	} `json:"from"`
}

func (b *Bridge) sendTelegramEvent(ctx context.Context, ev platform.NotifyEvent) {
	msg := map[string]any{
		"chat_id": b.cfg.TelegramChatID,
		"text":    formatPlainEvent(ev),
	}
	if ev.Kind == platform.NotifyEventApproval && ev.ApprovalID != "" {
		msg["reply_markup"] = map[string]any{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "Approve Branch", "callback_data": "apv:approved:" + ev.ApprovalID},
					{"text": "Deny Branch", "callback_data": "apv:denied:" + ev.ApprovalID},
				},
			},
		}
	}
	_ = b.tgPost(ctx, "sendMessage", msg)
}

func (b *Bridge) sendTelegramText(ctx context.Context, text string) {
	if !b.telegramEnabled() || strings.TrimSpace(text) == "" {
		return
	}
	_ = b.tgPost(ctx, "sendMessage", map[string]any{
		"chat_id": b.cfg.TelegramChatID,
		"text":    text,
	})
}

func (b *Bridge) pollTelegramOnce(ctx context.Context, offset int64, timeoutSec int) (int64, error) {
	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?offset=%d&timeout=%d",
		strings.TrimRight(b.cfg.TelegramAPIURL, "/"), b.cfg.TelegramToken, offset, timeoutSec)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return offset, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return offset, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return offset, err
	}
	var parsed tgUpdateResponse
	if err := json.Unmarshal(raw, &parsed); err != nil || !parsed.OK {
		return offset, fmt.Errorf("telegram getUpdates status=%d", resp.StatusCode)
	}
	next := offset
	for _, u := range parsed.Result {
		if u.UpdateID >= next {
			next = u.UpdateID + 1
		}
		b.handleTelegramUpdate(ctx, u)
	}
	return next, nil
}

func (b *Bridge) handleTelegramUpdate(ctx context.Context, u tgUpdate) {
	allowedChat := strings.TrimSpace(b.cfg.TelegramChatID)
	if u.CallbackQuery != nil {
		cb := u.CallbackQuery
		if cb.Message == nil || strconv.FormatInt(cb.Message.Chat.ID, 10) != allowedChat {
			return
		}
		parts := strings.SplitN(cb.Data, ":", 3)
		if len(parts) == 3 && parts[0] == "apv" && b.cfg.Controller != nil {
			decision, approvalID := parts[1], parts[2]
			author := "telegram:@" + cb.From.Username
			_, _, err := b.cfg.Controller.ResolveApproval(ctx, approvalID, decision, author, "")
			reply := fmt.Sprintf("Approval %s -> %s", approvalID, decision)
			if err != nil {
				reply = "Approval error: " + err.Error()
			}
			_ = b.tgPost(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": cb.ID, "text": reply})
			b.sendTelegramText(ctx, reply)
		}
		return
	}

	if u.Message == nil || strconv.FormatInt(u.Message.Chat.ID, 10) != allowedChat {
		return
	}
	text := strings.TrimSpace(u.Message.Text)
	if text == "" {
		return
	}
	reply := b.HandleOperatorCommand(ctx, "telegram", u.Message.From.Username, text)
	if reply != "" {
		b.sendTelegramText(ctx, reply)
	}
}

// HandleOperatorCommand processes slash commands (/status, /approve, /deny,
// /start_task, /stop, /steer) or plain-text steering directives from IM channels.
func (b *Bridge) HandleOperatorCommand(ctx context.Context, source, author, text string) string {
	text = strings.TrimSpace(text)
	if b.cfg.Controller == nil || b.cfg.Platform == nil {
		return "Controller is not attached."
	}
	store := b.cfg.Platform.Store()

	if strings.HasPrefix(text, "/") {
		fields := strings.Fields(text)
		cmd := strings.ToLower(fields[0])
		if idx := strings.IndexByte(cmd, '@'); idx > 0 {
			cmd = cmd[:idx]
		}
		switch cmd {
		case "/status":
			taskID := b.resolveTargetTaskID(ctx, fields[1:])
			if taskID == "" {
				return "No active or recent task found."
			}
			board, err := store.BuildSituationBoard(ctx, taskID)
			if err != nil {
				return "Error: " + err.Error()
			}
			return orchestrator.RenderBoardForPrompt(board, "")
		case "/approve", "/deny":
			if len(fields) < 2 {
				return fmt.Sprintf("Usage: %s <approval_id> [optional note]", cmd)
			}
			decision := platform.ApprovalApproved
			if cmd == "/deny" {
				decision = platform.ApprovalDenied
			}
			note := ""
			if len(fields) > 2 {
				note = strings.Join(fields[2:], " ")
			}
			app, hyp, err := b.cfg.Controller.ResolveApproval(ctx, fields[1], decision, source+":"+author, note)
			if err != nil {
				return "Resolve failed: " + err.Error()
			}
			if hyp != nil {
				return fmt.Sprintf("Resolved %s -> %s (branch %s is now %s)", app.ID, decision, hyp.ID, hyp.Status)
			}
			return fmt.Sprintf("Resolved %s -> %s", app.ID, decision)
		case "/start_task":
			if len(fields) < 2 {
				return "Usage: /start_task <task_id>"
			}
			if err := b.cfg.Controller.StartTask(context.Background(), fields[1]); err != nil {
				return "Start failed: " + err.Error()
			}
			return "Started autonomous task " + fields[1]
		case "/stop":
			taskID := b.resolveTargetTaskID(ctx, fields[1:])
			if taskID == "" {
				return "Usage: /stop <task_id>"
			}
			if b.cfg.Controller.StopTask(taskID) {
				return "Paused autonomous task " + taskID
			}
			return "Task " + taskID + " is not currently running."
		case "/steer":
			if len(fields) < 3 {
				return "Usage: /steer <task_id> <instruction>"
			}
			msg, err := b.cfg.Controller.Steer(ctx, fields[1], source, author, strings.Join(fields[2:], " "))
			if err != nil {
				return "Steer failed: " + err.Error()
			}
			return fmt.Sprintf("Steering #%d queued for %s", msg.Seq, msg.TaskID)
		default:
			return "Commands: /status [task_id], /approve <apv_id> [note], /deny <apv_id> [note], /steer <task_id> <msg>, /start_task <task_id>, /stop [task_id] — or send plain text to steer the active task."
		}
	}

	// Plain text message steers the currently active task (when unambiguously 1 active task, or most recent running task)
	taskID := b.resolveTargetTaskID(ctx, nil)
	if taskID == "" {
		return "No active task to steer. Use /steer <task_id> <instruction>."
	}
	msg, err := b.cfg.Controller.Steer(ctx, taskID, source, author, text)
	if err != nil {
		return "Steer failed: " + err.Error()
	}
	return fmt.Sprintf("Steering #%d delivered to task %s.", msg.Seq, msg.TaskID)
}

func (b *Bridge) resolveTargetTaskID(ctx context.Context, args []string) string {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	active := b.cfg.Controller.ActiveTaskIDs()
	if len(active) > 0 {
		return active[0]
	}
	if b.cfg.Platform != nil {
		tasks, _ := b.cfg.Platform.Store().ListTasks(ctx, platform.TaskFilter{Limit: 1})
		if len(tasks) > 0 {
			return tasks[0].ID
		}
	}
	return ""
}

func (b *Bridge) tgPost(ctx context.Context, method string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", strings.TrimRight(b.cfg.TelegramAPIURL, "/"), b.cfg.TelegramToken, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return nil
}
