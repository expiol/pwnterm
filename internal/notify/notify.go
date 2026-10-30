// Package notify delivers workspace events to chat/webhook endpoints. It has no
// dependency on the desktop shell or the platform store: callers pass a channel
// description and an event, and get an error back for delivery bookkeeping.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Channel kinds.
const (
	KindWebhook = "webhook"
	KindFeishu  = "feishu"
)

// Event kinds emitted by the workspace.
const (
	EventApproval = "approval_requested"
	EventFinding  = "finding"
	EventReport   = "report_generated"
	EventTask     = "task_done"
	EventAll      = "all"
)

// Channel is one delivery target.
type Channel struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	URL     string   `json:"url"`
	Secret  string   `json:"secret,omitempty"`
	Events  []string `json:"events"`
	Enabled bool     `json:"enabled"`
}

// Event is the message payload.
type Event struct {
	Kind     string    `json:"kind"`
	Title    string    `json:"title"`
	Text     string    `json:"text"`
	TaskID   string    `json:"taskId,omitempty"`
	TaskName string    `json:"taskName,omitempty"`
	Severity string    `json:"severity,omitempty"`
	URL      string    `json:"url,omitempty"`
	At       time.Time `json:"at"`
}

// Sender performs the HTTP delivery.
type Sender struct {
	Client *http.Client
}

// NewSender builds a sender with a conservative timeout.
func NewSender() *Sender {
	return &Sender{Client: &http.Client{Timeout: 10 * time.Second}}
}

// Supports reports whether the channel subscribes to event kind.
func Supports(channel Channel, kind string) bool {
	for _, event := range channel.Events {
		if event == EventAll || event == kind {
			return true
		}
	}
	return false
}

// Send delivers one event to one channel.
func (s *Sender) Send(ctx context.Context, channel Channel, event Event) error {
	rawURL := strings.TrimSpace(channel.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid channel URL")
	}
	if event.At.IsZero() {
		event.At = time.Now()
	}
	body, contentType, err := buildPayload(channel, event)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("User-Agent", "AutoPentest-Go/notify")
	response, err := s.client().Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("channel responded %d", response.StatusCode)
	}
	return nil
}

func (s *Sender) client() *http.Client {
	if s != nil && s.Client != nil {
		return s.Client
	}
	return http.DefaultClient
}

func buildPayload(channel Channel, event Event) ([]byte, string, error) {
	switch strings.ToLower(channel.Kind) {
	case KindFeishu:
		text := formatText(event)
		if strings.TrimSpace(channel.Secret) != "" {
			timestamp := fmt.Sprintf("%d", time.Now().Unix())
			sign, err := feishuSign(timestamp, channel.Secret)
			if err != nil {
				return nil, "", err
			}
			return marshal(map[string]any{
				"timestamp": timestamp,
				"sign":      sign,
				"msg_type":  "text",
				"content":   map[string]string{"text": text},
			})
		}
		return marshal(map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": text},
		})
	case KindWebhook, "":
		return marshal(map[string]any{
			"event":    event.Kind,
			"title":    event.Title,
			"text":     event.Text,
			"task_id":  event.TaskID,
			"task":     event.TaskName,
			"severity": event.Severity,
			"url":      event.URL,
			"at":       event.At.Format(time.RFC3339),
		})
	default:
		return nil, "", fmt.Errorf("unsupported channel kind %q", channel.Kind)
	}
}

func marshal(payload any) ([]byte, string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	return encoded, "application/json", nil
}

func formatText(event Event) string {
	var b strings.Builder
	b.WriteString(event.Title)
	if event.Severity != "" {
		b.WriteString(" [")
		b.WriteString(event.Severity)
		b.WriteString("]")
	}
	if event.Text != "" {
		b.WriteString("\n")
		b.WriteString(event.Text)
	}
	if event.TaskName != "" {
		b.WriteString("\n任务：")
		b.WriteString(event.TaskName)
	}
	if event.URL != "" {
		b.WriteString("\n")
		b.WriteString(event.URL)
	}
	return b.String()
}

// feishuSign implements the custom-bot signature: HMAC-SHA256 with key
// "<timestamp>\n<secret>" over an empty message, base64 encoded.
func feishuSign(timestamp, secret string) (string, error) {
	key := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(""))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}
