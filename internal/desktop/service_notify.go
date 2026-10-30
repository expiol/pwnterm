package desktop

import (
	"strings"
	"time"

	"autopentest-go/internal/notify"
	"autopentest-go/internal/platform"
)

// Notification channels and delivery.

// NotifyChannel is the Wails-facing channel type.
type NotifyChannel = platform.NotifyChannel

// NotifyDelivery is the Wails-facing delivery record.
type NotifyDelivery = platform.NotifyDelivery

// ListNotifyChannels returns configured notification targets.
func (a *Service) ListNotifyChannels() ([]NotifyChannel, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListNotifyChannels(a.platformCtx())
}

// SaveNotifyChannel creates or updates a notification target.
func (a *Service) SaveNotifyChannel(channel NotifyChannel) (NotifyChannel, error) {
	svc, err := a.platformRef()
	if err != nil {
		return NotifyChannel{}, err
	}
	return svc.Store().SaveNotifyChannel(a.platformCtx(), channel)
}

// DeleteNotifyChannel removes a target.
func (a *Service) DeleteNotifyChannel(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteNotifyChannel(a.platformCtx(), id)
}

// TestNotifyChannel sends a sample event synchronously.
func (a *Service) TestNotifyChannel(channel NotifyChannel) error {
	sender := notify.NewSender()
	return sender.Send(a.platformCtx(), toNotifyChannel(channel), notify.Event{
		Kind: "test", Title: "AutoPentest Go 测试消息", Text: "通知通道配置有效。", At: time.Now(),
	})
}

// ListNotifyDeliveries returns recent delivery attempts.
func (a *Service) ListNotifyDeliveries(limit int) ([]NotifyDelivery, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListNotifyDeliveries(a.platformCtx(), limit)
}

// ensureNotifyHook routes platform events into the dispatcher.
func (a *Service) ensureNotifyHook() {
	if a.platform == nil {
		return
	}
	a.platform.SetNotifyHook(func(event platform.NotifyEvent) {
		go a.deliverNotify(event)
	})
}

func (a *Service) deliverNotify(event platform.NotifyEvent) {
	svc, err := a.platformRef()
	if err != nil {
		return
	}
	ctx := a.platformCtx()
	channels, err := svc.Store().ListNotifyChannels(ctx)
	if err != nil {
		return
	}
	for _, channel := range channels {
		if !channel.Enabled || !notify.Supports(toNotifyChannel(channel), event.Kind) {
			continue
		}
		sender := notify.NewSender()
		attemptErr := sender.Send(ctx, toNotifyChannel(channel), notify.Event{
			Kind: event.Kind, Title: event.Title, Text: event.Text,
			TaskID: event.TaskID, TaskName: event.TaskName,
			Severity: event.Severity, URL: event.URL, At: time.Now(),
		})
		if attemptErr != nil {
			// One retry for transient network/5xx failures.
			time.Sleep(300 * time.Millisecond)
			attemptErr = sender.Send(ctx, toNotifyChannel(channel), notify.Event{
				Kind: event.Kind, Title: event.Title, Text: event.Text,
				TaskID: event.TaskID, TaskName: event.TaskName,
				Severity: event.Severity, URL: event.URL, At: time.Now(),
			})
		}
		status := "delivered"
		message := ""
		if attemptErr != nil {
			status = "failed"
			message = attemptErr.Error()
		}
		_, _ = svc.Store().AddNotifyDelivery(ctx, platform.NotifyDelivery{
			ChannelID: channel.ID, Event: event.Kind, Status: status, Error: message,
		})
	}
}

func toNotifyChannel(channel platform.NotifyChannel) notify.Channel {
	return notify.Channel{
		ID: channel.ID, Name: channel.Name, Kind: channel.Kind, URL: channel.URL,
		Secret: channel.Secret, Events: channel.Events, Enabled: channel.Enabled,
	}
}

// notifyApproval emits an approval request event.
func (a *Service) notifyApproval(request DesktopPermissionRequest, taskID, taskName string) {
	if a.platform == nil {
		return
	}
	text := request.ToolName
	if strings.TrimSpace(request.RiskReason) != "" {
		text += " · " + request.RiskReason
	}
	go a.deliverNotify(platform.NotifyEvent{
		Kind: platform.NotifyEventApproval, Title: "待审批工具调用：" + request.ToolName,
		Text: text, TaskID: taskID, TaskName: taskName, Severity: request.RiskLevel,
	})
}
