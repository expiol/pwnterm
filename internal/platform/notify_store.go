package platform

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Notification channel storage and delivery log (backed by config/notify_channels.json
// and logs/notify_deliveries.jsonl, mode 0600).

const maxNotifyDeliveriesLogLines = 5000

func (s *Store) notifyChannelsPath() string {
	dir := s.WorkspaceConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "notify_channels.json")
}

func (s *Store) notifyDeliveriesPath() string {
	dir := s.WorkspaceLogsDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "notify_deliveries.jsonl")
}

// ListNotifyChannels returns channels, newest first.
func (s *Store) ListNotifyChannels(_ context.Context) ([]NotifyChannel, error) {
	path := s.notifyChannelsPath()
	if path == "" {
		return nil, fmt.Errorf("store workspace config directory is unavailable")
	}
	var channels []NotifyChannel
	ok, err := s.readJSONFile(path, &channels)
	if err != nil || !ok {
		return nil, err
	}
	for i := range channels {
		if channels[i].Events == nil {
			channels[i].Events = []string{}
		}
	}
	for i, j := 0, len(channels)-1; i < j; i, j = i+1, j-1 {
		channels[i], channels[j] = channels[j], channels[i]
	}
	sort.SliceStable(channels, func(i, j int) bool {
		return channels[i].CreatedAt.After(channels[j].CreatedAt)
	})
	return channels, nil
}

// SaveNotifyChannel creates or updates a channel.
func (s *Store) SaveNotifyChannel(_ context.Context, channel NotifyChannel) (NotifyChannel, error) {
	channel.Name = strings.TrimSpace(channel.Name)
	channel.Kind = strings.ToLower(strings.TrimSpace(channel.Kind))
	channel.URL = strings.TrimSpace(channel.URL)
	channel.Secret = strings.TrimSpace(channel.Secret)
	if channel.Name == "" {
		return NotifyChannel{}, fmt.Errorf("channel name is required")
	}
	if channel.Kind == "" {
		channel.Kind = "webhook"
	}
	if channel.Kind != "webhook" && channel.Kind != "feishu" {
		return NotifyChannel{}, fmt.Errorf("channel kind must be webhook or feishu")
	}
	if channel.URL == "" {
		return NotifyChannel{}, fmt.Errorf("channel URL is required")
	}
	if parsed, err := url.Parse(channel.URL); err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return NotifyChannel{}, fmt.Errorf("channel URL must be an absolute http(s) URL")
	}
	if len(channel.Events) == 0 {
		channel.Events = []string{"all"}
	}
	path := s.notifyChannelsPath()
	if path == "" {
		return NotifyChannel{}, fmt.Errorf("store workspace config directory is unavailable")
	}
	now := time.Now()
	channel.UpdatedAt = now

	var channels []NotifyChannel
	err := s.updateJSONFile(path, &channels, func(_ bool) (any, error) {
		if channel.ID == "" {
			channel.ID = NewID("ntf")
			channel.CreatedAt = now
			channels = append(channels, channel)
			return channels, nil
		}
		found := false
		for i := range channels {
			if channels[i].ID == channel.ID {
				channel.CreatedAt = channels[i].CreatedAt
				channels[i] = channel
				found = true
				break
			}
		}
		if !found {
			return nil, ErrNotFound
		}
		return channels, nil
	})
	if err != nil {
		return NotifyChannel{}, err
	}
	return channel, nil
}

// DeleteNotifyChannel removes a channel.
func (s *Store) DeleteNotifyChannel(_ context.Context, id string) error {
	path := s.notifyChannelsPath()
	if path == "" {
		return fmt.Errorf("store workspace config directory is unavailable")
	}
	var channels []NotifyChannel
	return s.updateJSONFile(path, &channels, func(exists bool) (any, error) {
		if !exists {
			return nil, ErrNotFound
		}
		out := make([]NotifyChannel, 0, len(channels))
		found := false
		for _, c := range channels {
			if c.ID == id {
				found = true
				continue
			}
			out = append(out, c)
		}
		if !found {
			return nil, ErrNotFound
		}
		return out, nil
	})
}

// AddNotifyDelivery records one delivery attempt.
func (s *Store) AddNotifyDelivery(_ context.Context, delivery NotifyDelivery) (NotifyDelivery, error) {
	path := s.notifyDeliveriesPath()
	if path == "" {
		return NotifyDelivery{}, fmt.Errorf("store workspace logs directory is unavailable")
	}
	if delivery.ID == "" {
		delivery.ID = NewID("dlv")
	}
	if delivery.CreatedAt.IsZero() {
		delivery.CreatedAt = time.Now()
	}
	if err := appendAndBoundJSONLine(s, path, delivery, maxNotifyDeliveriesLogLines); err != nil {
		return NotifyDelivery{}, err
	}
	return delivery, nil
}

// ListNotifyDeliveries returns recent delivery rows, newest first.
func (s *Store) ListNotifyDeliveries(_ context.Context, limit int) ([]NotifyDelivery, error) {
	limit = clampLimit(limit, 200)
	path := s.notifyDeliveriesPath()
	if path == "" {
		return nil, fmt.Errorf("store workspace logs directory is unavailable")
	}
	deliveries, err := readJSONLines[NotifyDelivery](s, path)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(deliveries)-1; i < j; i, j = i+1, j-1 {
		deliveries[i], deliveries[j] = deliveries[j], deliveries[i]
	}
	sort.SliceStable(deliveries, func(i, j int) bool {
		return deliveries[i].CreatedAt.After(deliveries[j].CreatedAt)
	})
	if len(deliveries) > limit {
		deliveries = deliveries[:limit]
	}
	return deliveries, nil
}
