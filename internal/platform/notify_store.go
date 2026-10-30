package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Notification channel storage and delivery log.

// ListNotifyChannels returns channels, newest first.
func (s *Store) ListNotifyChannels(ctx context.Context) ([]NotifyChannel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, kind, url, secret, events_json, enabled, created_at, updated_at
		FROM notify_channels ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var channels []NotifyChannel
	for rows.Next() {
		var channel NotifyChannel
		var events string
		var enabled int
		var created, updated int64
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Kind, &channel.URL, &channel.Secret,
			&events, &enabled, &created, &updated); err != nil {
			return nil, err
		}
		channel.Enabled = enabled != 0
		channel.CreatedAt, channel.UpdatedAt = fromMS(created), fromMS(updated)
		_ = json.Unmarshal([]byte(events), &channel.Events)
		if channel.Events == nil {
			channel.Events = []string{}
		}
		channels = append(channels, channel)
	}
	return channels, rows.Err()
}

// SaveNotifyChannel creates or updates a channel.
func (s *Store) SaveNotifyChannel(ctx context.Context, channel NotifyChannel) (NotifyChannel, error) {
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
	events, err := json.Marshal(channel.Events)
	if err != nil {
		return NotifyChannel{}, err
	}
	now := time.Now()
	channel.UpdatedAt = now
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NotifyChannel{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if channel.ID == "" {
		channel.ID = NewID("ntf")
		channel.CreatedAt = now
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_channels
			(id, name, kind, url, secret, events_json, enabled, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			channel.ID, channel.Name, channel.Kind, channel.URL, channel.Secret, string(events),
			boolInt(channel.Enabled), ms(now), ms(now)); err != nil {
			return NotifyChannel{}, err
		}
	} else {
		var created int64
		if err := tx.QueryRowContext(ctx, `SELECT created_at FROM notify_channels WHERE id = ?`, channel.ID).Scan(&created); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return NotifyChannel{}, ErrNotFound
			}
			return NotifyChannel{}, err
		}
		channel.CreatedAt = fromMS(created)
		if _, err := tx.ExecContext(ctx, `UPDATE notify_channels SET name = ?, kind = ?, url = ?, secret = ?,
			events_json = ?, enabled = ?, updated_at = ? WHERE id = ?`,
			channel.Name, channel.Kind, channel.URL, channel.Secret, string(events),
			boolInt(channel.Enabled), ms(now), channel.ID); err != nil {
			return NotifyChannel{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return NotifyChannel{}, err
	}
	return channel, nil
}

// DeleteNotifyChannel removes a channel.
func (s *Store) DeleteNotifyChannel(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AddNotifyDelivery records one delivery attempt.
func (s *Store) AddNotifyDelivery(ctx context.Context, delivery NotifyDelivery) (NotifyDelivery, error) {
	if delivery.ID == "" {
		delivery.ID = NewID("dlv")
	}
	if delivery.CreatedAt.IsZero() {
		delivery.CreatedAt = time.Now()
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO notify_deliveries
		(id, channel_id, event, status, error, created_at) VALUES(?,?,?,?,?,?)`,
		delivery.ID, delivery.ChannelID, delivery.Event, delivery.Status, delivery.Error,
		ms(delivery.CreatedAt)); err != nil {
		return NotifyDelivery{}, err
	}
	return delivery, nil
}

// ListNotifyDeliveries returns recent delivery rows.
func (s *Store) ListNotifyDeliveries(ctx context.Context, limit int) ([]NotifyDelivery, error) {
	limit = clampLimit(limit, 200)
	rows, err := s.db.QueryContext(ctx, `SELECT id, channel_id, event, status, error, created_at
		FROM notify_deliveries ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var deliveries []NotifyDelivery
	for rows.Next() {
		var delivery NotifyDelivery
		var created int64
		if err := rows.Scan(&delivery.ID, &delivery.ChannelID, &delivery.Event, &delivery.Status, &delivery.Error, &created); err != nil {
			return nil, err
		}
		delivery.CreatedAt = fromMS(created)
		deliveries = append(deliveries, delivery)
	}
	return deliveries, rows.Err()
}
