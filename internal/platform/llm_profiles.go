package platform

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LLM profile storage. Profiles are local, single-user model endpoints selected
// per task; the default profile backs sessions without a task binding.

// ListLLMProfiles returns profiles, default first then most recently updated.
func (s *Store) ListLLMProfiles(ctx context.Context) ([]LLMProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, provider, base_url, api_key, model, is_default, created_at, updated_at
		FROM llm_profiles ORDER BY is_default DESC, updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []LLMProfile
	for rows.Next() {
		profile, err := scanLLMProfile(rows)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, profile)
	}
	return profiles, rows.Err()
}

// GetLLMProfile loads one profile.
func (s *Store) GetLLMProfile(ctx context.Context, id string) (LLMProfile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, name, provider, base_url, api_key, model, is_default, created_at, updated_at
		FROM llm_profiles WHERE id = ?`, id)
	profile, err := scanLLMProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return LLMProfile{}, ErrNotFound
	}
	return profile, err
}

// GetDefaultLLMProfile returns the profile flagged as default.
func (s *Store) GetDefaultLLMProfile(ctx context.Context) (LLMProfile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, name, provider, base_url, api_key, model, is_default, created_at, updated_at
		FROM llm_profiles WHERE is_default = 1 ORDER BY updated_at DESC LIMIT 1`)
	profile, err := scanLLMProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return LLMProfile{}, ErrNotFound
	}
	return profile, err
}

// SaveLLMProfile creates or updates a profile. Marking it default clears the
// flag on every other row in the same transaction.
func (s *Store) SaveLLMProfile(ctx context.Context, profile LLMProfile) (LLMProfile, error) {
	profile.Name = strings.TrimSpace(profile.Name)
	profile.Provider = strings.ToLower(strings.TrimSpace(profile.Provider))
	profile.BaseURL = strings.TrimSpace(profile.BaseURL)
	profile.APIKey = strings.TrimSpace(profile.APIKey)
	profile.Model = strings.TrimSpace(profile.Model)
	if profile.Name == "" {
		return LLMProfile{}, fmt.Errorf("profile name is required")
	}
	if profile.Provider == "" {
		profile.Provider = "anthropic"
	}
	now := time.Now()
	profile.UpdatedAt = now
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LLMProfile{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if profile.ID == "" {
		profile.ID = NewID("llm")
		profile.CreatedAt = now
		if _, err := tx.ExecContext(ctx, `INSERT INTO llm_profiles
			(id, name, provider, base_url, api_key, model, is_default, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			profile.ID, profile.Name, profile.Provider, profile.BaseURL, profile.APIKey,
			profile.Model, boolInt(profile.IsDefault), ms(now), ms(now)); err != nil {
			return LLMProfile{}, err
		}
	} else {
		var created int64
		if err := tx.QueryRowContext(ctx, `SELECT created_at FROM llm_profiles WHERE id = ?`, profile.ID).Scan(&created); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return LLMProfile{}, ErrNotFound
			}
			return LLMProfile{}, err
		}
		profile.CreatedAt = fromMS(created)
		if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET name = ?, provider = ?, base_url = ?,
			api_key = ?, model = ?, is_default = ?, updated_at = ? WHERE id = ?`,
			profile.Name, profile.Provider, profile.BaseURL, profile.APIKey, profile.Model,
			boolInt(profile.IsDefault), ms(now), profile.ID); err != nil {
			return LLMProfile{}, err
		}
	}
	if profile.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET is_default = 0 WHERE id != ?`, profile.ID); err != nil {
			return LLMProfile{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return LLMProfile{}, err
	}
	return profile, nil
}

// DeleteLLMProfile removes a profile. Tasks referencing it fall back to the
// default profile (or the app settings).
func (s *Store) DeleteLLMProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDefaultLLMProfile marks one profile as the default and clears the rest.
func (s *Store) SetDefaultLLMProfile(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET is_default = 0`); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET is_default = 1, updated_at = ? WHERE id = ?`,
		ms(time.Now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func scanLLMProfile(sc scanner) (LLMProfile, error) {
	var profile LLMProfile
	var isDefault int
	var created, updated int64
	if err := sc.Scan(&profile.ID, &profile.Name, &profile.Provider, &profile.BaseURL,
		&profile.APIKey, &profile.Model, &isDefault, &created, &updated); err != nil {
		return LLMProfile{}, err
	}
	profile.IsDefault = isDefault != 0
	profile.CreatedAt, profile.UpdatedAt = fromMS(created), fromMS(updated)
	return profile, nil
}
