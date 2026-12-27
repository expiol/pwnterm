package platform

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// LLM profile storage (backed by config/llm_profiles.json, mode 0600). Profiles
// are local, single-user model endpoints selected per task; the default profile
// backs sessions without a task binding.

func (s *Store) llmProfilesPath() string {
	dir := s.WorkspaceConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "llm_profiles.json")
}

// ListLLMProfiles returns profiles, default first then most recently updated.
func (s *Store) ListLLMProfiles(_ context.Context) ([]LLMProfile, error) {
	path := s.llmProfilesPath()
	if path == "" {
		return nil, fmt.Errorf("store workspace config directory is unavailable")
	}
	var profiles []LLMProfile
	ok, err := s.readJSONFile(path, &profiles)
	if err != nil || !ok {
		return nil, err
	}
	sort.SliceStable(profiles, func(i, j int) bool {
		if profiles[i].IsDefault != profiles[j].IsDefault {
			return profiles[i].IsDefault
		}
		return profiles[i].UpdatedAt.After(profiles[j].UpdatedAt)
	})
	return profiles, nil
}

// GetLLMProfile loads one profile.
func (s *Store) GetLLMProfile(ctx context.Context, id string) (LLMProfile, error) {
	profiles, err := s.ListLLMProfiles(ctx)
	if err != nil {
		return LLMProfile{}, err
	}
	for _, p := range profiles {
		if p.ID == id {
			return p, nil
		}
	}
	return LLMProfile{}, ErrNotFound
}

// GetDefaultLLMProfile returns the profile flagged as default.
func (s *Store) GetDefaultLLMProfile(ctx context.Context) (LLMProfile, error) {
	profiles, err := s.ListLLMProfiles(ctx)
	if err != nil {
		return LLMProfile{}, err
	}
	for _, p := range profiles {
		if p.IsDefault {
			return p, nil
		}
	}
	return LLMProfile{}, ErrNotFound
}

// SaveLLMProfile creates or updates a profile. Marking it default clears the
// flag on every other entry atomically under the file mutex.
func (s *Store) SaveLLMProfile(_ context.Context, profile LLMProfile) (LLMProfile, error) {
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
	path := s.llmProfilesPath()
	if path == "" {
		return LLMProfile{}, fmt.Errorf("store workspace config directory is unavailable")
	}
	now := time.Now()
	profile.UpdatedAt = now

	var profiles []LLMProfile
	err := s.updateJSONFile(path, &profiles, func(_ bool) (any, error) {
		if profile.ID == "" {
			profile.ID = NewID("llm")
			profile.CreatedAt = now
			if profile.IsDefault {
				for i := range profiles {
					profiles[i].IsDefault = false
				}
			}
			profiles = append(profiles, profile)
			return profiles, nil
		}
		found := false
		for i := range profiles {
			if profiles[i].ID == profile.ID {
				profile.CreatedAt = profiles[i].CreatedAt
				profiles[i] = profile
				found = true
			} else if profile.IsDefault {
				profiles[i].IsDefault = false
			}
		}
		if !found {
			return nil, ErrNotFound
		}
		return profiles, nil
	})
	if err != nil {
		return LLMProfile{}, err
	}
	return profile, nil
}

// DeleteLLMProfile removes a profile. Tasks referencing it fall back to the
// default profile (or the app settings).
func (s *Store) DeleteLLMProfile(_ context.Context, id string) error {
	path := s.llmProfilesPath()
	if path == "" {
		return fmt.Errorf("store workspace config directory is unavailable")
	}
	var profiles []LLMProfile
	return s.updateJSONFile(path, &profiles, func(exists bool) (any, error) {
		if !exists {
			return nil, ErrNotFound
		}
		out := make([]LLMProfile, 0, len(profiles))
		found := false
		for _, p := range profiles {
			if p.ID == id {
				found = true
				continue
			}
			out = append(out, p)
		}
		if !found {
			return nil, ErrNotFound
		}
		return out, nil
	})
}

// SetDefaultLLMProfile marks one profile as the default and clears the rest.
func (s *Store) SetDefaultLLMProfile(_ context.Context, id string) error {
	path := s.llmProfilesPath()
	if path == "" {
		return fmt.Errorf("store workspace config directory is unavailable")
	}
	var profiles []LLMProfile
	return s.updateJSONFile(path, &profiles, func(exists bool) (any, error) {
		if !exists {
			return nil, ErrNotFound
		}
		targetIdx := -1
		for i := range profiles {
			if profiles[i].ID == id {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			return nil, ErrNotFound
		}
		now := time.Now()
		for i := range profiles {
			if i == targetIdx {
				profiles[i].IsDefault = true
				profiles[i].UpdatedAt = now
			} else {
				profiles[i].IsDefault = false
			}
		}
		return profiles, nil
	})
}
