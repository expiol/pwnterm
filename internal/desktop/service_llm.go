package desktop

import (
	"context"
	"strings"

	"autopentest-go/internal/api"
	"autopentest-go/internal/platform"
)

// LLMProfile is the Wails-facing alias.
type LLMProfile = platform.LLMProfile

// ListLLMProfiles returns configured model profiles.
func (a *Service) ListLLMProfiles() ([]LLMProfile, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListLLMProfiles(a.platformCtx())
}

// SaveLLMProfile creates or updates a model profile.
func (a *Service) SaveLLMProfile(profile LLMProfile) (LLMProfile, error) {
	svc, err := a.platformRef()
	if err != nil {
		return LLMProfile{}, err
	}
	return svc.Store().SaveLLMProfile(a.platformCtx(), profile)
}

// DeleteLLMProfile removes a profile.
func (a *Service) DeleteLLMProfile(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().DeleteLLMProfile(a.platformCtx(), id)
}

// SetDefaultLLMProfile marks one profile as the default.
func (a *Service) SetDefaultLLMProfile(id string) error {
	svc, err := a.platformRef()
	if err != nil {
		return err
	}
	return svc.Store().SetDefaultLLMProfile(a.platformCtx(), id)
}

// TestLLMProfile verifies a profile by sending a ping through its endpoint.
func (a *Service) TestLLMProfile(profile LLMProfile) (string, error) {
	client := api.NewClient(api.Config{
		Provider: profile.Provider,
		APIKey:   profile.APIKey,
		BaseURL:  profile.BaseURL,
	})
	model := strings.TrimSpace(profile.Model)
	if model == "" {
		model = a.GetSettings().Model
	}
	response, err := client.CreateMessage(a.hostContext(), api.MessageRequest{
		Model:     model,
		MaxTokens: 32,
		Messages: []api.Message{{
			Role: "user",
			Content: []api.ContentBlock{
				{Type: "text", Text: "Reply with pong."},
			},
		}},
	})
	if err != nil {
		return "", err
	}
	text := responseText(response)
	if text == "" {
		text = "connection ok"
	}
	return text, nil
}

// profileForSession resolves the model profile for a chat session: the task's
// explicit profile first, then the workspace default.
func (a *Service) profileForSession(ctx context.Context, sessionID string) (platform.LLMProfile, bool) {
	if a.platform == nil {
		return platform.LLMProfile{}, false
	}
	store := a.platform.Store()
	if task, err := store.TaskForSession(ctx, sessionID); err == nil && strings.TrimSpace(task.LLMProfileID) != "" {
		if profile, err := store.GetLLMProfile(ctx, task.LLMProfileID); err == nil {
			return profile, true
		}
	}
	if profile, err := store.GetDefaultLLMProfile(ctx); err == nil {
		return profile, true
	}
	return platform.LLMProfile{}, false
}

// applyLLMProfile overlays the resolved profile on top of app settings.
func (a *Service) applyLLMProfile(settings AppSettings, sessionID string) AppSettings {
	profile, ok := a.profileForSession(context.Background(), sessionID)
	if !ok {
		return settings
	}
	if profile.Provider != "" {
		settings.Provider = profile.Provider
	}
	if profile.BaseURL != "" {
		settings.BaseURL = profile.BaseURL
	}
	if profile.APIKey != "" {
		settings.APIKey = profile.APIKey
	}
	if profile.Model != "" {
		settings.Model = profile.Model
	}
	return settings
}

// EffectiveLLM describes the model resolution for a session (UI diagnostics).
type EffectiveLLM struct {
	Provider    string `json:"provider"`
	Model       string `json:"model"`
	BaseURL     string `json:"baseUrl,omitempty"`
	ProfileID   string `json:"profileId,omitempty"`
	ProfileName string `json:"profileName,omitempty"`
	Source      string `json:"source"` // task | default | settings
}

// GetEffectiveLLM reports which provider/model a session will use.
func (a *Service) GetEffectiveLLM(sessionID string) EffectiveLLM {
	settings := a.GetSettings()
	effective := EffectiveLLM{Provider: settings.Provider, Model: settings.Model, BaseURL: settings.BaseURL, Source: "settings"}
	if a.platform == nil {
		return effective
	}
	ctx := context.Background()
	if task, err := a.platform.Store().TaskForSession(ctx, sessionID); err == nil && strings.TrimSpace(task.LLMProfileID) != "" {
		if profile, err := a.platform.Store().GetLLMProfile(ctx, task.LLMProfileID); err == nil {
			effective.ProfileID = profile.ID
			effective.ProfileName = profile.Name
			effective.Source = "task"
			if profile.Provider != "" {
				effective.Provider = profile.Provider
			}
			if profile.Model != "" {
				effective.Model = profile.Model
			}
			effective.BaseURL = profile.BaseURL
			return effective
		}
	}
	if profile, err := a.platform.Store().GetDefaultLLMProfile(ctx); err == nil {
		effective.ProfileID = profile.ID
		effective.ProfileName = profile.Name
		effective.Source = "default"
		if profile.Provider != "" {
			effective.Provider = profile.Provider
		}
		if profile.Model != "" {
			effective.Model = profile.Model
		}
		effective.BaseURL = profile.BaseURL
	}
	return effective
}
