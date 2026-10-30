package platform

import (
	"context"
	"errors"
	"testing"
)

func TestLLMProfileCRUDAndDefault(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	first, err := store.SaveLLMProfile(ctx, LLMProfile{
		Name: "Anthropic 官方", Provider: "anthropic", Model: "claude-sonnet", APIKey: "sk-a",
	})
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	if first.ID == "" || first.Provider != "anthropic" {
		t.Fatalf("unexpected profile: %+v", first)
	}
	second, err := store.SaveLLMProfile(ctx, LLMProfile{
		Name: "本地网关", Provider: "openai", BaseURL: "http://127.0.0.1:8765", Model: "local", IsDefault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDefaultLLMProfile(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	profiles, err := store.ListLLMProfiles(ctx)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("list profiles: %v %v", profiles, err)
	}
	if !profiles[0].IsDefault || profiles[0].ID != second.ID {
		t.Fatalf("default should sort first: %+v", profiles)
	}
	defaultProfile, err := store.GetDefaultLLMProfile(ctx)
	if err != nil || defaultProfile.ID != second.ID {
		t.Fatalf("default profile: %+v %v", defaultProfile, err)
	}

	// Marking the other one default clears the previous flag.
	first.IsDefault = true
	first.Model = "claude-opus"
	updated, err := store.SaveLLMProfile(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.IsDefault || updated.CreatedAt.IsZero() {
		t.Fatalf("update lost fields: %+v", updated)
	}
	all, _ := store.ListLLMProfiles(ctx)
	for _, profile := range all {
		if profile.ID == second.ID && profile.IsDefault {
			t.Fatalf("old default not cleared: %+v", profile)
		}
	}

	if err := store.DeleteLLMProfile(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetLLMProfile(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted profile should be missing, got %v", err)
	}
}

func TestTaskReferencesLLMProfile(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	profile, err := store.SaveLLMProfile(ctx, LLMProfile{Name: "p", Provider: "openai", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "g", LLMProfileID: profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	if task.LLMProfileID != profile.ID {
		t.Fatalf("task profile lost: %+v", task)
	}
	loaded, _ := store.GetTask(ctx, task.ID)
	if loaded.LLMProfileID != profile.ID {
		t.Fatalf("task profile not persisted: %+v", loaded)
	}
}
