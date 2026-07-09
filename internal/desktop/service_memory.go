package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/memory"
)

type MemoryEntry = memory.Entry
type MemoryFeatureStatus = memory.FeatureStatus
type EvidenceEntry = memory.EvidenceEntry
type HumanRuleBundle = memory.RuleBundle
type MemoryAuditRecord = memory.MemoryAuditRecord

func (a *Service) ListMemories() ([]MemoryEntry, error) {
	if a.memory == nil {
		return nil, nil
	}
	return a.memory.ListMemories()
}

func (a *Service) DeleteMemory(id string) error {
	if a.memory == nil {
		return fmt.Errorf("memory service is not configured")
	}
	return a.memory.DeleteMemory(id)
}

func (a *Service) UndoMemoryBatch(batchID string) error {
	if a.memory == nil {
		return fmt.Errorf("memory service is not configured")
	}
	return a.memory.UndoMemoryBatch(batchID)
}

func (a *Service) UndoLatestMemoryBatch() (string, error) {
	if a.memory == nil {
		return "", fmt.Errorf("memory service is not configured")
	}
	return a.memory.UndoLatestMemoryBatch()
}

func (a *Service) ClearProjectMemories() error {
	if a.memory == nil {
		return fmt.Errorf("memory service is not configured")
	}
	settings := a.GetSettings()
	return a.memory.ClearProjectMemories("", settings.Cwd)
}

func (a *Service) ExportMemories() (string, error) {
	if a.memory == nil {
		return "[]", nil
	}
	entries, err := a.memory.ListMemories()
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (a *Service) ReindexMemories() error {
	if a.memory == nil {
		return fmt.Errorf("memory service is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return a.memory.ReindexMemories(ctx)
}

func (a *Service) TestMemoryEmbedding(settings AppSettings) (MemoryFeatureStatus, error) {
	if a.memory == nil {
		return MemoryFeatureStatus{}, fmt.Errorf("memory service is not configured")
	}
	normalized := a.withResolvedDefaults(settings)
	a.memory.UpdateSettings(memorySettingsForService(normalized))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := a.memory.TestEmbedding(ctx)
	return a.memory.FeatureStatus(), err
}

func (a *Service) GetMemoryFeatureStatus() MemoryFeatureStatus {
	if a.memory == nil {
		return MemoryFeatureStatus{}
	}
	return a.memory.FeatureStatus()
}

func (a *Service) GetHumanRules() (HumanRuleBundle, error) {
	if a.memory == nil {
		return HumanRuleBundle{}, nil
	}
	settings := a.GetSettings()
	return a.memory.LoadRules(context.Background(), memory.RuleLoadRequest{
		Cwd:         settings.Cwd,
		TokenBudget: 2000,
	})
}

func (a *Service) ListMemoryAudits() ([]MemoryAuditRecord, error) {
	if a.memory == nil {
		return nil, nil
	}
	return a.memory.ListMemoryAudits(30)
}

func (a *Service) ListEvidence(sessionID string) ([]EvidenceEntry, error) {
	if a.memory == nil {
		return nil, nil
	}
	return a.memory.ListEvidence(sessionID)
}

func (a *Service) DeleteEvidence(sessionID, evidenceID string) error {
	if a.memory == nil {
		return fmt.Errorf("memory service is not configured")
	}
	return a.memory.DeleteEvidence(sessionID, evidenceID)
}

func (a *Service) ExportEvidence(sessionID string) (string, error) {
	if a.memory == nil {
		return "[]", nil
	}
	return a.memory.ExportEvidence(sessionID)
}

func memorySettingsForService(settings AppSettings) memory.Settings {
	memorySettings := memory.NormalizeSettings(settings.Memory)
	memorySettings.MainProvider = settings.Provider
	memorySettings.MainBaseURL = settings.BaseURL
	memorySettings.MainAPIKey = settings.APIKey
	memorySettings.MainModel = settings.Model
	if memorySettings.EmbeddingProvider == memory.EmbeddingProviderMain && canUseMainProviderForOpenAICompatibleMemory(settings.Provider) {
		memorySettings.EmbeddingProvider = memory.EmbeddingProviderOpenAICompatible
		memorySettings.EmbeddingBaseURL = settings.BaseURL
		memorySettings.EmbeddingAPIKey = settings.APIKey
		memorySettings.EmbeddingModel = settings.Model
	}
	if memorySettings.EmbeddingProvider == memory.EmbeddingProviderMain {
		memorySettings.EmbeddingProvider = memory.EmbeddingProviderBuiltin
	}
	if memorySettings.SummarizerProvider == memory.EmbeddingProviderOllama {
		memorySettings.MainProvider = api.ProviderOpenAI
		memorySettings.MainBaseURL = ollamaOpenAICompatibleBaseURL(memorySettings.EmbeddingBaseURL, settings.BaseURL)
		memorySettings.MainAPIKey = ""
	}
	if memorySettings.SummarizerProvider == memory.EmbeddingProviderMain && memorySettings.SummarizerModel == "" {
		memorySettings.SummarizerModel = settings.Model
	}
	if memorySettings.RerankProvider == memory.EmbeddingProviderOpenAICompatible && memorySettings.RerankBaseURL == "" {
		memorySettings.RerankBaseURL = memorySettings.EmbeddingBaseURL
		memorySettings.RerankAPIKey = memorySettings.EmbeddingAPIKey
	}
	if memorySettings.RerankProvider == memory.EmbeddingProviderMain && canUseMainProviderForOpenAICompatibleMemory(settings.Provider) {
		memorySettings.RerankProvider = memory.EmbeddingProviderOpenAICompatible
		memorySettings.RerankBaseURL = settings.BaseURL
		memorySettings.RerankAPIKey = settings.APIKey
		if memorySettings.RerankModel == "" {
			memorySettings.RerankModel = settings.Model
		}
	}
	if memorySettings.RerankProvider == memory.EmbeddingProviderMain {
		memorySettings.RerankProvider = ""
	}
	return memorySettings
}

func canUseMainProviderForOpenAICompatibleMemory(provider string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), api.ProviderOpenAI)
}

func ollamaOpenAICompatibleBaseURL(memoryBaseURL, mainBaseURL string) string {
	for _, value := range []string{memoryBaseURL, mainBaseURL} {
		baseURL := strings.TrimRight(strings.TrimSpace(value), "/")
		if baseURL == "" {
			continue
		}
		if strings.HasSuffix(baseURL, "/v1") {
			return baseURL
		}
		return baseURL + "/v1"
	}
	return "http://127.0.0.1:11434/v1"
}
