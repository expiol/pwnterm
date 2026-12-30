package query

import (
	"encoding/json"
	"strings"
)

const (
	resumeManifestVersion = 1
	maxManifestSkillBytes = 32 * 1024
	maxManifestBytes      = 64 * 1024
)

// ResumeManifest captures the execution context that is not represented by the
// message surface alone. It is persisted in the checkpoint SummaryJSON so a new
// process can continue with the same tool schema, skills, compaction state and
// token calibration instead of silently degrading to an empty runtime.
type ResumeManifest struct {
	Version             int                `json:"version"`
	LoadedTools         []string           `json:"loaded_tools,omitempty"`
	StickySkillSection  string             `json:"sticky_skill_section,omitempty"`
	StickySkillKey      string             `json:"sticky_skill_key,omitempty"`
	ManualLoadedSkills  []string           `json:"manual_loaded_skills,omitempty"`
	CompactionCount     int                `json:"compaction_count,omitempty"`
	LastCompaction      CompactionStats    `json:"last_compaction,omitempty"`
	TokenCalibration    map[string]float64 `json:"token_calibration,omitempty"`
	DriftLastKey        string             `json:"drift_last_key,omitempty"`
	DriftRepeatFailures int                `json:"drift_repeat_failures,omitempty"`
	DriftTotalFailures  int                `json:"drift_total_failures,omitempty"`
	ActiveTarget        int                `json:"active_target,omitempty"`
	PromptHash          string             `json:"prompt_hash,omitempty"`
}

func (e *QueryEngine) buildResumeManifest() ResumeManifest {
	m := ResumeManifest{Version: resumeManifestVersion}
	e.mu.RLock()
	m.StickySkillSection = e.stickySkillSection
	m.StickySkillKey = e.stickySkillKey
	m.ManualLoadedSkills = append([]string(nil), e.manualLoadedSkills...)
	m.CompactionCount = e.compactionCount
	m.LastCompaction = e.lastCompaction
	m.PromptHash = e.lastPromptHash
	if len(e.tokenCalibration) > 0 {
		m.TokenCalibration = make(map[string]float64, len(e.tokenCalibration))
		for k, v := range e.tokenCalibration {
			m.TokenCalibration[k] = v
		}
	}
	e.mu.RUnlock()
	e.driftMu.Lock()
	m.DriftLastKey = e.drift.lastKey
	m.DriftRepeatFailures = e.drift.repeatFailures
	m.DriftTotalFailures = e.drift.totalFailures
	e.driftMu.Unlock()
	m.ActiveTarget = e.currentTargetIndex()
	if e.config.SnapshotLoadedTools != nil {
		m.LoadedTools = append([]string(nil), e.config.SnapshotLoadedTools()...)
	}
	if len(m.StickySkillSection) > maxManifestSkillBytes {
		m.StickySkillSection = m.StickySkillSection[:maxManifestSkillBytes] + "\n[resume manifest truncated]"
	}
	return m
}

// marshalResumeManifest returns a bounded JSON representation for
// CheckpointRecord.SummaryJSON. The checkpoint writer caps SummaryJSON at
// 256 KiB; the manifest budget is lower so other summary fields still fit.
func marshalResumeManifest(m ResumeManifest) string {
	raw, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	if len(raw) > maxManifestBytes {
		m.StickySkillSection = ""
		raw, err = json.Marshal(m)
		if err != nil {
			return ""
		}
	}
	if len(raw) > maxManifestBytes {
		m.TokenCalibration = nil
		m.ManualLoadedSkills = nil
		raw, err = json.Marshal(m)
		if err != nil {
			return ""
		}
	}
	if len(raw) > maxManifestBytes {
		return ""
	}
	return string(raw)
}

// parseResumeManifest extracts a manifest from a checkpoint SummaryJSON. Legacy
// checkpoints without a manifest return nil and resume with the old behavior.
func parseResumeManifest(summaryJSON string) *ResumeManifest {
	if strings.TrimSpace(summaryJSON) == "" {
		return nil
	}
	var wrapper struct {
		ResumeManifest *ResumeManifest `json:"resume_manifest"`
	}
	if err := json.Unmarshal([]byte(summaryJSON), &wrapper); err != nil {
		return nil
	}
	if wrapper.ResumeManifest == nil || wrapper.ResumeManifest.Version <= 0 {
		return nil
	}
	return wrapper.ResumeManifest
}

func (e *QueryEngine) restoreResumeManifest(m *ResumeManifest) (restoredTools, missingTools []string) {
	if m == nil {
		return nil, nil
	}
	e.mu.Lock()
	e.stickySkillSection = m.StickySkillSection
	e.stickySkillKey = m.StickySkillKey
	e.manualLoadedSkills = append([]string(nil), m.ManualLoadedSkills...)
	e.compactionCount = m.CompactionCount
	e.lastCompaction = m.LastCompaction
	e.lastPromptHash = m.PromptHash
	if len(m.TokenCalibration) > 0 {
		e.tokenCalibration = make(map[string]float64, len(m.TokenCalibration))
		for k, v := range m.TokenCalibration {
			e.tokenCalibration[k] = v
		}
	}
	e.mu.Unlock()
	e.driftMu.Lock()
	e.drift.lastKey = m.DriftLastKey
	e.drift.repeatFailures = m.DriftRepeatFailures
	e.drift.totalFailures = m.DriftTotalFailures
	e.driftMu.Unlock()
	if m.ActiveTarget > 0 {
		e.setActiveTarget(m.ActiveTarget)
	}
	if e.config.RestoreLoadedTools != nil && len(m.LoadedTools) > 0 {
		missingTools = e.config.RestoreLoadedTools(m.LoadedTools)
		for _, name := range m.LoadedTools {
			if name == "" {
				continue
			}
			skip := false
			for _, missing := range missingTools {
				if missing == name {
					skip = true
					break
				}
			}
			if !skip {
				restoredTools = append(restoredTools, name)
			}
		}
	}
	return restoredTools, missingTools
}
