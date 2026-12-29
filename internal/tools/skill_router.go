package tools

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// SkillPromptSections builds the progressive skill context injected into the
// main system prompt: a compact catalog of every available skill plus at most
// one auto-loaded SKILL.md selected by trigger keywords in the current user
// message. Deeper reference files stay on demand.
func SkillPromptSections(userText string) []string {
	skills, _ := LoadSkillDefinitions("")
	if len(skills) == 0 {
		return nil
	}
	sections := []string{formatSkillCatalog(skills)}
	sections = append(sections, autoLoadedSkillSections(userText, skills)...)
	return sections
}

// SkillAutoLoadedSections returns only the trigger-matched auto-loaded skill
// content (without the catalog). It is available for hosts that build their
// own system prompt.
func SkillAutoLoadedSections(userText string) []string {
	skills, _ := LoadSkillDefinitions("")
	return autoLoadedSkillSections(userText, skills)
}

// SkillPromptSectionsForTiers builds the progressive skill context for intent
// tiers ordered from most specific to broadest. Each tier is matched together
// with the latest prompt; the first tier that triggers at least one skill wins
// and later tiers are fallbacks. Hosts use this so the current subtask,
// hypothesis or operator steering selects its playbook before the broad parent
// task goal: a higher-priority parent keyword (for example BOLA) can no longer
// shadow an explicitly scoped SSRF or auth-boundary subtask. The resident
// catalog is always included once and at most one playbook body is auto-loaded.
func SkillPromptSectionsForTiers(tiers []string, userText string) []string {
	skills, _ := LoadSkillDefinitions("")
	if len(skills) == 0 {
		return nil
	}
	sections := []string{formatSkillCatalog(skills)}
	sections = append(sections, autoLoadedSkillSectionsForTiers(tiers, userText, skills)...)
	return sections
}

// SkillAutoLoadedSectionsForTiers is the auto-load-only counterpart of
// SkillPromptSectionsForTiers for hosts that build a custom system prompt and
// therefore must not receive the resident skill catalog inline.
func SkillAutoLoadedSectionsForTiers(tiers []string, userText string) []string {
	skills, _ := LoadSkillDefinitions("")
	return autoLoadedSkillSectionsForTiers(tiers, userText, skills)
}

// autoLoadedSkillSectionsForTiers returns the first non-empty auto-load result
// across tiers, in order. A tier with no trigger match falls through to the
// next tier; tiers are never combined, so a broad fallback cannot outrank a
// specific match and playbooks never accumulate.
func autoLoadedSkillSectionsForTiers(tiers []string, userText string, skills []SkillDefinition) []string {
	for _, tier := range tiers {
		text := joinSkillIntent(tier, userText)
		if strings.TrimSpace(text) == "" {
			continue
		}
		if sections := autoLoadedSkillSections(text, skills); len(sections) > 0 {
			return sections
		}
	}
	return nil
}

// joinSkillIntent merges a persistent intent with the latest prompt without
// repeating text that is already part of the other side. It is intentionally
// substring-based like the rest of the trigger router.
func joinSkillIntent(intent, userText string) string {
	intent = strings.TrimSpace(intent)
	userText = strings.TrimSpace(userText)
	switch {
	case intent == "":
		return userText
	case userText == "":
		return intent
	case strings.Contains(intent, userText):
		return intent
	case strings.Contains(userText, intent):
		return userText
	default:
		return intent + "\n" + userText
	}
}

// MatchSkillsByTrigger returns skills whose trigger keywords (or explicit
// skill name) occur in userText, ordered by priority descending and name.
func MatchSkillsByTrigger(userText string, skills []SkillDefinition) []SkillDefinition {
	text := strings.ToLower(strings.TrimSpace(userText))
	if text == "" {
		return nil
	}
	matched := make([]SkillDefinition, 0)
	for _, skill := range skills {
		if skillTriggered(text, skill) {
			matched = append(matched, skill)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].Priority != matched[j].Priority {
			return matched[i].Priority > matched[j].Priority
		}
		return matched[i].Name < matched[j].Name
	})
	return matched
}

func skillTriggered(lowerText string, skill SkillDefinition) bool {
	if name := strings.ToLower(strings.TrimSpace(skill.Name)); name != "" && containsBoundedSkillName(lowerText, name) {
		return true
	}
	for _, trigger := range skill.Triggers {
		trigger = strings.ToLower(strings.TrimSpace(trigger))
		if trigger != "" && strings.Contains(lowerText, trigger) {
			return true
		}
	}
	return false
}

// containsBoundedSkillName matches an explicit skill name as a standalone
// token, so a short name such as "go" does not match inside "google".
func containsBoundedSkillName(text, name string) bool {
	for offset := 0; offset < len(text); {
		idx := strings.Index(text[offset:], name)
		if idx < 0 {
			return false
		}
		idx += offset
		beforeOK := idx == 0 || !isSkillNameByte(text[idx-1])
		after := idx + len(name)
		afterOK := after >= len(text) || !isSkillNameByte(text[after])
		if beforeOK && afterOK {
			return true
		}
		offset = idx + 1
	}
	return false
}

func isSkillNameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

// bugHuntPlaybookPrefix marks the on-demand bug-hunt playbook skills. They are
// trigger-only: they are left out of the always-resident skill catalog so the
// first-prompt budget stays flat, and are injected only when the current
// operator message matches one of their frontmatter triggers. They stay
// discoverable and loadable by name through the Skill tool's description.
const bugHuntPlaybookPrefix = "bughunt-"

// AutoLoadedSkillSectionPrefix identifies the trigger-matched SKILL.md section
// returned by SkillPromptSections and SkillAutoLoadedSections. Hosts that keep
// an active playbook sticky across turns (the query engine) and hosts that
// append it to a prebuilt prompt (delegated sub-agents) rely on this prefix;
// the resident skill catalog never starts with it.
const AutoLoadedSkillSectionPrefix = "# Auto-loaded skill: "

// IsAutoLoadedSkillSection reports whether a skill prompt section is a
// trigger-matched auto-loaded SKILL.md body rather than static catalog text.
func IsAutoLoadedSkillSection(section string) bool {
	return strings.HasPrefix(section, AutoLoadedSkillSectionPrefix)
}

// AutoLoadedSkillName extracts the canonical skill name from an auto-loaded
// SKILL.md prompt section, returning "" when section is not an auto-loaded skill.
func AutoLoadedSkillName(section string) string {
	if !IsAutoLoadedSkillSection(section) {
		return ""
	}
	rest := strings.TrimPrefix(section, AutoLoadedSkillSectionPrefix)
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	return strings.TrimSpace(rest)
}

// isBugHuntPlaybook reports whether a skill is one of the trigger-only
// bug-hunt playbooks. Custom operator skills keep their normal catalog entry
// unless they intentionally adopt the bughunt-* prefix.
func isBugHuntPlaybook(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), bugHuntPlaybookPrefix)
}

func formatSkillCatalog(skills []SkillDefinition) string {
	var b strings.Builder
	b.WriteString("# Skill catalog (progressive loading)\n")
	b.WriteString("A trigger-matched top-level SKILL.md is auto-loaded below when appropriate. If the operator's request clearly matches any skill described here and it is not already loaded, call the Skill tool before acting; load only referenced files with `file` when you need deeper detail.\n")
	for _, skill := range skills {
		if isBugHuntPlaybook(skill.Name) {
			// Trigger-only playbooks stay out of the resident catalog; their
			// name and description remain in the Skill tool's own listing.
			continue
		}
		b.WriteString("- ")
		b.WriteString(skill.Name)
		if skill.Description != "" {
			b.WriteString(": ")
			b.WriteString(skill.Description)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func autoLoadedSkillSections(userText string, skills []SkillDefinition) []string {
	matches := MatchSkillsByTrigger(userText, skills)
	if len(matches) == 0 {
		return nil
	}
	top := matches[0]
	content, err := skillBody(top)
	if err != nil || strings.TrimSpace(content) == "" {
		return nil
	}
	var b strings.Builder
	b.WriteString(AutoLoadedSkillSectionPrefix)
	b.WriteString(top.Name)
	b.WriteString("\nThe current operator message matched this skill's trigger keywords. Its top-level SKILL.md is already loaded below; do not reload the main SKILL.md. Use the Skill tool with `file` only for a listed reference, or load a different skill when the task calls for it.\n\n")
	b.WriteString(formatSkillInstructions(top, content))
	if len(matches) > 1 {
		others := make([]string, 0, len(matches)-1)
		for _, skill := range matches[1:] {
			others = append(others, skill.Name)
		}
		b.WriteString("\nOther trigger-matched skills (load only if needed): ")
		b.WriteString(strings.Join(others, ", "))
	}
	return []string{b.String()}
}

// AppendSkillSections appends already-resolved skill prompt sections to a
// prebuilt system prompt (for example a delegated sub-agent's custom prompt).
// Auto-loaded playbook sections whose section text or SKILL.md body is already
// present in the prompt or in any alsoCheck text (such as the delegated task
// prompt) are skipped, so a playbook body is never duplicated. Non-auto
// sections (the resident catalog) are appended verbatim.
func AppendSkillSections(systemPrompt string, sections []string, alsoCheck ...string) string {
	if len(sections) == 0 {
		return systemPrompt
	}
	haystacks := make([]string, 0, 1+len(alsoCheck))
	if systemPrompt != "" {
		haystacks = append(haystacks, systemPrompt)
	}
	for _, extra := range alsoCheck {
		if strings.TrimSpace(extra) != "" {
			haystacks = append(haystacks, extra)
		}
	}
	added := make([]string, 0, len(sections))
	for _, section := range sections {
		section = strings.TrimSpace(section)
		if section == "" {
			continue
		}
		if IsAutoLoadedSkillSection(section) && autoLoadedSkillAlreadyPresent(haystacks, section) {
			continue
		}
		added = append(added, section)
	}
	if len(added) == 0 {
		return systemPrompt
	}
	joined := strings.Join(added, "\n\n")
	if strings.TrimSpace(systemPrompt) == "" {
		return joined
	}
	return strings.TrimRight(systemPrompt, "\n") + "\n\n" + joined
}

// autoLoadedSkillAlreadyPresent checks whether the playbook body described by
// an auto-loaded section is already in one of the haystacks. It matches the
// full section, the full SKILL.md (including frontmatter) and the SKILL.md body
// without frontmatter so a parent that pasted the playbook into a delegated
// prompt does not get a second copy in the child's system prompt.
func autoLoadedSkillAlreadyPresent(haystacks []string, section string) bool {
	firstLine := section
	if idx := strings.IndexByte(section, '\n'); idx >= 0 {
		firstLine = section[:idx]
	}
	name := strings.TrimSpace(strings.TrimPrefix(firstLine, AutoLoadedSkillSectionPrefix))
	needles := []string{section}
	if name != "" {
		if skills, _ := LoadSkillDefinitions(""); len(skills) > 0 {
			for _, skill := range skills {
				if skill.Name != name {
					continue
				}
				if body, err := skillBody(skill); err == nil {
					if trimmed := strings.TrimSpace(body); trimmed != "" {
						needles = append(needles, trimmed)
					}
					if stripped := skillBodyWithoutFrontmatter(body); len(stripped) >= 200 {
						needles = append(needles, stripped)
					}
				}
				break
			}
		}
	}
	for _, hay := range haystacks {
		for _, needle := range needles {
			if needle != "" && strings.Contains(hay, needle) {
				return true
			}
		}
	}
	return false
}

// skillBodyWithoutFrontmatter returns the markdown body after a leading YAML
// frontmatter block, or the trimmed content when it has no frontmatter.
func skillBodyWithoutFrontmatter(content string) string {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(strings.TrimSpace(normalized), "---") {
		return strings.TrimSpace(normalized)
	}
	lines := strings.Split(normalized, "\n")
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			return strings.TrimSpace(strings.Join(lines[i+1:], "\n"))
		}
	}
	return ""
}

func skillBody(skill SkillDefinition) (string, error) {
	if skill.Content != "" {
		return skill.Content, nil
	}
	if strings.TrimSpace(skill.Path) == "" {
		return "", fmt.Errorf("skill %s has no content", skill.Name)
	}
	data, err := os.ReadFile(skill.Path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
