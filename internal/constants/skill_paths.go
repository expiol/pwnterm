package constants

const (
	SkillDirectoryPlaceholder              = "{{SKILL_DIR}}"
	ToolRepositoryDirectoryPlaceholder     = "{{TOOL_REPOSITORY_DIR}}"
	AutoPentestHomePlaceholder             = "{{AUTOPENTEST_HOME}}"
	LegacyProjectToolRepositoryPath        = ".agents/tool-repos/"
	LegacyWindowsProjectToolRepositoryPath = `.agents\tool-repos\`
	LegacySkillToolRepositoryPath          = SkillDirectoryPlaceholder + "/../tool-repos/"
	LegacyWindowsSkillToolRepositoryPath   = SkillDirectoryPlaceholder + `\..\tool-repos\`
)
