package constants

// =============================================================================
// Tool Names
// =============================================================================

const (
	// Core file tools
	ToolFileRead  = "Read"
	ToolFileWrite = "Write"
	ToolFileEdit  = "Edit"
	ToolGlob      = "Glob"
	ToolGrep      = "Grep"

	// Shell tools
	ToolBash = "Bash"

	// Web tools
	ToolWebFetch = "WebFetch"

	// Agent tools
	ToolAgent   = "Agent"
	ToolAskUser = "AskUserQuestion"
	ToolSkill   = "Skill"

	// Plan mode tools
	ToolEnterPlanMode = "EnterPlanMode"
	ToolExitPlanMode  = "ExitPlanMode"

	// Workflow tools
	ToolWorkflow      = "Workflow"
	ToolEnterWorktree = "EnterWorktree"
	ToolExitWorktree  = "ExitWorktree"

	// Todo tools
	ToolTodoWrite = "TodoWrite"

	// Schedule tools
	ToolCronCreate = "CronCreate"
	ToolCronDelete = "CronDelete"
	ToolCronList   = "CronList"
	ToolTaskGet    = "TaskGet"
	ToolTaskList   = "TaskList"
	ToolTaskKill   = "TaskKill"

	// MCP tools
	ToolMCP = "mcp__"

	// LSP tool
	ToolLSP = "LSP"

	// Sleep tool
	ToolSleep = "Sleep"

	// Brief tool
	ToolBrief = "Brief"

	// Discover skills tool
	ToolDiscoverSkills = "DiscoverSkills"
)

// =============================================================================
// Tool Groups
// =============================================================================

// AllAgentDisallowedTools are tools that cannot be used by sub-agents
var AllAgentDisallowedTools = map[string]bool{
	ToolExitPlanMode:  true,
	ToolEnterPlanMode: true,
	ToolAgent:         true,
	ToolAskUser:       true,
	ToolWorkflow:      true,
}

// CustomAgentDisallowedTools are tools that cannot be used by custom agents
var CustomAgentDisallowedTools = map[string]bool{
	ToolExitPlanMode:  true,
	ToolEnterPlanMode: true,
	ToolAgent:         true,
	ToolAskUser:       true,
	ToolWorkflow:      true,
}

// AsyncAgentAllowedTools are tools allowed for async agents
var AsyncAgentAllowedTools = map[string]bool{
	ToolFileRead:      true,
	ToolTodoWrite:     true,
	ToolGrep:          true,
	ToolWebFetch:      true,
	ToolGlob:          true,
	ToolBash:          true,
	ToolFileEdit:      true,
	ToolFileWrite:     true,
	ToolSkill:         true,
	ToolEnterWorktree: true,
	ToolExitWorktree:  true,
	ToolCronCreate:    true,
	ToolCronDelete:    true,
	ToolCronList:      true,
	ToolTaskGet:       true,
	ToolTaskList:      true,
	ToolTaskKill:      true,
	// Engagement workspace tools (bound to the parent session).
	"report_finding":       true,
	"insert_assets":        true,
	"list_findings":        true,
	"list_assets":          true,
	"record_fact":          true,
	"goal_met":             true,
	"record_retest":        true,
	"list_untested_assets": true,
	"http_request":         true,
	"add_task_scope":       true,
	// Unified tool catalog for AI-assisted adapter selection.
	"tool_catalog": true,
	// v4 Security Workbench & Persistent Session tools.
	"upsert_identity":       true,
	"list_identities":       true,
	"traffic_search":        true,
	"traffic_replay_matrix": true,
	"propose_hypothesis":    true,
	"update_hypothesis":     true,
	"list_hypotheses":       true,
	"read_artifact_slice":   true,
	"session_open":          true,
	"session_exec":          true,
	"session_list":          true,
	"session_close":         true,
}

// =============================================================================
// Tool Limits
// =============================================================================

const (
	// Maximum result size in characters
	MaxResultSizeChars = 100000

	// Maximum file size to read (10MB)
	MaxFileSizeToRead = 10 * 1024 * 1024

	// Default command timeout in milliseconds
	DefaultCommandTimeoutMs = 120000 // 2 minutes

	// Maximum foreground command timeout in milliseconds
	MaxCommandTimeoutMs = 600000 // 10 minutes

	// Background commands default to 30 minutes and may request up to 2 hours,
	// matching Claude Code's background Bash limits.
	DefaultBackgroundTimeoutMs = 1800000 // 30 minutes
	MaxBackgroundTimeoutMs     = 7200000 // 2 hours

	// Default file read limit
	DefaultFileReadLimit = 2000

	// Maximum grep output lines
	MaxGrepOutputLines = 500
)

// =============================================================================
// Tool Descriptions
// =============================================================================

// CommandExecutionGuidance is shared by system prompts and the Bash tool so
// command diagnosis behavior does not drift between agent entry points.
const CommandExecutionGuidance = `- Resolve an installed CLI with command -v/type -a before first use; verify identity/version when names collide; never guess paths from stale Skill text.
- On initial/diagnostic runs, preserve stderr: never redirect to /dev/null; keep it in combined output or 2>&1 until executable and syntax are verified.
- Keep output bounded: for minified or single-line files prefer targeted searches and byte limits such as head -c over line-based head/tail.
- Long-running commands (servers, fuzzers, full-range scans, watch loops): set run_in_background=true and continue useful work instead of blocking. The tool returns a task ID; load TaskGet/TaskList/TaskKill with ToolSearch if not resident. Do not busy-poll: check once after other work, or rely on the operator/next turn. The operator can press Ctrl+B to move a running foreground Bash command or sub-agent to the background (Esc interrupts it), and /jobs lists/kills background tasks.`

const (
	// DescBash is the complete description for the Bash tool
	DescBash = `Executes a bash command and returns its output.

The working directory persists between commands, but shell state does not; the environment inherits the host env plus ~/go/bin and ~/.local/bin.

Do not use Bash for find, grep, cat, head, tail, sed, awk, or echo unless explicitly instructed or a dedicated tool cannot do it: use Glob/Grep for search, Read/Edit/Write for files, and output text directly.

Instructions:
- Before creating files/dirs, ls the parent to confirm it exists and is correct.
- Quote paths with spaces; prefer absolute paths and avoid cd unless the user requests it.
- Optional timeout in ms: foreground default 120000 (2 min), max 600000 (10 min); background default 1800000 (30 min), max 7200000 (2 hours).
- For long-running work, set run_in_background=true (optional description for notifications). It returns immediately with a task ID; use TaskGet/TaskList/TaskKill (load via ToolSearch if needed) and do not busy-poll. The operator can press Ctrl+B to move a running foreground Bash command or sub-agent to the background; Esc interrupts it.
` + CommandExecutionGuidance + `
- Multiple commands: independent ones → parallel Bash calls in one message; dependent ones → chain with &&; use ; only when earlier failures don't matter. Newlines may be used to format one readable multiline program; prefer && when later commands need earlier success.
- Git: prefer a new commit over amending. For destructive operations (git reset --hard, git push --force, git checkout --) consider a safer alternative; use them only when truly best. Never skip hooks (--no-verify) or bypass signing unless the user explicitly asked; if a hook fails, fix the root cause.
- Do not sleep between commands that can run immediately, and do not retry failures in a sleep loop — diagnose the root cause.
- Engagement scope & output: subprocess outbound HTTP/HTTPS/SOCKS routes through the task's scope-enforcing egress gateway and is recorded automatically. Prefer structured JSONL flags (e.g. -silent -jsonl) so the distiller ingests assets and archives large outputs as cold artifacts.`

	DescRead = `Reads a file from the local filesystem; a missing file returns an error.

- target_file must be an absolute path.
- Reads up to 2000 lines from the start by default; optional offset/limit help on long files, though reading the whole file is preferred.
- Output is cat -n format with line numbers starting at 1.
- Images are returned visually. For PDFs, large files (>10 pages) MUST pass pages (e.g. "1-5"); max 20 pages per request.
- Jupyter notebooks (.ipynb) return all cells and outputs.
- Files only, not directories (use ls via Bash for directories).
- For screenshots, ALWAYS use Read on the given path.
- An existing empty file returns a system reminder instead of contents.

Parameters: target_file, offset (start line), limit (max 2000), pages (PDF range, e.g. "1-5", "1,3,5").`

	DescWrite = `Writes a file to the local filesystem, overwriting it if it exists.

- Always prefer editing existing files. NEVER create new files, documentation (*.md), or README files unless explicitly required or requested by the user.
- For an existing file, MUST read it first to understand current content.
- Overwrites existing content.

Parameters: file_path (relative to workspace or absolute), contents.`

	DescEdit = `Performs exact string replacements in a file; edits are atomic (all or none).

- MUST use Read on the file at least once before editing, or the edit errors.
- Read output prefixes lines with "line number + tab"; preserve exact indentation after the prefix and never include the prefix in old_string or new_string.
- old_string must match exactly, including whitespace, and be unique in the file or the edit fails; add context or use replace_all.
- Use the smallest clearly-unique old_string (usually 2-4 adjacent lines; avoid 10+ lines); use replace_all to replace/rename every occurrence.
- Prefer editing existing files; only create files when explicitly required.

Parameters: file_path (absolute), old_string (exact text), new_string (must differ), replace_all (default false).`

	DescGlob = `Searches for files matching a glob pattern; returns matching paths (sorted).

- pattern: glob to match; patterns not starting with "**/" are automatically prepended with "**/" (e.g. "*.js" becomes "**/*.js").
- target_directory: optional search directory (default workspace root). Provide ONE directory or file path; no globs or wildcards (bad: multiple paths, "src/**", "*.ts", "**/*").`

	DescGrep = `Searches file contents with ripgrep. ALWAYS use Grep for content search; NEVER run grep or rg via Bash, since Grep is optimized for correct permissions and access.

- Supports full regex syntax; escape literal braces (e.g. interface\\{\\} in Go).
- Filter files with glob (e.g. "*.js") or type (e.g. "js", "py", "rust").
- output_mode: "content" (default) shows matching lines; "files_with_matches" shows paths only; "count" shows counts.
- Patterns match single lines by default; set multiline: true for cross-line matching.
- Use Agent for open-ended searches needing multiple rounds.
- Avoid overly broad globs (e.g. --glob *) that bypass .gitignore; results are capped at 500 lines.

Parameters: pattern (regex), path (file/dir, default workspace root), glob, type, output_mode, case_insensitive, multiline.`

	DescWebFetch = `Fetches a URL, converts HTML to markdown, and answers a prompt over the content. Prefer an MCP web fetch tool when available.

- url must be fully formed; HTTP is upgraded to HTTPS.
- prompt describes what to extract.
- Read-only: it modifies no files.
- Requests are subject to the task's egress scope and SSRF protections.
- Large content may be truncated or summarized; a self-cleaning 15-minute cache speeds repeated access.
- On a redirect to a different host, the tool reports the redirect URL; make a new WebFetch request with it.
- For GitHub URLs, prefer the gh CLI via Bash (gh pr view, gh issue view, gh api).

Parameters: url, prompt.`

	// DescTodoWrite is the complete description for the TodoWrite tool
	DescTodoWrite = `Creates and manages a structured task list for the session to track complex work and show progress.

Use proactively when: a task needs 3+ distinct steps or careful planning; the user asks for a todo list or supplies multiple tasks; or new instructions arrive (capture them as todos immediately). Mark a task in_progress BEFORE starting it (only ONE at a time) and completed as soon as done; add follow-up tasks discovered along the way.

Skip for a single straightforward or trivial task (<3 trivial steps), or purely conversational/informational requests.

States: pending, in_progress (one at a time), completed, cancelled. Each item is {id, content (imperative, e.g. "Run tests"), status}; merge: true merges with existing todos.

- Update statuses in real time; mark completed IMMEDIATELY (never batched); finish current tasks before new ones; remove irrelevant tasks.
- Only mark completed when FULLY accomplished: never with failing tests, partial work, unresolved errors, or missing files/dependencies. If blocked, keep it in_progress and add a task describing what must be resolved.
- Keep items specific, actionable, clearly named.`

	DescTaskGet = `Retrieves the state, output or final result of a background task by task_id. Works for both background agents and background Bash commands started with run_in_background=true (or moved to the background with Ctrl+B).

- Running Bash task: returns status plus output captured so far (non-blocking peek).
- Completed Bash task: returns status, exit code and output.
- Background agent: returns status, then the final result once completed (marks it retrieved).
- Failed/Killed: returns failure details and available output.

Do not busy-poll: do other work, then check once. Use TaskList to discover task IDs and TaskKill to stop a running task.

Parameters: task_id (ID returned when the background task started).`
	DescTaskList = `Lists background tasks (Bash commands and agents) with their task_id, type, status, exit code when available, description and output log path.

- Optional status filter: running | completed | failed | killed | all (default all).
- Use before deciding whether to call TaskGet or TaskKill; task IDs may be lost after context compaction.

Parameters: status (optional).`
	DescTaskKill = `Stops a running background task (Bash command or agent) by task_id. Sends cancellation to the task; for Bash it terminates the command process group. Returns the resulting task state. Use TaskGet after a short wait if you need final output.

Parameters: task_id (ID returned when the background task started).`
)

// =============================================================================
// Tool Input Schemas
// =============================================================================

// GetBashToolSchema returns the input schema for the Bash tool
func GetBashToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command": map[string]any{
				"type":        "string",
				"description": "The command to execute",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     MaxBackgroundTimeoutMs,
				"description": "Timeout in milliseconds (foreground default 120000, max 600000; background default 1800000, max 7200000)",
			},
			"run_in_background": map[string]any{
				"type":        "boolean",
				"description": "Run the command as a managed background task and return immediately with a task ID. Use for servers, long scans, fuzzers or watch loops; inspect with TaskGet/TaskList and stop with TaskKill. Do not busy-poll.",
			},
			"description": map[string]any{
				"type":        "string",
				"description": "Short human-readable description for background task notifications and /jobs (defaults to a truncated command).",
			},
		},
		"required": []string{"command"},
	}
}

// GetReadToolSchema returns the input schema for the Read tool
func GetReadToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target_file": map[string]any{
				"type":        "string",
				"description": "The absolute path of the file to read",
			},
			"offset": map[string]any{
				"type":        "integer",
				"minimum":     0,
				"description": "Line number to start reading from",
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     DefaultFileReadLimit,
				"description": "Number of lines to read (max 2000)",
			},
			"pages": map[string]any{
				"type":        "string",
				"description": "Page range for PDF files (e.g., \"1-5\", \"1,3,5\")",
			},
		},
		"required": []string{"target_file"},
	}
}

// GetWriteToolSchema returns the input schema for the Write tool
func GetWriteToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"file_path": map[string]any{
				"type":        "string",
				"description": "The path of the file to write",
			},
			"contents": map[string]any{
				"type":        "string",
				"description": "The contents to write",
			},
		},
		"required": []string{"file_path", "contents"},
	}
}

// GetEditToolSchema returns the input schema for the Edit tool
func GetEditToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"file_path": map[string]any{
				"type":        "string",
				"description": "The path of the file to modify",
			},
			"old_string": map[string]any{
				"type":        "string",
				"description": "The text to replace",
			},
			"new_string": map[string]any{
				"type":        "string",
				"description": "The text to replace with",
			},
			"replace_all": map[string]any{
				"type":        "boolean",
				"description": "Replace all occurrences",
			},
		},
		"required": []string{"file_path", "old_string", "new_string"},
	}
}

// GetGlobToolSchema returns the input schema for the Glob tool
func GetGlobToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"pattern": map[string]any{
				"type":        "string",
				"description": "The glob pattern to match",
			},
			"target_directory": map[string]any{
				"type":        "string",
				"description": "The directory to search in",
			},
		},
		"required": []string{"pattern"},
	}
}

// GetGrepToolSchema returns the input schema for the Grep tool
func GetGrepToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"pattern": map[string]any{
				"type":        "string",
				"description": "The regular expression pattern to search",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "File or directory to search in",
			},
			"glob": map[string]any{
				"type":        "string",
				"description": "Glob pattern to filter files (e.g., \"*.js\", \"**/*.tsx\")",
			},
			"type": map[string]any{
				"type":        "string",
				"description": "File type filter (e.g., \"js\", \"py\", \"rust\")",
			},
			"output_mode": map[string]any{
				"type":        "string",
				"enum":        []string{"content", "files_with_matches", "count"},
				"description": "Output mode",
			},
			"case_insensitive": map[string]any{
				"type":        "boolean",
				"description": "Case-insensitive search",
			},
			"multiline": map[string]any{
				"type":        "boolean",
				"description": "Enable cross-line pattern matching",
			},
		},
		"required": []string{"pattern"},
	}
}

// GetWebFetchToolSchema returns the input schema for the WebFetch tool
func GetWebFetchToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"url": map[string]any{
				"type":        "string",
				"description": "The URL to fetch (must be a fully-formed valid URL)",
			},
			"prompt": map[string]any{
				"type":        "string",
				"description": "The prompt describing what information to extract from the page",
			},
		},
		"required": []string{"url"},
	}
}

// GetTodoWriteToolSchema returns the input schema for the TodoWrite tool
func GetTodoWriteToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"todos": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id": map[string]any{
							"type":        "string",
							"description": "Unique identifier",
						},
						"content": map[string]any{
							"type":        "string",
							"description": "Task description",
						},
						"status": map[string]any{
							"type":        "string",
							"enum":        []string{"pending", "in_progress", "completed", "cancelled"},
							"description": "Task status",
						},
					},
					"required": []string{"id", "content", "status"},
				},
				"description": "Array of todo items",
			},
			"merge": map[string]any{
				"type":        "boolean",
				"description": "Merge with existing todos",
			},
		},
		"required": []string{"todos"},
	}
}

// GetTaskGetToolSchema returns the input schema for the TaskGet tool.
func GetTaskGetToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":        "string",
				"description": "The background task ID to inspect",
			},
		},
		"required": []string{"task_id"},
	}
}

// GetTaskListToolSchema returns the input schema for the TaskList tool.
func GetTaskListToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"status": map[string]any{
				"type":        "string",
				"enum":        []string{"all", "running", "completed", "failed", "killed"},
				"description": "Optional task status filter (default all)",
			},
		},
	}
}

// GetTaskKillToolSchema returns the input schema for the TaskKill tool.
func GetTaskKillToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":        "string",
				"description": "The background task ID to stop",
			},
		},
		"required": []string{"task_id"},
	}
}

// =============================================================================
// Advanced Tool Descriptions
// =============================================================================

const (
	// DescEnterPlanMode is the complete description for the EnterPlanMode tool
	DescEnterPlanMode = `Use proactively before a non-trivial implementation task to get sign-off on the approach; it enters plan mode, where you explore the codebase and design a plan for approval.

Use when ANY apply:
- New feature, code modification, architectural decision, or changes touching >2-3 files.
- Multiple valid approaches, unclear requirements needing exploration, or user preferences that matter.
- If you would use AskUserQuestion to clarify the approach, use EnterPlanMode instead: explore first, present options with context.

Skip only for simple tasks: single/few-line fixes, one function with clear requirements, very specific instructions, or pure research/exploration (use Agent's explore agent instead).

In plan mode: explore with Glob/Grep/Read, understand existing patterns, design the approach, use AskUserQuestion to clarify if needed, then call ExitPlanMode to present the plan.

Entering plan mode REQUIRES user approval. If unsure, err on planning; upfront alignment beats redoing work.`

	// DescExitPlanMode is the complete description for the ExitPlanMode tool
	DescExitPlanMode = `Presents your completed plan and requests approval to leave plan mode. Use it once you explored the codebase, designed an approach, and are ready to implement only if the user approves.

Parameters:
- plan_summary: Required user-visible plan covering what changes and why, files/packages/components touched, verification steps, assumptions/risks/alternatives, and open questions needing a decision.

This tool implements nothing itself. If approval is denied, remain in plan mode, revise the plan, and call ExitPlanMode again. Never pass an empty or placeholder plan_summary.`

	// DescAskUserQuestion is the complete description for the AskUserQuestion tool
	DescAskUserQuestion = `Asks the user questions during execution to gather preferences/requirements, clarify ambiguity, or decide implementation direction.

- Users can always select "Other" for custom text.
- Use multiSelect: true to allow multiple answers.
- If you recommend an option, put it first and append "(Recommended)" to its label.

Plan mode: use this to clarify requirements or choose approaches BEFORE finalizing your plan. Do NOT ask "Is my plan ready?" or "Should I proceed?"; use ExitPlanMode for approval. Never reference "the plan" in questions, since the user cannot see it until you call ExitPlanMode.`
)

// GetEnterPlanModeToolSchema returns the input schema for the EnterPlanMode tool
func GetEnterPlanModeToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"goal": map[string]any{
				"type":        "string",
				"description": "The goal to plan for",
			},
		},
		"required": []string{"goal"},
	}
}

// GetExitPlanModeToolSchema returns the input schema for the ExitPlanMode tool
func GetExitPlanModeToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"plan_summary": map[string]any{
				"type":        "string",
				"description": "Required user-visible implementation plan for approval",
			},
		},
		"required": []string{"plan_summary"},
	}
}

// GetAskUserQuestionToolSchema returns the input schema for the AskUserQuestion tool
func GetAskUserQuestionToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"question": map[string]any{
				"type":        "string",
				"description": "The question to ask the user",
			},
			"suggestions": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional suggested answers",
			},
			"multiSelect": map[string]any{
				"type":        "boolean",
				"description": "Allow multiple answers to be selected",
			},
		},
		"required": []string{"question"},
	}
}
