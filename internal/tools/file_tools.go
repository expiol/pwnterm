package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/types"
	"os"
	"path/filepath"
	"strings"
)

// SensitivePwntermPath reports whether path targets the PwnTerm home directory
// (PWNTERM_HOME / ~/.pwnterm) or any ".pwnterm" path component. The whole
// directory holds operator proxy-profile definitions (${ENV} references),
// provider credentials and local state, so agent Read access is blocked
// regardless of session taint. The CLI canUseTool gate enforces the same rule
// for Glob/Grep; this is the defense-in-depth check in the Read tool itself.
func SensitivePwntermPath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	if strings.HasPrefix(path, "~/") || path == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if path == "~" {
				path = home
			} else {
				path = filepath.Join(home, path[2:])
			}
		}
	}
	candidates := []string{path}
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			candidates = append(candidates, abs)
		}
	}
	layoutHome := filepath.Clean(storage.Current().Home)
	layoutHomes := []string{layoutHome}
	if resolved, err := filepath.EvalSymlinks(layoutHome); err == nil && resolved != layoutHome {
		// macOS /var → /private/var: compare against the resolved home too.
		layoutHomes = append(layoutHomes, resolved)
	}
	check := func(candidate string) bool {
		cleaned := filepath.Clean(candidate)
		for _, homeDir := range layoutHomes {
			if homeDir == "" || homeDir == "." {
				continue
			}
			if rel, err := filepath.Rel(homeDir, cleaned); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return true
			}
		}
		for _, part := range strings.Split(filepath.ToSlash(cleaned), "/") {
			if part == ".pwnterm" {
				return true
			}
		}
		return false
	}
	for _, candidate := range candidates {
		if check(candidate) {
			return true
		}
		if resolved, err := filepath.EvalSymlinks(candidate); err == nil && check(resolved) {
			return true
		}
	}
	return false
}

// This file holds the built-in filesystem tools: Read, Write, Edit and
// MultiEdit. They share the BaseTool scaffolding defined in tools.go.

// resolveToolPath resolves a possibly-relative path against the session working
// directory so file tools act on the active workspace (e.g. after a worktree
// switch) instead of the process cwd. Absolute paths and an empty cwd pass
// through unchanged, matching resolveGlobSearchDir's behavior for Glob.
func resolveToolPath(toolCtx *types.ToolContext, path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || filepath.IsAbs(trimmed) {
		return path
	}
	cwd := strings.TrimSpace(cwdFromToolContext(toolCtx))
	if cwd == "" {
		return path
	}
	return filepath.Join(cwd, trimmed)
}

// FileReadTool reads file contents.
type FileReadTool struct {
	*BaseTool
}

// NewFileReadTool creates a new file read tool.
func NewFileReadTool() *FileReadTool {
	return &FileReadTool{
		BaseTool: &BaseTool{
			name:              constants.ToolFileRead,
			description:       constants.DescRead,
			inputSchema:       convertSchema(constants.GetReadToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
	}
}

// Call reads the file content.
func (t *FileReadTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TargetFile string       `json:"target_file"`
		Offset     *toolInteger `json:"offset,omitempty"`
		Limit      *toolInteger `json:"limit,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	toolUseID := toolUseIDFromContext(toolCtx)
	offset := 0
	if input.Offset != nil {
		offset = int(*input.Offset)
		if offset < 0 {
			return &types.ToolResult{Error: fmt.Errorf("offset must be zero or greater"), ToolUseID: toolUseID}, nil
		}
	}
	limit := 0
	if input.Limit != nil {
		limit = int(*input.Limit)
		if limit < 1 || limit > constants.DefaultFileReadLimit {
			return &types.ToolResult{Error: fmt.Errorf("limit must be between 1 and %d", constants.DefaultFileReadLimit), ToolUseID: toolUseID}, nil
		}
	}
	targetFile := resolveToolPath(toolCtx, input.TargetFile)
	if SensitivePwntermPath(targetFile) {
		return &types.ToolResult{
			Error:     fmt.Errorf("access to the PwnTerm home directory (~/.pwnterm) is blocked: operator proxy-profile definitions and credentials live there"),
			ToolUseID: toolUseID,
		}, nil
	}

	// Check file size
	info, err := os.Stat(targetFile)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to stat file: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}

	if info.Size() > constants.MaxFileSizeToRead {
		return &types.ToolResult{
			Error:     fmt.Errorf("file too large (max %d bytes)", constants.MaxFileSizeToRead),
			ToolUseID: toolUseID,
		}, nil
	}

	// Read file
	content, err := os.ReadFile(targetFile)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to read file: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}

	// Handle offset and limit
	lines := strings.Split(string(content), "\n")
	if offset > 0 && offset < len(lines) {
		lines = lines[offset:]
	}
	if limit > 0 && limit < len(lines) {
		lines = lines[:limit]
	}

	// Format with line numbers
	var result strings.Builder
	for i, line := range lines {
		lineNum := i + 1
		if offset > 0 {
			lineNum += offset
		}
		fmt.Fprintf(&result, "%d|%s\n", lineNum, line)
	}

	return &types.ToolResult{
		Output:    result.String(),
		ToolUseID: toolUseID,
	}, nil
}

// FileWriteTool writes content to files.
type FileWriteTool struct {
	*BaseTool
}

// NewFileWriteTool creates a new file write tool.
func NewFileWriteTool() *FileWriteTool {
	return &FileWriteTool{
		BaseTool: &BaseTool{
			name:          constants.ToolFileWrite,
			description:   constants.DescWrite,
			inputSchema:   convertSchema(constants.GetWriteToolSchema()),
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
	}
}

// Call writes content to the file.
func (t *FileWriteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		FilePath string `json:"file_path"`
		Contents string `json:"contents"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Check permissions
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}
	filePath := resolveToolPath(toolCtx, input.FilePath)

	// Create directory if needed
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to create directory: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	// Write file
	err = writeFileAtomic(filePath, []byte(input.Contents), 0644)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to write file: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	return &types.ToolResult{
		Output:    fmt.Sprintf("Successfully wrote to %s", filePath),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// FileEditTool edits files with string replacement.
type FileEditTool struct {
	*BaseTool
}

// NewFileEditTool creates a new file edit tool.
func NewFileEditTool() *FileEditTool {
	return &FileEditTool{
		BaseTool: &BaseTool{
			name:          constants.ToolFileEdit,
			description:   constants.DescEdit,
			inputSchema:   convertSchema(constants.GetEditToolSchema()),
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
	}
}

// Call edits the file.
func (t *FileEditTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Check permissions
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}
	filePath := resolveToolPath(toolCtx, input.FilePath)

	// Read file
	content, err := readFileForEdit(filePath)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to read file: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	oldContent := string(content)
	var newContent string

	if input.ReplaceAll {
		newContent = strings.ReplaceAll(oldContent, input.OldString, input.NewString)
	} else {
		count := strings.Count(oldContent, input.OldString)
		if count == 0 {
			return &types.ToolResult{
				Error:     fmt.Errorf("old_string not found in file"),
				ToolUseID: toolCtx.ToolUseId,
			}, nil
		}
		if count > 1 {
			return &types.ToolResult{
				Error:     fmt.Errorf("old_string appears %d times; provide more context or use replace_all", count),
				ToolUseID: toolCtx.ToolUseId,
			}, nil
		}
		newContent = strings.Replace(oldContent, input.OldString, input.NewString, 1)
	}

	// Write back
	err = writeFileAtomic(filePath, []byte(newContent), 0644)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to write file: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	return &types.ToolResult{
		Output:    fmt.Sprintf("Successfully edited %s", filePath),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// MultiEditTool performs multiple edits on a single file.
type MultiEditTool struct {
	*BaseTool
}

// MultiEditOperation represents a single edit operation
type MultiEditOperation struct {
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// NewMultiEditTool creates a new multi-edit tool.
func NewMultiEditTool() *MultiEditTool {
	return &MultiEditTool{
		BaseTool: &BaseTool{
			name:        "MultiEdit",
			description: "Perform multiple edits on a single file in one operation",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"file_path": {
						"type":        "string",
						"description": "The path to the file to modify",
					},
					"edits": {
						"type":        "array",
						"description": "Array of edit operations",
					},
				},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
	}
}

// Call performs multiple edits on the file.
func (t *MultiEditTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		FilePath string               `json:"file_path"`
		Edits    []MultiEditOperation `json:"edits"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	filePath := resolveToolPath(toolCtx, input.FilePath)

	// Read file
	content, err := readFileForEdit(filePath)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to read file: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	result := string(content)
	editCount := 0

	// Apply edits sequentially
	for i, edit := range input.Edits {
		if edit.NewString == edit.OldString {
			return &types.ToolResult{
				Error:     fmt.Errorf("edit %d: old_string and new_string are identical", i+1),
				ToolUseID: toolCtx.ToolUseId,
			}, nil
		}

		if edit.ReplaceAll {
			result = strings.ReplaceAll(result, edit.OldString, edit.NewString)
			editCount++
		} else {
			count := strings.Count(result, edit.OldString)
			if count == 0 {
				return &types.ToolResult{
					Error:     fmt.Errorf("edit %d: old_string not found", i+1),
					ToolUseID: toolCtx.ToolUseId,
				}, nil
			}
			if count > 1 {
				return &types.ToolResult{
					Error:     fmt.Errorf("edit %d: old_string appears %d times; provide more context or use replace_all", i+1, count),
					ToolUseID: toolCtx.ToolUseId,
				}, nil
			}
			result = strings.Replace(result, edit.OldString, edit.NewString, 1)
			editCount++
		}
	}

	// Write back
	err = writeFileAtomic(filePath, []byte(result), 0644)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("failed to write file: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	return &types.ToolResult{
		Output:    fmt.Sprintf("Successfully applied %d edits to %s", editCount, filePath),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// readFileForEdit reads a file for in-place editing, rejecting files larger
// than the read cap. Read enforces this cap; the edit paths previously used a
// bare os.ReadFile and could load an arbitrarily large file into memory.
func readFileForEdit(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > constants.MaxFileSizeToRead {
		return nil, fmt.Errorf("file too large (max %d bytes)", constants.MaxFileSizeToRead)
	}
	return os.ReadFile(path)
}

// writeFileAtomic writes data to a temp file in the same directory, flushes it,
// and renames it over the target. A crash mid-write can no longer leave a
// truncated or partially written destination file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// Best-effort cleanup; the Remove is a no-op once Rename has consumed tmp.
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
