package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// This file holds the read-only discovery tools: Glob (filename patterns) and
// Grep (content search, backed by ripgrep with a grep fallback).

// GlobTool finds files matching patterns.
type GlobTool struct {
	*BaseTool
}

// NewGlobTool creates a new glob tool.
func NewGlobTool() *GlobTool {
	return &GlobTool{
		BaseTool: &BaseTool{
			name:              constants.ToolGlob,
			description:       constants.DescGlob,
			inputSchema:       convertSchema(constants.GetGlobToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
	}
}

// Call finds matching files.
func (t *GlobTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Pattern         string `json:"pattern"`
		TargetDirectory string `json:"target_directory,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	searchDir := resolveGlobSearchDir(input.TargetDirectory, toolCtx)

	pattern := input.Pattern
	if !strings.Contains(pattern, "/") && !strings.Contains(pattern, string(filepath.Separator)) {
		pattern = "**/" + pattern
	}
	pattern = filepath.ToSlash(pattern)

	matches, err := globWithContext(ctx, os.DirFS(searchDir), pattern)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("glob failed: %w", err),
			ToolUseID: toolUseID(toolCtx),
		}, nil
	}
	sort.Strings(matches)
	for i, match := range matches {
		matches[i] = filepath.Join(searchDir, filepath.FromSlash(match))
	}

	return &types.ToolResult{
		Output:    strings.Join(matches, "\n"),
		ToolUseID: toolUseID(toolCtx),
	}, nil
}

func resolveGlobSearchDir(targetDirectory string, toolCtx *types.ToolContext) string {
	targetDirectory = strings.TrimSpace(targetDirectory)
	cwd := strings.TrimSpace(cwdFromToolContext(toolCtx))

	if targetDirectory == "" {
		if cwd != "" {
			return filepath.Clean(cwd)
		}
		return "."
	}
	if !filepath.IsAbs(targetDirectory) && cwd != "" {
		return filepath.Clean(filepath.Join(cwd, targetDirectory))
	}
	return filepath.Clean(targetDirectory)
}

func globWithContext(ctx context.Context, fsys fs.FS, pattern string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	matches, err := doublestar.Glob(
		cancelableFS{ctx: ctx, fsys: fsys},
		pattern,
		doublestar.WithFilesOnly(),
	)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return matches, err
}

// cancelableFS makes doublestar's synchronous traversal observe context
// cancellation at filesystem-operation boundaries. fs.ErrNotExist is used
// internally because doublestar intentionally ignores that error while
// walking; globWithContext returns the actual context error after it unwinds.
type cancelableFS struct {
	ctx  context.Context
	fsys fs.FS
}

func (f cancelableFS) Open(name string) (fs.File, error) {
	if f.ctx.Err() != nil {
		return nil, fs.ErrNotExist
	}
	file, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	if f.ctx.Err() != nil {
		_ = file.Close()
		return nil, fs.ErrNotExist
	}
	return &cancelableFile{File: file, ctx: f.ctx}, nil
}

type cancelableFile struct {
	fs.File
	ctx context.Context
}

func (f *cancelableFile) Stat() (fs.FileInfo, error) {
	if f.ctx.Err() != nil {
		return nil, fs.ErrNotExist
	}
	info, err := f.File.Stat()
	if f.ctx.Err() != nil {
		return nil, fs.ErrNotExist
	}
	return info, err
}

func (f *cancelableFile) Read(buffer []byte) (int, error) {
	if f.ctx.Err() != nil {
		return 0, fs.ErrNotExist
	}
	n, err := f.File.Read(buffer)
	if f.ctx.Err() != nil {
		return 0, fs.ErrNotExist
	}
	return n, err
}

func (f *cancelableFile) ReadDir(count int) ([]fs.DirEntry, error) {
	if f.ctx.Err() != nil {
		return nil, fs.ErrNotExist
	}
	readDirFile, ok := f.File.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Err: fs.ErrInvalid}
	}
	entries, err := readDirFile.ReadDir(count)
	if f.ctx.Err() != nil {
		return nil, fs.ErrNotExist
	}
	return entries, err
}

// GrepTool searches for patterns in files.
type GrepTool struct {
	*BaseTool
}

// NewGrepTool creates a new grep tool.
func NewGrepTool() *GrepTool {
	return &GrepTool{
		BaseTool: &BaseTool{
			name:              constants.ToolGrep,
			description:       constants.DescGrep,
			inputSchema:       convertSchema(constants.GetGrepToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
	}
}

// Call searches for the pattern.
func (t *GrepTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Pattern         string `json:"pattern"`
		Path            string `json:"path,omitempty"`
		Glob            string `json:"glob,omitempty"`
		OutputMode      string `json:"output_mode,omitempty"`
		CaseInsensitive bool   `json:"case_insensitive,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Resolve the search path against the session working directory so grep runs
	// against the active workspace (e.g. after a worktree switch) rather than the
	// process cwd, matching Glob's behavior.
	searchPath := resolveGlobSearchDir(input.Path, toolCtx)

	// Build grep command
	args_ := []string{"--no-heading", "--with-filename", "--line-number"}
	if input.CaseInsensitive {
		args_ = append(args_, "-i")
	}
	if input.Glob != "" {
		args_ = append(args_, "--glob", input.Glob)
	}
	if input.OutputMode == "files_with_matches" {
		args_ = append(args_, "-l")
	}
	// Terminate option parsing before the user-controlled pattern/path. Without
	// the "--" separator, a pattern such as "--pre=/bin/sh" is interpreted by
	// ripgrep as a preprocessor option and can execute a script in the searched
	// workspace (a read-only Grep call would otherwise bypass Bash approval and
	// plan-mode restrictions).
	args_ = append(args_, "--", input.Pattern, searchPath)

	epochCtx, cancelEpoch := withSubprocessEpoch(ctx)
	defer cancelEpoch()

	// Try ripgrep first, fallback to grep
	cmd := exec.CommandContext(epochCtx, "rg", args_...)
	output, err := combinedOutputCapped(cmd, maxCommandOutputBytes)
	if err != nil {
		// Fallback to grep
		grepArgs := []string{"-rn"}
		if input.CaseInsensitive {
			grepArgs = append(grepArgs, "-i")
		}
		grepArgs = append(grepArgs, "--", input.Pattern, searchPath)
		cmd = exec.CommandContext(epochCtx, "grep", grepArgs...)
		output, err = combinedOutputCapped(cmd, maxCommandOutputBytes)
		if err != nil {
			return &types.ToolResult{
				Output:    "",
				ToolUseID: toolCtx.ToolUseId,
			}, nil
		}
	}

	// Limit output lines
	outputText := strings.TrimRight(string(output), "\n")
	lines := []string{}
	if outputText != "" {
		lines = strings.Split(outputText, "\n")
	}
	totalLines := len(lines)
	if totalLines > constants.MaxGrepOutputLines {
		lines = lines[:constants.MaxGrepOutputLines]
		lines = append(lines, fmt.Sprintf("... (truncated, %d more lines)", totalLines-constants.MaxGrepOutputLines))
	}

	return &types.ToolResult{
		Output:    strings.Join(lines, "\n"),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}
