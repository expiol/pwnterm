package tools

import (
	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
	"context"
	"encoding/json"
	"fmt"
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
			name:        constants.ToolGlob,
			description: constants.DescGlob,
			inputSchema: convertSchema(constants.GetGlobToolSchema()),
			isEnabled:   true,
			isReadOnly:  true,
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

	searchDir := input.TargetDirectory
	if searchDir == "" {
		searchDir = "."
	}

	pattern := input.Pattern
	if !strings.Contains(pattern, "/") && !strings.Contains(pattern, string(filepath.Separator)) {
		pattern = "**/" + pattern
	}
	pattern = filepath.ToSlash(pattern)

	matches, err := doublestar.Glob(os.DirFS(searchDir), pattern, doublestar.WithFilesOnly())
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("glob failed: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}
	sort.Strings(matches)
	for i, match := range matches {
		matches[i] = filepath.Join(searchDir, filepath.FromSlash(match))
	}

	return &types.ToolResult{
		Output:    strings.Join(matches, "\n"),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// GrepTool searches for patterns in files.
type GrepTool struct {
	*BaseTool
}

// NewGrepTool creates a new grep tool.
func NewGrepTool() *GrepTool {
	return &GrepTool{
		BaseTool: &BaseTool{
			name:        constants.ToolGrep,
			description: constants.DescGrep,
			inputSchema: convertSchema(constants.GetGrepToolSchema()),
			isEnabled:   true,
			isReadOnly:  true,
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

	searchPath := input.Path
	if searchPath == "" {
		searchPath = "."
	}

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
	args_ = append(args_, input.Pattern, searchPath)

	// Try ripgrep first, fallback to grep
	cmd := exec.CommandContext(ctx, "rg", args_...)
	output, err := combinedOutputCapped(cmd, maxCommandOutputBytes)
	if err != nil {
		// Fallback to grep
		grepArgs := []string{"-rn"}
		if input.CaseInsensitive {
			grepArgs = append(grepArgs, "-i")
		}
		grepArgs = append(grepArgs, input.Pattern, searchPath)
		cmd = exec.CommandContext(ctx, "grep", grepArgs...)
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
