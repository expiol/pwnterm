package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"autopentest-go/internal/api"
	"autopentest-go/internal/prompt"
	"autopentest-go/internal/query"
)

// runPrintMode executes one prompt non-interactively.
func (a *App) runPrintMode(prompt string) error {
	if strings.TrimSpace(prompt) == "" {
		return fmt.Errorf("no prompt provided in print mode")
	}
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		return fmt.Errorf("submit prompt: %w", err)
	}
	var runErr error
	var result *query.ResultMessage
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if a.config.JSON {
				fmt.Println(jsonLine(msg))
			}
			switch msg.Type {
			case "assistant":
				if text := assistantTextFromAny(msg.Message); text != "" {
					if !a.config.JSON {
						fmt.Println(text)
					}
				}
			case "tool_result":
				if !a.config.JSON && a.config.Verbose {
					fmt.Fprintln(os.Stderr, formatToolEvent(msg.Message))
				}
			case "system":
				if errText := sdkSystemErrorText(msg.Message); errText != "" {
					if a.config.JSON {
						fmt.Println(jsonLine(msg))
					}
				}
			}
		case query.ResultMessage:
			if a.config.JSON {
				fmt.Println(jsonLine(msg))
			}
			result = &msg
		}
	}
	if result != nil && result.IsError && result.Subtype != "interrupted" {
		runErr = fmt.Errorf("%s", resultErrorText(*result))
	}
	return runErr
}

// runInteractive starts the terminal REPL.
func (a *App) runInteractive(initialPrompt string) error {
	a.printBanner()
	if strings.TrimSpace(initialPrompt) != "" {
		a.submitTurn(initialPrompt)
	}
	for {
		fmt.Printf("\n%s", a.promptString())
		line, err := a.reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				fmt.Println()
				return nil
			}
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") {
			output, handled, exit := a.handleSlash(line)
			if exit {
				return nil
			}
			if handled {
				if output != "" {
					fmt.Println(output)
				}
				continue
			}
		}
		a.submitTurn(line)
		if a.ctx.Err() != nil {
			return nil
		}
	}
}

func (a *App) activeDisplay() (profile, model, endpoint string, style prompt.Style) {
	profile, model, endpoint, style = a.effective.ProfileName, a.effective.Model, a.effective.BaseURL, a.style
	if a.queryEngine != nil {
		if target, ok := a.queryEngine.ActiveTargetInfo(); ok {
			profile, model, endpoint, style = target.ProfileName, target.Model, target.BaseURL, prompt.Style(target.PromptStyle)
		}
	}
	return profile, model, endpoint, style
}

func (a *App) promptString() string {
	label := "autotest"
	if a.task != nil {
		label = "task:" + a.task.ID
	}
	_, model, _, style := a.activeDisplay()
	return fmt.Sprintf("[%s|%s|%s] > ", label, model, style)
}

func (a *App) printBanner() {
	profile, model, endpoint, style := a.activeDisplay()
	fmt.Printf("AutoPentest Go v%s — red-team automation CLI\n", a.version)
	fmt.Printf("  provider : %s (%s)\n", a.effective.Provider, profile)
	fmt.Printf("  model    : %s\n", model)
	fmt.Printf("  endpoint : %s\n", endpoint)
	fmt.Printf("  prompt   : %s (%s)\n", style, a.styleWhy)
	fmt.Printf("  workflow : %s\n", a.settings.Workflow)
	if a.task != nil {
		fmt.Printf("  task     : %s — %s\n", a.task.ID, a.task.Name)
	} else {
		fmt.Printf("  task     : none (use /task use <id> or --task <id>)\n")
	}
	if installed := a.installedTools(); len(installed) > 0 {
		fmt.Printf("  adapters : %s\n", strings.Join(installed, ", "))
	} else {
		fmt.Printf("  adapters : none (use /tools list, /tools install <name>, or ask the agent)\n")
	}
	fmt.Println("Type /help for commands, /exit to quit.")
}

func (a *App) submitTurn(prompt string) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return
	}
	// Workflow prefixes (/attack, /recon, /audit, /analysis, /report) are
	// handled in submitPrompt as persistent mode switches.
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[error] %v\n", err)
		return
	}
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			switch msg.Type {
			case "assistant":
				if text := assistantTextFromAny(msg.Message); text != "" {
					fmt.Println()
					fmt.Println(text)
				}
			case "tool_result":
				fmt.Println(formatToolEvent(msg.Message))
			case "system":
				if errText := sdkSystemErrorText(msg.Message); errText != "" {
					fmt.Fprintf(os.Stderr, "\n[error] %s\n", errText)
				} else if a.config.Verbose {
					if data, ok := msg.Message.(map[string]string); ok && data["subtype"] != "" {
						fmt.Printf("[system] %s\n", data["subtype"])
					}
				}
			}
		case query.ResultMessage:
			if msg.IsError && msg.Subtype != "interrupted" {
				fmt.Fprintf(os.Stderr, "\n[turn] %s: %s\n", msg.Subtype, resultErrorText(msg))
			} else {
				fmt.Printf("\n[turn] %d turns · %.2fs · $%.4f · tokens %d in / %d out\n",
					msg.NumTurns, float64(msg.DurationMs)/1000, msg.TotalCostUsd, msg.Usage.InputTokens, msg.Usage.OutputTokens)
			}
		}
	}
}

func assistantTextFromAny(message any) string {
	switch v := message.(type) {
	case *api.MessageResponse:
		return assistantResponseText(v)
	case api.MessageResponse:
		return assistantResponseText(&v)
	case map[string]any:
		// Fallback for JSON-decoded responses.
		if content, ok := v["content"].([]any); ok {
			var parts []string
			for _, item := range content {
				if block, ok := item.(map[string]any); ok {
					if block["type"] == "text" {
						if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
							parts = append(parts, text)
						}
					}
				}
			}
			return strings.TrimSpace(strings.Join(parts, "\n"))
		}
	}
	return ""
}

func assistantResponseText(resp *api.MessageResponse) string {
	if resp == nil {
		return ""
	}
	var parts []string
	for _, block := range resp.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func formatToolEvent(message any) string {
	data, ok := message.(map[string]any)
	if !ok {
		return "[tool] " + fmt.Sprint(message)
	}
	name, _ := data["tool_name"].(string)
	content, _ := data["content"].(string)
	content = strings.TrimSpace(strings.ReplaceAll(content, "\n", " "))
	if runes := []rune(content); len(runes) > 160 {
		content = string(runes[:160]) + "..."
	}
	if content == "" {
		return fmt.Sprintf("[tool] %s done", name)
	}
	return fmt.Sprintf("[tool] %s: %s", name, content)
}

func sdkSystemErrorText(message any) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload["subtype"] == "error" {
		return payload["error"]
	}
	return ""
}

func resultErrorText(msg query.ResultMessage) string {
	if text := strings.TrimSpace(msg.Result); text != "" {
		return text
	}
	if subtype := strings.TrimSpace(msg.Subtype); subtype != "" {
		return subtype
	}
	return "query failed"
}

// suppress unused import in some build configurations
var _ = context.Background
var _ = time.Second
