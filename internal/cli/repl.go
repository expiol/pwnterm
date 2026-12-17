package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/query"
)

// runPrintMode executes one prompt non-interactively.
func (a *App) runPrintMode(prompt string) error {
	if strings.TrimSpace(prompt) == "" {
		return fmt.Errorf("no prompt provided in print mode")
	}
	if a.NeedsSetup() {
		return fmt.Errorf("no model configured: run `pwnterm` to set up interactively via /model, pass `-m <provider>/<model> --api-key <key>`, or export DEEPSEEK_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY")
	}
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		return fmt.Errorf("submit prompt: %w", err)
	}
	u := a.newUI(false)
	var runErr error
	var result *query.ResultMessage
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if a.config.JSON {
				fmt.Println(jsonLine(msg))
				continue
			}
			switch msg.Type {
			case "assistant":
				if text := assistantTextFromAny(msg.Message); text != "" {
					a.recordArtifactsFromAssistant(text)
					u.assistant(text)
				}
			case "tool_result":
				if a.config.Verbose {
					if data, ok := msg.Message.(map[string]any); ok {
						u.toolCardTo(os.Stderr, data, true)
					}
				}
			case "system":
				u.systemEvent(sdkSystemMap(msg.Message), false)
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
	u := a.newUI(true)
	u.banner(a)
	if a.canUseTUI() {
		return a.runInteractiveTUI(initialPrompt)
	}
	return a.runCookedInteractive(initialPrompt)
}

// runCookedInteractive is the plain line-reader fallback used for pipes,
// scripted --repl sessions and PWNTERM_NO_TUI=1.
func (a *App) runCookedInteractive(initialPrompt string) error {
	if strings.TrimSpace(initialPrompt) != "" {
		if a.dispatchLine(initialPrompt) {
			return nil
		}
	}
	for {
		type lineResult struct {
			line string
			err  error
		}
		lineCh := make(chan lineResult, 1)
		go func() {
			line, err := a.readInteractiveLine()
			lineCh <- lineResult{line: line, err: err}
		}()
		var res lineResult
		select {
		case <-a.ctx.Done():
			fmt.Println()
			return nil
		case res = <-lineCh:
		}
		if res.err != nil {
			if errors.Is(res.err, errLineInterrupted) {
				fmt.Println()
				continue
			}
			if errors.Is(res.err, io.EOF) {
				return nil
			}
			return res.err
		}
		line := strings.TrimSpace(res.line)
		if line == "" {
			continue
		}
		if a.dispatchLine(line) {
			return nil
		}
		if a.ctx.Err() != nil {
			return nil
		}
	}
}

// dispatchLine executes one slash command or agent prompt in cooked mode. It
// returns true when the session should exit.
func (a *App) dispatchLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	if strings.HasPrefix(line, "/") {
		output, handled, exit := a.handleSlash(line)
		if exit {
			if output != "" {
				fmt.Println(output)
			}
			return true
		}
		if handled {
			if output != "" {
				fmt.Println(output)
			}
			if p := a.takePendingPrompt(); p != "" {
				a.submitTurn(p)
			}
			return false
		}
		cmd := strings.Fields(line)[0]
		fmt.Printf("Unknown command: %s. Type /help or press / for the command menu.\n", cmd)
		return false
	}
	a.submitTurn(line)
	return false
}

func (a *App) takePendingPrompt() string {
	prompt := strings.TrimSpace(a.pendingPrompt)
	a.pendingPrompt = ""
	return prompt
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
	return a.newUI(true).prompt(label, model, string(style))
}

func (a *App) submitTurn(prompt string) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return
	}
	u := a.newUI(!a.config.PrintMode)
	if a.NeedsSetup() {
		u.errorText("no model configured — run `/model <provider>` (e.g. `/model deepseek` or `/model ollama`) to connect first")
		return
	}
	// Workflow prefixes (/attack, /recon, /audit, /analysis, /report) are
	// handled in submitPrompt as persistent mode switches.
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		u.errorText(err.Error())
		return
	}
	sp := startSpinner(os.Stderr, u.color, "Thinking…")
	for event := range output {
		sp.Stop()
		switch msg := event.(type) {
		case query.SDKMessage:
			switch msg.Type {
			case "assistant":
				if text := assistantTextFromAny(msg.Message); text != "" {
					a.recordArtifactsFromAssistant(text)
					u.assistant(text)
				}
			case "tool_result":
				if data, ok := msg.Message.(map[string]any); ok {
					u.toolCard(data, false)
				}
			case "system":
				u.systemEvent(sdkSystemMap(msg.Message), true)
			}
		case query.ResultMessage:
			if msg.IsError && msg.Subtype != "interrupted" {
				u.errorText(fmt.Sprintf("%s: %s", msg.Subtype, resultErrorText(msg)))
			} else if msg.Subtype != "interrupted" {
				u.compactTurnFooter(msg.NumTurns, msg.DurationMs, msg.TotalCostUsd, msg.Usage.InputTokens, msg.Usage.OutputTokens)
			}
		}
		if _, isResult := event.(query.ResultMessage); !isResult && u.interactive {
			sp = startSpinner(os.Stderr, u.color, "Working…")
		}
	}
	sp.Stop()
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

func sdkSystemMap(message any) map[string]string {
	data, err := json.Marshal(message)
	if err != nil {
		return nil
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil
	}
	return payload
}

func sdkSystemErrorText(message any) string {
	payload := sdkSystemMap(message)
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
