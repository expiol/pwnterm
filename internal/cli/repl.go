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

// runPrintMode executes one prompt (or resumes an interrupted run) non-interactively.
func (a *App) runPrintMode(prompt string) error {
	if strings.TrimSpace(a.config.ResumeRunID) != "" && strings.TrimSpace(prompt) == "" {
		return a.runResumePrintMode(a.config.ResumeRunID)
	}
	if strings.TrimSpace(prompt) == "" {
		return fmt.Errorf("no prompt provided in print mode")
	}
	if a.NeedsSetup() {
		return fmt.Errorf("no model configured: run `pwnterm` to set up interactively via /model, pass `-m <provider>/<model> --api-key <key>`, or export DEEPSEEK_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY")
	}
	if strings.TrimSpace(a.config.ResumeRunID) != "" {
		if _, err := a.prepareResumeRun(a.ctx, a.config.ResumeRunID); err != nil {
			return err
		}
	}
	a.recordConversationUserPrompt(prompt)
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		return fmt.Errorf("submit prompt: %w", err)
	}
	return a.consumePrintStream(output)
}

func (a *App) consumePrintStream(output <-chan any) error {
	u := a.newUI(false)
	var runErr error
	var result *query.ResultMessage
	var sp *spinner
	if !a.config.JSON {
		sp = startSpinner(os.Stderr, colorEnabled(os.Stderr), "Thinking…")
	}
	stopSP := func() {
		if sp != nil {
			sp.Stop()
			sp = nil
		}
	}
	ensureSP := func(msg string) {
		if a.config.JSON {
			return
		}
		if sp == nil {
			sp = startSpinner(os.Stderr, colorEnabled(os.Stderr), msg)
		} else {
			sp.SetMessage(msg)
		}
	}
	defer stopSP()

	mdStream := newMarkdownStream(u)
	streamedTurn := false
	thinkingChars := 0

	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if msg.Type == "stream_event" {
				if a.config.JSON {
					continue
				}
				ev := sdkSystemMap(msg.Message)
				switch ev["subtype"] {
				case "turn_start":
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					}
					mdStream = newMarkdownStream(u)
					streamedTurn = false
					thinkingChars = 0
					ensureSP("Thinking…")
				case "stream_reset":
					mdStream = newMarkdownStream(u)
					streamedTurn = false
					thinkingChars = 0
					ensureSP("Retrying…")
				case "thinking_delta":
					thinkingChars += len([]rune(ev["text"]))
					ensureSP(fmt.Sprintf("Thinking (%d chars)…", thinkingChars))
				case "text_delta":
					if delta := ev["text"]; delta != "" {
						stopSP()
						streamedTurn = true
						mdStream.Feed(delta)
						if committed := mdStream.TakeCommitted(); committed != "" {
							fmt.Fprint(u.out, committed)
						}
					}
				case "tool_running":
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					}
					ensureSP("Running " + ev["name"] + "…")
				}
				continue
			}
			if a.config.JSON {
				fmt.Println(jsonLine(msg))
				continue
			}
			switch msg.Type {
			case "assistant":
				stopSP()
				if text := assistantTextFromAny(msg.Message); text != "" {
					a.recordArtifactsFromAssistant(text)
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					} else {
						u.assistant(text)
					}
				} else if streamedTurn {
					if rem := mdStream.Flush(); rem != "" {
						fmt.Fprint(u.out, rem)
					}
				}
				streamedTurn = false
			case "tool_result":
				stopSP()
				if a.config.Verbose {
					if data, ok := msg.Message.(map[string]any); ok {
						u.toolCardTo(os.Stderr, data, true)
					}
				}
			case "system":
				stopSP()
				u.systemEvent(sdkSystemMap(msg.Message), false)
			}
		case query.ResultMessage:
			stopSP()
			if streamedTurn {
				if rem := mdStream.Flush(); rem != "" {
					fmt.Fprint(u.out, rem)
				}
				streamedTurn = false
			}
			if a.config.JSON {
				fmt.Println(jsonLine(msg))
			}
			result = &msg
		}
	}
	if result == nil {
		return fmt.Errorf("agent run ended without a structured result")
	}
	a.finalizeRunResult(result)
	if result.IsError {
		if result.Subtype == "interrupted" {
			return fmt.Errorf("%w: %s", ErrInterrupted, resultErrorText(*result))
		}
		return fmt.Errorf("%s", resultErrorText(*result))
	}
	return runErr
}

// runInteractive starts the terminal REPL.
func (a *App) runInteractive(initialPrompt string) error {
	if strings.TrimSpace(a.config.ResumeRunID) != "" {
		if _, err := a.prepareResumeRun(a.ctx, a.config.ResumeRunID); err != nil {
			return err
		}
	}
	if a.canUseTUI() {
		return a.runInteractiveTUI(initialPrompt)
	}
	u := a.newUI(true)
	u.showUpdateHint = updateHintSupported()
	// Piped --repl and PWNTERM_NO_TUI runs with a non-TTY must stay completely
	// offline; only a real interactive terminal starts the silent refresh.
	if u.showUpdateHint {
		a.startUpdateBackgroundRefresh()
	}
	u.bannerAnimated(a)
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
	var label string
	if a.task != nil {
		if a.task.IssueKey != "" {
			label = a.task.IssueKey
		} else {
			label = "task:" + a.task.ID
		}
	} else {
		label = "unscoped, no RoE"
	}
	_, model, _, style := a.activeDisplay()
	base := a.newUI(true).prompt(label, model, string(style))
	if status := a.promptContextLine(termWidth() - 1); status != "" {
		return status + "\n" + base
	}
	return base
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
	a.recordConversationUserPrompt(prompt)
	output, err := a.queryEngine.SubmitMessage(a.ctx, prompt)
	if err != nil {
		u.errorText(err.Error())
		a.finishTurnRun(&query.ResultMessage{Type: "result", Subtype: "error", IsError: true, Result: err.Error()})
		return
	}
	sp := startSpinner(os.Stderr, u.color, "Thinking…")
	stopSP := func() {
		if sp != nil {
			sp.Stop()
			sp = nil
		}
	}
	ensureSP := func(msg string) {
		if !u.interactive {
			return
		}
		if sp == nil {
			sp = startSpinner(os.Stderr, u.color, msg)
		} else {
			sp.SetMessage(msg)
		}
	}
	defer stopSP()

	mdStream := newMarkdownStream(u)
	streamedTurn := false
	thinkingChars := 0
	var result *query.ResultMessage

	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if msg.Type == "stream_event" {
				ev := sdkSystemMap(msg.Message)
				switch ev["subtype"] {
				case "turn_start":
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					}
					mdStream = newMarkdownStream(u)
					streamedTurn = false
					thinkingChars = 0
					ensureSP("Thinking…")
				case "stream_reset":
					mdStream = newMarkdownStream(u)
					streamedTurn = false
					thinkingChars = 0
					ensureSP("Retrying…")
				case "thinking_delta":
					thinkingChars += len([]rune(ev["text"]))
					ensureSP(fmt.Sprintf("Thinking (%d chars)…", thinkingChars))
				case "text_delta":
					if delta := ev["text"]; delta != "" {
						stopSP()
						streamedTurn = true
						mdStream.Feed(delta)
						if committed := mdStream.TakeCommitted(); committed != "" {
							fmt.Fprint(u.out, committed)
						}
					}
				case "tool_running":
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					}
					ensureSP("Running " + ev["name"] + "…")
				}
				continue
			}
			stopSP()
			switch msg.Type {
			case "assistant":
				if text := assistantTextFromAny(msg.Message); text != "" {
					a.recordArtifactsFromAssistant(text)
					if streamedTurn {
						if rem := mdStream.Flush(); rem != "" {
							fmt.Fprint(u.out, rem)
						}
					} else {
						u.assistant(text)
					}
				} else if streamedTurn {
					if rem := mdStream.Flush(); rem != "" {
						fmt.Fprint(u.out, rem)
					}
				}
				streamedTurn = false
			case "tool_result":
				if data, ok := msg.Message.(map[string]any); ok {
					u.toolCard(data, false)
				}
				ensureSP("Thinking…")
			case "system":
				u.systemEvent(sdkSystemMap(msg.Message), true)
			}
		case query.ResultMessage:
			stopSP()
			copy := msg
			result = &copy
			if streamedTurn {
				if rem := mdStream.Flush(); rem != "" {
					fmt.Fprint(u.out, rem)
				}
				streamedTurn = false
			}
			if msg.IsError && msg.Subtype != "interrupted" {
				u.errorText(fmt.Sprintf("%s: %s", msg.Subtype, resultErrorText(msg)))
			} else if msg.Subtype != "interrupted" {
				u.compactTurnFooter(msg.NumTurns, msg.DurationMs, msg.TotalCostUsd, msg.TotalCostCny, msg.CostCurrency, msg.Usage)
			}
		}
	}
	a.finishTurnRun(result)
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
