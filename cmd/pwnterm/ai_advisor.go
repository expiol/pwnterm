package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/catalog"
)

// Recommendation is one model-selected catalog pack.
type Recommendation struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

func runToolAdvisor(goal string, limit int, run bool) error {
	if limit <= 0 || limit > 12 {
		limit = 6
	}
	cfg := buildConfig()
	// The advisor is a one-shot call; force non-interactive mode so it does not
	// enter the REPL.
	cfg.PrintMode = false
	app, err := newHeadlessApp(cfg)
	if err != nil {
		return err
	}
	if strings.TrimSpace(app.Effective().APIKey) == "" {
		return fmt.Errorf("no API credentials resolved; configure a profile with `pwnterm config set` or set provider environment variables")
	}
	mgr := app.CatalogManager()
	if mgr == nil {
		return fmt.Errorf("tool catalog unavailable")
	}

	recs, notes, err := askAdvisor(context.Background(), app.APIClient(), app.Effective().Model, mgr, goal, limit)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Println("The model did not select any catalog packs.")
		if notes != "" {
			fmt.Println("Notes:", notes)
		}
		return nil
	}
	if jsonFlag {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"goal": goal, "notes": notes, "packs": recs})
	} else {
		fmt.Printf("Recommended packs for: %s\n", goal)
		if notes != "" {
			fmt.Println("Notes:", notes)
		}
		for _, rec := range recs {
			fmt.Printf("- %s: %s\n", rec.Name, rec.Reason)
		}
		if !autoYesFlag && !confirmPrompt("Install these adapter skills now?") {
			fmt.Println("Nothing installed.")
			return nil
		}
	}
	for _, rec := range recs {
		opts := catalog.InstallOptions{Run: run}
		if run {
			opts.Confirm = func(command string) bool {
				if autoYesFlag {
					return true
				}
				return confirmPrompt(fmt.Sprintf("Run command for %s?\n  %s", rec.Name, command))
			}
		}
		result, err := mgr.Install(rec.Name, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", rec.Name, err)
			continue
		}
		fmt.Printf("%s: adapter installed at %s\n", result.Name, result.SkillPath)
		if result.RanCommand != "" {
			fmt.Printf("  ran: %s\n", result.RanCommand)
		}
	}
	return nil
}

func askAdvisor(ctx context.Context, client *api.Client, model string, mgr *catalog.Manager, goal string, limit int) ([]Recommendation, string, error) {
	var index strings.Builder
	for _, pack := range mgr.Catalog().Packs {
		fmt.Fprintf(&index, "- %s [%s|risk=%s|scope=%v]: %s\n", pack.Name, pack.Category, pack.Risk, pack.RequiresScope, pack.Summary)
	}
	system := `You are a red-team tooling planner. Select adapter packs from the provided catalog for an authorized security engagement.
Rules:
- Use only pack names that appear in the catalog, exactly as written.
- Choose the smallest useful toolchain (at most ` + fmt.Sprintf("%d", limit) + ` packs); prefer discovered capability over boilerplate.
- Prefer passive/low-noise packs first; include high-risk packs only when the goal needs them.
- Return strict JSON only: {"packs":[{"name":"...","reason":"..."}],"notes":"..."}`
	user := fmt.Sprintf("Goal: %s\nInstalled adapters: %s\n\nCatalog:\n%s", goal, strings.Join(mgr.InstalledNames(), ", "), index.String())
	resp, err := client.CreateMessage(ctx, api.MessageRequest{
		Model:     model,
		MaxTokens: 900,
		System:    system,
		Messages:  []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: user}}}},
	})
	if err != nil {
		return nil, "", err
	}
	text := responseText(resp)
	raw := extractJSONObject(text)
	if raw == "" {
		return nil, "", fmt.Errorf("model returned no JSON object: %s", strings.TrimSpace(text))
	}
	var parsed struct {
		Packs []Recommendation `json:"packs"`
		Notes string           `json:"notes"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, "", fmt.Errorf("parse advisor JSON: %w\n%s", err, raw)
	}
	valid := make([]Recommendation, 0, len(parsed.Packs))
	for _, rec := range parsed.Packs {
		if _, ok := mgr.Catalog().Find(rec.Name); !ok {
			continue
		}
		if strings.TrimSpace(rec.Reason) == "" {
			rec.Reason = "selected by model"
		}
		valid = append(valid, rec)
		if len(valid) >= limit {
			break
		}
	}
	return valid, parsed.Notes, nil
}

func responseText(resp *api.MessageResponse) string {
	if resp == nil {
		return ""
	}
	var parts []string
	for _, block := range resp.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func extractJSONObject(text string) string {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return ""
	}
	return text[start : end+1]
}

func confirmPrompt(question string) bool {
	fmt.Printf("%s [y/N] ", question)
	var answer string
	_, _ = fmt.Scanln(&answer)
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}
