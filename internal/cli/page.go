package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
	"github.com/expiol/pwnterm/internal/storage"
)

// pickerItem is one selectable row in a full-screen picker page.
type pickerItem struct {
	Value   string
	Label   string
	Detail  string
	Execute string
	Active  bool
}

// pickerSpec describes a full-screen picker page (model, provider, profile,
// prompt style, permission mode or workflow). Dedicated pages keep /model and
// /provider separate: /model only picks a model for the current provider while
// /provider configures endpoint, credentials and profile.
type pickerSpec struct {
	Title       string
	Subtitle    string
	Context     []string
	Items       []pickerItem
	EmptyText   string
	AllowCustom bool
	CustomLabel func(filter string) string
	CustomExec  func(filter string) string
}

// pickerPage owns filter/selection state and renders one full-screen page.
type pickerPage struct {
	spec    pickerSpec
	width   int
	height  int
	color   bool
	out     io.Writer
	filter  []rune
	sel     int
	visible []pickerItem
}

func newPickerPage(spec pickerSpec, width, height int, color bool, out io.Writer) *pickerPage {
	if width < 34 {
		width = 34
	}
	if width > 100 {
		width = 100
	}
	if height < 10 {
		height = 10
	}
	p := &pickerPage{spec: spec, width: width, height: height, color: color, out: out}
	p.refilter()
	// Start on the active item when one is present, otherwise on the first row.
	p.sel = 0
	for i, item := range p.visible {
		if item.Active {
			p.sel = i
			break
		}
	}
	return p
}

func (p *pickerPage) refilter() {
	q := strings.ToLower(strings.TrimSpace(string(p.filter)))
	visible := make([]pickerItem, 0, len(p.spec.Items)+1)
	// Rank matches so an exact/prefix value (for example "deepseek" in the
	// provider page) wins over an item that merely mentions it in its detail.
	ranked := make([]struct {
		item pickerItem
		rank int
	}, 0, len(p.spec.Items))
	for _, item := range p.spec.Items {
		label := strings.ToLower(item.Label)
		value := strings.ToLower(item.Value)
		detail := strings.ToLower(item.Detail)
		hay := label + " " + detail + " " + value
		if q != "" && !strings.Contains(hay, q) {
			continue
		}
		rank := 3
		switch {
		case q == "" || label == q || value == q:
			rank = 0
		case strings.HasPrefix(label, q) || strings.HasPrefix(value, q):
			rank = 1
		case strings.Contains(label, q) || strings.Contains(value, q):
			rank = 2
		}
		ranked = append(ranked, struct {
			item pickerItem
			rank int
		}{item: item, rank: rank})
	}
	// Stable insertion sort by rank (small lists, deterministic).
	for i := 1; i < len(ranked); i++ {
		for j := i; j > 0 && ranked[j-1].rank > ranked[j].rank; j-- {
			ranked[j-1], ranked[j] = ranked[j], ranked[j-1]
		}
	}
	for _, r := range ranked {
		visible = append(visible, r.item)
	}
	// In the model page an unmatched filter becomes a custom model candidate,
	// so operators can always select any model ID the endpoint supports.
	if p.spec.AllowCustom && q != "" {
		matchedExact := false
		for _, item := range p.spec.Items {
			if strings.EqualFold(item.Value, strings.TrimSpace(string(p.filter))) {
				matchedExact = true
				break
			}
		}
		if !matchedExact {
			raw := strings.TrimSpace(string(p.filter))
			label := "Use custom model " + raw
			if p.spec.CustomLabel != nil {
				label = p.spec.CustomLabel(raw)
			}
			exec := "/model " + raw
			if p.spec.CustomExec != nil {
				exec = p.spec.CustomExec(raw)
			}
			visible = append(visible, pickerItem{Value: raw, Label: label, Detail: "not in provider catalog", Execute: exec})
		}
	}
	p.visible = visible
	if p.sel >= len(visible) {
		p.sel = len(visible) - 1
	}
	if p.sel < 0 {
		p.sel = 0
	}
}

func (p *pickerPage) move(delta int) {
	if len(p.visible) == 0 {
		return
	}
	p.sel += delta
	if p.sel < 0 {
		p.sel = len(p.visible) - 1
	}
	if p.sel >= len(p.visible) {
		p.sel = 0
	}
}

func (p *pickerPage) handleKey(ev keyEvent) (string, bool) {
	switch ev.kind {
	case keyEsc, keyCtrlC:
		return "", true
	case keyUp:
		p.move(-1)
	case keyDown:
		p.move(1)
	case keyMouse:
		// Mouse wheel up (64) / down (65) scrolls the full-screen picker naturally.
		if !ev.mouseRelease {
			if ev.mouseBtn == 64 {
				p.move(-1)
			} else if ev.mouseBtn == 65 {
				p.move(1)
			}
		}
	case keyEnter:
		if p.sel >= 0 && p.sel < len(p.visible) {
			return p.visible[p.sel].Execute, true
		}
		return "", true
	case keyBackspace, keyDelete:
		if len(p.filter) > 0 {
			p.filter = p.filter[:len(p.filter)-1]
			p.sel = 0
			p.refilter()
		}
	case keyCtrlU:
		p.filter = nil
		p.sel = 0
		p.refilter()
	case keyRune:
		p.filter = append(p.filter, ev.r)
		p.sel = 0
		p.refilter()
	case keyPaste:
		p.filter = append(p.filter, []rune(oneLine(sanitizePaste(ev.text)))...)
		p.sel = 0
		p.refilter()
	}
	return "", false
}

func (p *pickerPage) style(code, text string) string {
	if !p.color || code == "" || text == "" {
		return text
	}
	return code + text + ansiReset
}

// line pads an unstyled string to the inner row width.
func (p *pickerPage) line(content string) string {
	inner := p.width - 4
	content = fitDisplay(content, inner)
	pad := inner - displayWidth(content)
	if pad < 0 {
		pad = 0
	}
	return content + strings.Repeat(" ", pad)
}

// fitDisplay truncates plain text to a terminal cell budget and adds an
// ellipsis when it does not fit.
func fitDisplay(text string, max int) string {
	if max <= 0 || displayWidth(text) <= max {
		return text
	}
	if max <= 1 {
		runes := []rune(text)
		if len(runes) == 0 {
			return ""
		}
		return string(runes[:1])
	}
	out := make([]rune, 0, len(text))
	width := 0
	for _, r := range text {
		w := runeCellWidth(r)
		if width+w > max-1 {
			break
		}
		out = append(out, r)
		width += w
	}
	return string(out) + "…"
}

func (p *pickerPage) render() {
	var b strings.Builder
	inner := p.width - 4
	rule := strings.Repeat("─", p.width-2)
	b.WriteString("\x1b[2J\x1b[H")
	title := fitDisplay(p.spec.Title, maxInt(1, p.width-9))
	dashes := p.width - 5 - displayWidth(title)
	if dashes < 0 {
		dashes = 0
	}
	b.WriteString(p.style(ansiGray, "╭─ ") + p.style(ansiBold, title) + p.style(ansiGray, " "+strings.Repeat("─", dashes)+"╮") + "\n")
	if p.spec.Subtitle != "" {
		b.WriteString(p.style(ansiGray, "│") + " " + p.line(p.spec.Subtitle) + " " + p.style(ansiGray, "│") + "\n")
	}
	for _, ctx := range p.spec.Context {
		b.WriteString(p.style(ansiGray, "│") + " " + p.line(ctx) + " " + p.style(ansiGray, "│") + "\n")
	}
	b.WriteString(p.style(ansiGray, "├"+rule+"┤") + "\n")
	filterText := fitDisplay("Filter  "+string(p.filter), maxInt(0, inner-1))
	filterLine := p.style(ansiCyan, filterText) + p.style(ansiBold, "▊")
	filterPad := inner - displayWidth(filterText) - 1
	if filterPad < 0 {
		filterPad = 0
	}
	b.WriteString(p.style(ansiGray, "│") + " " + filterLine + strings.Repeat(" ", filterPad) + " " + p.style(ansiGray, "│") + "\n")
	b.WriteString(p.style(ansiGray, "├"+rule+"┤") + "\n")

	// Top/subtitle/context rows, separators, filter, bottom border and footer
	// consume 10 rows; keep one spare row so the top border never scrolls off.
	maxRows := p.height - 11
	if maxRows < 1 {
		maxRows = 1
	}
	if len(p.visible) == 0 {
		msg := p.spec.EmptyText
		if msg == "" {
			msg = "No matching options"
		}
		if len(p.filter) > 0 {
			msg = "No matches for filter"
		}
		b.WriteString(p.style(ansiGray, "│") + " " + p.style(ansiGray, p.line("  "+msg)) + " " + p.style(ansiGray, "│") + "\n")
	} else {
		start := 0
		if p.sel >= maxRows {
			start = p.sel - maxRows + 1
		}
		end := start + maxRows
		if end > len(p.visible) {
			end = len(p.visible)
		}
		for i := start; i < end; i++ {
			item := p.visible[i]
			prefix := "  "
			text := item.Label
			if item.Detail != "" {
				text += "  " + item.Detail
			}
			if item.Active {
				text += "  ✓ active"
			}
			prefixStyle := ansiGray
			textStyle := ansiGray
			if i == p.sel {
				prefix = "❯ "
				textStyle = ansiCyan + ansiBold
			}
			text = fitDisplay(text, maxInt(0, inner-displayWidth(prefix)))
			pad := inner - displayWidth(prefix) - displayWidth(text)
			if pad < 0 {
				pad = 0
			}
			b.WriteString(p.style(ansiGray, "│") + " " +
				p.style(prefixStyle, prefix) + p.style(textStyle, text) +
				strings.Repeat(" ", pad) + " " + p.style(ansiGray, "│") + "\n")
		}
		for i := len(p.visible); i < maxRows; i++ {
			b.WriteString(p.style(ansiGray, "│") + " " + strings.Repeat(" ", inner) + " " + p.style(ansiGray, "│") + "\n")
		}
	}
	b.WriteString(p.style(ansiGray, "╰"+rule+"╯") + "\n")
	footer := "↑↓ select · Type filter · Enter select · Esc cancel"
	if p.spec.AllowCustom {
		footer += " · custom IDs allowed"
	}
	b.WriteString(" " + p.style(ansiGray, fitDisplay(footer, maxInt(0, p.width-1))) + "\n")
	// Position the cursor at the end of the filter input.
	row := 4 + len(p.spec.Context)
	col := 3 + displayWidth(filterText)
	fmt.Fprintf(&b, "\x1b[%d;%dH", row, col)
	fmt.Fprint(p.out, b.String())
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// displayWidth approximates terminal cell width for simple UI layout. CJK and
// emoji count as two cells; ANSI must already be stripped by the caller.
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeCellWidth(r)
	}
	return w
}

func (a *App) pickerSpecFor(cmd string) (pickerSpec, bool) {
	switch cmd {
	case "model":
		return a.modelPickerSpec(), true
	case "provider", "providers":
		return a.providerPickerSpec(), true
	case "profile":
		return a.profilePickerSpec(), true
	case "prompt":
		return a.promptPickerSpec(), true
	case "permissions", "permission":
		return a.permissionPickerSpec(), true
	case "mode":
		return a.modePickerSpec(), true
	case "proxy":
		return a.proxyPickerSpec(), true
	case "remote", "web":
		return a.remotePickerSpec(), true
	case "open":
		return a.openPickerSpec(), true
	case "copy":
		return a.copyPickerSpec(), true
	}
	return pickerSpec{}, false
}

// orderedCatalogProviders puts the most commonly chosen providers at the top
// of onboarding and unified /model lists while preserving every catalog entry.
func orderedCatalogProviders() []providerpkg.Spec {
	priority := []string{"deepseek", "anthropic", "openai", "ollama", "moonshot", "dashscope", "zhipu", "gemini", "openrouter"}
	all := providerpkg.All()
	byID := make(map[string]providerpkg.Spec, len(all))
	for _, s := range all {
		byID[s.ID] = s
	}
	seen := make(map[string]bool, len(all))
	out := make([]providerpkg.Spec, 0, len(all))
	for _, id := range priority {
		if s, ok := byID[id]; ok && !seen[id] {
			seen[id] = true
			out = append(out, s)
		}
	}
	for _, s := range all {
		if !seen[s.ID] {
			seen[s.ID] = true
			out = append(out, s)
		}
	}
	return out
}

func (a *App) modelPickerItems(includeBareCurrent bool) []pickerItem {
	activeProv := providerpkg.NormalizeID(a.activeProviderID())
	unconfigured := a.NeedsSetup()
	items := make([]pickerItem, 0, 36)
	seen := map[string]bool{}

	add := func(val, label, detail, exec string, active bool) {
		key := strings.ToLower(strings.TrimSpace(val))
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		items = append(items, pickerItem{
			Value:   val,
			Label:   label,
			Detail:  detail,
			Execute: exec,
			Active:  active,
		})
	}

	// 1. Current active provider's models (for fast 1-keystroke model switching
	// without re-specifying provider, preserving custom BaseURLs).
	if includeBareCurrent && !unconfigured {
		cat := providerpkg.Classify(activeProv, a.effective.BaseURL, a.effective.Model)
		if spec, ok := providerpkg.Lookup(activeProv); ok {
			for _, model := range spec.Models {
				win := providerpkg.FormatWindowShort(providerpkg.ContextWindowFor(activeProv, a.effective.BaseURL, model))
				add(
					model,
					model,
					fmt.Sprintf("%s · %s · %s · prompt %s", activeProv, win, cat, providerpkg.PromptStyleForCategory(cat)),
					"/model "+model,
					strings.EqualFold(model, a.effective.Model),
				)
			}
		}
		curWin := providerpkg.FormatWindowShort(providerpkg.ContextWindowFor(activeProv, a.effective.BaseURL, a.effective.Model))
		add(
			a.effective.Model,
			a.effective.Model,
			fmt.Sprintf("%s · %s · current effective model", activeProv, curWin),
			"/model "+a.effective.Model,
			true,
		)
	}

	// 2. Saved profiles (including all custom gateways/endpoints, so multiple
	// custom gateways coexist and switch in one keystroke).
	if a.settings != nil && len(a.settings.Profiles) > 0 {
		for _, name := range a.settings.ProfileNames() {
			p := a.settings.Profiles[name]
			isCustom := strings.EqualFold(p.ProviderID, "custom") || strings.HasPrefix(name, "custom") || strings.HasPrefix(name, "local-")
			if len(a.settings.Profiles) == 1 && !isCustom {
				continue
			}
			prov := p.ProviderID
			if prov == "" {
				prov = p.Provider
			}
			badge := "saved profile"
			if isCustom {
				badge = "custom gateway"
			}
			add(
				"profile:"+name,
				"profile: "+name+" ("+p.Model+")",
				fmt.Sprintf("[%s] %s @ %s", badge, prov, p.BaseURL),
				"/model use "+name,
				name == a.settings.ActiveProfile && !unconfigured,
			)
		}
	}

	addCustomGatewayRow := func() {
		add(
			"custom",
			"+ Add custom model / API gateway…",
			"[custom] OpenAI or Anthropic compatible URL · auto-fetches /models · supports multiple gateways",
			"/model custom",
			false,
		)
	}
	addProxyRow := func() {
		proxyDetail := "[proxy] direct egress · pin SOCKS5/HTTP proxy for Model API & tools (fail-closed)"
		if a.egressGateway != nil {
			if st := a.egressGateway.UpstreamStatus(); st.Locked {
				proxyDetail = "[proxy] 🔒 LOCKED (" + st.URL + " — " + st.LockReason + ") · reconnect or clear"
			} else if st.Enabled {
				scopeTag := "tools only"
				if st.IncludeLLM {
					scopeTag = "Model API + tools"
				}
				proxyDetail = fmt.Sprintf("[proxy] 🛡 pinned -> %s (%s, fail-closed)", st.URL, scopeTag)
			}
		}
		add(
			"proxy",
			"⇄ Configure proxy (Model API & fail-closed tool egress)…",
			proxyDetail,
			"/proxy",
			false,
		)
	}
	if !unconfigured {
		// 2b. Dedicated action rows right after current models & saved profiles so
		// adding another custom gateway or configuring proxy routing is always in view.
		addCustomGatewayRow()
		addProxyRow()
	}

	// 3. Cross-provider catalog models (<provider>/<model>). Selecting an
	// unconfigured provider automatically prompts for its API key and saves it.
	for _, spec := range orderedCatalogProviders() {
		if includeBareCurrent && !unconfigured && spec.ID == activeProv {
			continue
		}
		_, ready := a.providerCredentialStatus(spec.ID)
		credHint := ""
		switch {
		case spec.KeyOptional:
			credHint = "no key needed"
		case ready:
			credHint = "✓ key ready"
		case spec.KeyEnv != "":
			credHint = "key " + spec.KeyEnv
		default:
			credHint = "prompts for key"
		}
		promptStyle := providerpkg.PromptStyleForCategory(spec.Category)
		for i, model := range spec.Models {
			val := spec.ID + "/" + model
			win := providerpkg.FormatWindowShort(providerpkg.ContextWindowFor(spec.ID, spec.BaseURL, model))
			badge := fmt.Sprintf("[%s] %s · %s · %s · %s", spec.Category, spec.Name, win, credHint, promptStyle)
			isRecommendedFirst := unconfigured && spec.ID == "deepseek" && i == 0
			if isRecommendedFirst {
				badge = "★ recommended · " + badge
			}
			isActive := !unconfigured && spec.ID == activeProv && strings.EqualFold(model, a.effective.Model)
			add(val, val, badge, "/model "+val, isActive)
			if isRecommendedFirst {
				// Keep ★ recommended at row 1 (default Enter selection on first run)
				// and place + Add custom gateway… and ⇄ Configure proxy… right below it.
				addCustomGatewayRow()
				addProxyRow()
			}
		}
	}
	addCustomGatewayRow()
	addProxyRow()

	return items
}

func (a *App) modelPickerSpec() pickerSpec {
	providerID := a.activeProviderID()
	category := providerpkg.Classify(providerID, a.effective.BaseURL, a.effective.Model)
	profile, _, endpoint, style := a.activeDisplay()
	profileText := profile
	if strings.TrimSpace(profileText) == "" {
		profileText = "no profile"
	}
	subtitle := fmt.Sprintf("Active    %s / %s · %s · %s", providerID, a.effective.Model, category, style)
	if a.NeedsSetup() {
		subtitle = "Status    not connected — pick any model below to configure API key & start"
	}
	ctxLine := fmt.Sprintf("Context   %s tokens (%s)", contextbudget.FormatTokens(a.effective.ContextWindow), a.effective.ContextWindowSource)
	proxyLine := "Proxy     direct (select '⇄ Configure proxy…' below or /proxy for SOCKS5/HTTP)"
	if a.egressGateway != nil {
		if st := a.egressGateway.UpstreamStatus(); st.Locked {
			proxyLine = "Proxy     🔒 LOCKED (" + st.URL + " — " + st.LockReason + ")"
		} else if st.Enabled {
			proxyLine = fmt.Sprintf("Proxy     🛡 pinned -> %s (include_llm=%v, fail-closed)", st.URL, st.IncludeLLM)
		}
	}
	return pickerSpec{
		Title:    "Model picker",
		Subtitle: subtitle,
		Context: []string{
			"Endpoint  " + endpoint + "  ·  Profile " + profileText + "  ·  " + ctxLine,
			proxyLine,
			"Scope     model, provider, API key & saved profiles (type provider or model to filter)",
		},
		Items:       a.modelPickerItems(true),
		EmptyText:   "No catalog models matched; press Enter to use your typed model ID.",
		AllowCustom: true,
		CustomLabel: func(filter string) string { return "Use custom model \"" + filter + "\"" },
		CustomExec:  func(filter string) string { return "/model " + filter },
	}
}

func (a *App) onboardingPickerSpec() pickerSpec {
	cfgFile := storage.Current().CLIConfigFile
	proxyHint := "Proxy: direct (pick '⇄ Configure proxy…' first if your Model API needs SOCKS5/HTTP)"
	if a.egressGateway != nil {
		if st := a.egressGateway.UpstreamStatus(); st.Enabled {
			proxyHint = fmt.Sprintf("Proxy: 🛡 pinned -> %s (include_llm=%v)", st.URL, st.IncludeLLM)
		}
	}
	return pickerSpec{
		Title:    "Welcome to PwnTerm — Connect a Model",
		Subtitle: "Pick a model to get started · Enter to connect · Esc to skip for now",
		Context: []string{
			"Credentials save locally to " + cfgFile + " (mode 0600)",
			proxyHint,
		},
		Items:       a.modelPickerItems(false),
		EmptyText:   "No providers matched; type 'custom' for a custom OpenAI/Anthropic endpoint.",
		AllowCustom: false,
	}
}

func (a *App) providerPickerSpec() pickerSpec {
	active := strings.ToLower(strings.TrimSpace(a.activeProviderID()))
	items := make([]pickerItem, 0, 26)
	for _, spec := range providerpkg.All() {
		detail := fmt.Sprintf("[%s] %s · default %s", spec.Category, spec.Name, spec.DefaultModel)
		if spec.KeyEnv != "" {
			detail += " · key " + spec.KeyEnv
		} else if spec.KeyOptional {
			detail += " · no key needed"
		}
		items = append(items, pickerItem{
			Value:   spec.ID,
			Label:   spec.ID,
			Detail:  detail,
			Execute: "/provider " + spec.ID,
			Active:  spec.ID == active,
		})
	}
	items = append(items, pickerItem{
		Value:   "custom",
		Label:   "custom",
		Detail:  "[custom] OpenAI/Anthropic-compatible endpoint · asks base URL, model, key",
		Execute: "/provider custom",
		Active:  active == "custom",
	})
	profile, _, endpoint, style := a.activeDisplay()
	profileText := profile
	if strings.TrimSpace(profileText) == "" {
		profileText = "no profile"
	}
	return pickerSpec{
		Title:    "Provider setup",
		Subtitle: fmt.Sprintf("Active  %s · profile %s · %s", active, profileText, style),
		Context: []string{
			"Endpoint  " + endpoint,
			"Scope     provider, API key, endpoint and profile — switch models later with /model",
		},
		Items:     items,
		EmptyText: "No providers match that filter.",
	}
}

func (a *App) profilePickerSpec() pickerSpec {
	names := a.settings.ProfileNames()
	sort.Strings(names)
	items := make([]pickerItem, 0, len(names))
	for _, name := range names {
		p := a.settings.Profiles[name]
		detail := fmt.Sprintf("%s / %s @ %s", p.ProviderID, p.Model, p.BaseURL)
		if p.ProviderID == "" {
			detail = fmt.Sprintf("%s / %s @ %s", p.Provider, p.Model, p.BaseURL)
		}
		items = append(items, pickerItem{
			Value:   name,
			Label:   name,
			Detail:  detail,
			Execute: "/profile " + name,
			Active:  name == a.settings.ActiveProfile,
		})
	}
	active := a.settings.ActiveProfile
	if active == "" {
		active = "none"
	}
	return pickerSpec{
		Title:     "Profile picker",
		Subtitle:  fmt.Sprintf("Active profile  %s", active),
		Context:   []string{"Saved provider profiles — create or edit credentials with /provider"},
		Items:     items,
		EmptyText: "No saved profiles. Run /provider to create one.",
	}
}

func (a *App) promptPickerSpec() pickerSpec {
	active := strings.ToLower(strings.TrimSpace(string(a.style)))
	options := []pickerItem{
		{Value: "auto", Label: "auto", Detail: "auto-select by provider category", Execute: "/prompt auto"},
		{Value: "aggressive", Label: "aggressive", Detail: "local / unrestricted models: direct offensive posture", Execute: "/prompt aggressive"},
		{Value: "relaxed", Label: "relaxed", Detail: "China/regional models: direct posture with light guardrails", Execute: "/prompt relaxed"},
		{Value: "guarded", Label: "guarded", Detail: "GPT/Claude/global hosted models: authorization + protective measures", Execute: "/prompt guarded"},
	}
	for i := range options {
		options[i].Active = options[i].Value == active
	}
	return pickerSpec{
		Title:     "Prompt template",
		Subtitle:  fmt.Sprintf("Current  %s · %s", a.style, a.styleWhy),
		Context:   []string{"Pick the operating posture used for new turns"},
		Items:     options,
		EmptyText: "No prompt templates match that filter.",
	}
}

func (a *App) permissionPickerSpec() pickerSpec {
	active := ""
	if a.permissionManager != nil {
		active = string(a.permissionManager.GetMode())
	}
	options := []pickerItem{
		{Value: "default", Label: "default", Detail: "prompt for risky tools (recommended)", Execute: "/permissions default"},
		{Value: "acceptEdits", Label: "acceptEdits", Detail: "auto-accept file edits", Execute: "/permissions acceptEdits"},
		{Value: "bypassPermissions", Label: "bypassPermissions", Detail: "auto-approve tool execution", Execute: "/permissions bypassPermissions"},
		{Value: "plan", Label: "plan", Detail: "read-only planning mode", Execute: "/permissions plan"},
	}
	for i := range options {
		options[i].Active = strings.EqualFold(options[i].Value, active)
	}
	return pickerSpec{
		Title:     "Permission mode",
		Subtitle:  "Current  " + active,
		Context:   []string{"Controls approval prompts for risky tools"},
		Items:     options,
		EmptyText: "No permission modes match that filter.",
	}
}

func (a *App) modePickerSpec() pickerSpec {
	active := a.settings.Workflow
	options := []pickerItem{
		{Value: "attack", Label: "attack", Detail: "full offensive workflow", Execute: "/mode attack"},
		{Value: "recon", Label: "recon", Detail: "reconnaissance-first posture", Execute: "/mode recon"},
		{Value: "audit", Label: "audit", Detail: "configuration / compliance review posture", Execute: "/mode audit"},
		{Value: "analysis", Label: "analysis", Detail: "evidence analysis and correlation posture", Execute: "/mode analysis"},
		{Value: "report", Label: "report", Detail: "report-writing posture", Execute: "/mode report"},
	}
	for i := range options {
		options[i].Active = options[i].Value == active
	}
	return pickerSpec{
		Title:     "Workflow mode",
		Subtitle:  "Current  " + active,
		Context:   []string{"Select the operating posture for this engagement"},
		Items:     options,
		EmptyText: "No workflow modes match that filter.",
	}
}

// pickableSlashCommand reports whether a bare slash command should open a
// full-screen picker page in the interactive TUI. Commands with arguments
// (for example "/model gpt-4o") still execute directly.
func pickableSlashCommand(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "/") {
		return "", false
	}
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) != 1 {
		return "", false
	}
	cmd := strings.TrimPrefix(fields[0], "/")
	switch cmd {
	case "model", "provider", "providers", "profile", "prompt", "permissions", "permission", "mode", "proxy", "remote", "web", "open", "copy":
		return cmd, true
	}
	return "", false
}
