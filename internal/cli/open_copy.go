package cli

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type recordedLink struct {
	URL   string
	Label string
}

// recordArtifactsFromAssistant stores recent code blocks, full assistant reply,
// and discovered URLs so Ctrl+Y (/copy) and Ctrl+O (/open) work with zero setup.
func (a *App) recordArtifactsFromAssistant(text string) {
	if a == nil || strings.TrimSpace(text) == "" {
		return
	}
	blocks, links := extractMarkdownSnippetsAndLinks(text)
	a.artifactMu.Lock()
	defer a.artifactMu.Unlock()
	a.lastAssistantText = strings.TrimSpace(text)
	for _, b := range blocks {
		a.recentCodeBlocks = append(a.recentCodeBlocks, b)
		if len(a.recentCodeBlocks) > 20 {
			a.recentCodeBlocks = a.recentCodeBlocks[len(a.recentCodeBlocks)-20:]
		}
	}
	for _, l := range links {
		a.addLinkLocked(l.URL, l.Label)
	}
}

// recordLink registers a URL or local report path for quick opening via Ctrl+O / /open.
func (a *App) recordLink(targetURL, label string) {
	if a == nil || strings.TrimSpace(targetURL) == "" {
		return
	}
	a.artifactMu.Lock()
	defer a.artifactMu.Unlock()
	a.addLinkLocked(targetURL, label)
}

func (a *App) addLinkLocked(targetURL, label string) {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return
	}
	// Move to end (most recent) if already present.
	filtered := make([]recordedLink, 0, len(a.recentLinks)+1)
	for _, existing := range a.recentLinks {
		if existing.URL != targetURL {
			filtered = append(filtered, existing)
		} else if label == "" {
			label = existing.Label
		}
	}
	filtered = append(filtered, recordedLink{URL: targetURL, Label: label})
	if len(filtered) > 25 {
		filtered = filtered[len(filtered)-25:]
	}
	a.recentLinks = filtered
}

func (a *App) recentLinksSnapshot() []recordedLink {
	if a == nil {
		return nil
	}
	a.artifactMu.Lock()
	defer a.artifactMu.Unlock()
	out := make([]recordedLink, len(a.recentLinks))
	// Newest first for picker display
	for i := range a.recentLinks {
		out[i] = a.recentLinks[len(a.recentLinks)-1-i]
	}
	return out
}

// openTargetInSystem launches a URL or file path using the OS desktop handler.
// It waits up to 2s so immediate launch errors (and macOS `open` exits) are
// reaped and surfaced cleanly without blocking on long-lived Linux xdg-open wrappers.
func openTargetInSystem(target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("empty target")
	}
	if os.Getenv("PWNTERM_NO_BROWSER") != "" {
		return nil
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		if err != nil {
			detail := strings.TrimSpace(stderr.String())
			if detail != "" {
				return fmt.Errorf("%w (%s)", err, detail)
			}
			return err
		}
		return nil
	case <-time.After(2 * time.Second):
		return nil
	}
}

// copyToClipboard writes text to the terminal host clipboard via OSC 52 (works
// even over remote SSH in Ghostty/iTerm2/Kitty/WezTerm/tmux) AND attempts native
// local clipboard utilities (pbcopy / wl-copy / xclip / clip) as a dual guarantee.
func copyToClipboard(oscOut io.Writer, text string) error {
	if text == "" {
		return fmt.Errorf("nothing to copy")
	}
	if oscOut != nil {
		b64 := base64.StdEncoding.EncodeToString([]byte(text))
		_, _ = fmt.Fprintf(oscOut, "\x1b]52;c;%s\x07", b64)
	}
	if os.Getenv("PWNTERM_NO_NATIVE_CLIPBOARD") != "" {
		return nil
	}
	var candidates [][]string
	switch runtime.GOOS {
	case "darwin":
		candidates = [][]string{{"pbcopy"}}
	case "windows":
		candidates = [][]string{{"clip"}}
	default:
		candidates = [][]string{
			{"wl-copy"},
			{"xclip", "-selection", "clipboard"},
			{"xsel", "--clipboard", "--input"},
		}
	}
	for _, argv := range candidates {
		path, err := exec.LookPath(argv[0])
		if err != nil {
			continue
		}
		cmd := exec.Command(path, argv[1:]...)
		cmd.Stdin = strings.NewReader(text)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	if oscOut != nil {
		return nil
	}
	return fmt.Errorf("no clipboard utility available")
}

func (a *App) openPickerSpec() pickerSpec {
	links := a.recentLinksSnapshot()
	items := make([]pickerItem, 0, len(links))
	for i, l := range links {
		detail := "press Enter to open in browser"
		if l.Label != "" && l.Label != l.URL {
			detail = l.Label + " · " + detail
		}
		items = append(items, pickerItem{
			Value:   l.URL,
			Label:   fmt.Sprintf("[%d] %s", i+1, l.URL),
			Detail:  detail,
			Execute: "/open " + l.URL,
			Active:  i == 0,
		})
	}
	return pickerSpec{
		Title:     "Open URL or Report (Ctrl+O)",
		Subtitle:  "Select a discovered link or generated report to open in your default browser",
		Context:   []string{"Tip: You can also Cmd+Click (macOS) or Ctrl+Click any underlined link directly in the terminal"},
		Items:     items,
		EmptyText: "No URLs or reports recorded in this session yet.",
	}
}

func (a *App) copyPickerSpec() pickerSpec {
	a.artifactMu.Lock()
	codeCount := len(a.recentCodeBlocks)
	hasReply := a.lastAssistantText != ""
	var latestPreview string
	if codeCount > 0 {
		latestPreview = oneLine(a.recentCodeBlocks[codeCount-1])
	}
	a.artifactMu.Unlock()

	var items []pickerItem
	if codeCount > 0 {
		items = append(items, pickerItem{
			Value:   "code",
			Label:   "Copy latest code block / command",
			Detail:  truncateRunes(latestPreview, 64),
			Execute: "/copy code",
			Active:  true,
		})
	}
	if hasReply {
		items = append(items, pickerItem{
			Value:   "last",
			Label:   "Copy latest full assistant response",
			Detail:  "Markdown text of the most recent reply",
			Execute: "/copy last",
			Active:  codeCount == 0,
		})
	}
	items = append(items, pickerItem{
		Value:   "board",
		Label:   "Copy Live Situation Board snapshot",
		Detail:  "Current attack-graph & egress summary",
		Execute: "/copy board",
	})
	return pickerSpec{
		Title:     "Copy to Clipboard (Ctrl+Y)",
		Subtitle:  "Writes via OSC 52 (SSH-friendly) + system clipboard",
		Context:   []string{"Tip: Press Ctrl+Y anytime to copy the latest code block; Alt+M toggles optional drag-to-copy"},
		Items:     items,
		EmptyText: "Nothing available to copy yet.",
	}
}

func (a *App) openCommand(args []string) string {
	links := a.recentLinksSnapshot()
	if len(args) == 0 {
		if len(links) == 0 {
			return "no URLs or reports recorded yet in this session (tip: Cmd+Click / Ctrl+Click underlined URLs or pass `/open <url>`)"
		}
		if err := openTargetInSystem(links[0].URL); err != nil {
			return "open failed: " + err.Error()
		}
		return "↗ opened " + links[0].URL
	}
	arg := strings.TrimSpace(args[0])
	if arg == "list" {
		if len(links) == 0 {
			return "no URLs or reports recorded yet"
		}
		var b strings.Builder
		b.WriteString("Recent URLs & reports (use `/open <n>` or press Ctrl+O):\n")
		for i, l := range links {
			if l.Label != "" && l.Label != l.URL {
				fmt.Fprintf(&b, "  %d. %s  (%s)\n", i+1, l.URL, l.Label)
			} else {
				fmt.Fprintf(&b, "  %d. %s\n", i+1, l.URL)
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}
	if idx, err := strconv.Atoi(arg); err == nil {
		if idx < 1 || idx > len(links) {
			return fmt.Sprintf("link #%d out of range (1..%d)", idx, len(links))
		}
		if err := openTargetInSystem(links[idx-1].URL); err != nil {
			return "open failed: " + err.Error()
		}
		return "↗ opened " + links[idx-1].URL
	}
	if err := openTargetInSystem(arg); err != nil {
		return "open failed: " + err.Error()
	}
	return "↗ opened " + arg
}

func (a *App) copyCommand(args []string, oscOut io.Writer) string {
	target := "auto"
	if len(args) > 0 {
		target = strings.ToLower(strings.TrimSpace(args[0]))
	}
	a.artifactMu.Lock()
	var latestCode string
	if len(a.recentCodeBlocks) > 0 {
		latestCode = a.recentCodeBlocks[len(a.recentCodeBlocks)-1]
	}
	lastReply := a.lastAssistantText
	a.artifactMu.Unlock()

	var payload, label string
	switch target {
	case "auto", "code":
		if latestCode != "" {
			payload, label = latestCode, "code block"
		} else if target == "auto" && lastReply != "" {
			payload, label = lastReply, "assistant response"
		} else {
			return "no code block available to copy yet"
		}
	case "last", "reply", "response":
		if lastReply == "" {
			return "no assistant response available to copy yet"
		}
		payload, label = lastReply, "assistant response"
	case "board":
		payload, label = a.boardText(), "situation board"
	default:
		return "usage: /copy [code | last | board] (or press Ctrl+Y)"
	}
	if err := copyToClipboard(oscOut, payload); err != nil {
		return "clipboard copy failed: " + err.Error()
	}
	return fmt.Sprintf("✓ Copied %s to clipboard (%d chars)", label, len([]rune(payload)))
}
