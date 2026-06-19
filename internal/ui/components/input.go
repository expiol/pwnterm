package components

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"autopentest-go/internal/vim"
)

// =============================================================================
// Input Component
// =============================================================================

// Styles
var (
	inputBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(lipgloss.Color("62")).
			Padding(0, 1)

	promptStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("86")).
			Bold(true)

	placeholderStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color("243"))

	cursorStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("86")).
			Bold(true)

	multilineHintStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color("241"))
)

// InputModel represents a text input field.
type InputModel struct {
	Value       string
	Placeholder string
	Prompt      string
	CursorPos   int
	Width       int
	Multiline   bool
	Focused     bool
	History     []string
	HistoryPos  int

	// Vim mode support. When VimEnabled is true, keystrokes in NORMAL mode are
	// routed through the vim state machine and translated into cursor/buffer
	// operations; INSERT mode behaves like the default editor.
	VimEnabled    bool
	vimState      *vim.VimState
	vimPersistent *vim.PersistentState
	vimTransition *vim.Transition
}

// NewInput creates a new input field.
func NewInput(prompt, placeholder string, width int) *InputModel {
	return &InputModel{
		Value:       "",
		Placeholder: placeholder,
		Prompt:      prompt,
		CursorPos:   0,
		Width:       width,
		Multiline:   false,
		Focused:     true,
		History:     []string{},
		HistoryPos:  -1,
	}
}

// EnableVim turns on vim keybindings, starting in NORMAL mode.
func (m *InputModel) EnableVim() {
	m.VimEnabled = true
	m.vimState = vim.NewVimState()
	m.vimState.Mode = "NORMAL"
	m.vimPersistent = vim.NewPersistentState()
	m.vimTransition = vim.NewTransition(m.vimState, m.vimPersistent)
}

// VimMode returns the current vim mode ("NORMAL"/"INSERT"), or "" when vim is
// disabled.
func (m *InputModel) VimMode() string {
	if !m.VimEnabled || m.vimState == nil {
		return ""
	}
	return m.vimState.Mode
}

// Update handles input updates.
func (m *InputModel) Update(msg tea.Msg) tea.Cmd {
	if !m.Focused {
		return nil
	}

	// In vim NORMAL mode, route keystrokes through the vim state machine.
	if m.VimEnabled && m.vimState != nil && m.vimState.Mode == "NORMAL" {
		if key, ok := vimKeyName(msg); ok {
			action, _ := m.vimTransition.HandleKey(key)
			m.applyVimAction(action)
			return nil
		}
	}

	switch msg := msg.(type) {
	case tea.KeyMsg:
		// In vim INSERT mode, Esc returns to NORMAL instead of editing text.
		if m.VimEnabled && m.vimState != nil && m.vimState.Mode == "INSERT" && msg.Type == tea.KeyEsc {
			_, _ = m.vimTransition.HandleKey("<Esc>")
			if m.CursorPos > 0 {
				m.CursorPos--
			}
			return nil
		}
		switch msg.Type {
		case tea.KeyBackspace:
			if m.CursorPos > 0 {
				m.Value = m.Value[:m.CursorPos-1] + m.Value[m.CursorPos:]
				m.CursorPos--
			}
		case tea.KeyDelete:
			if m.CursorPos < len(m.Value) {
				m.Value = m.Value[:m.CursorPos] + m.Value[m.CursorPos+1:]
			}
		case tea.KeyLeft:
			if m.CursorPos > 0 {
				m.CursorPos--
			}
		case tea.KeyRight:
			if m.CursorPos < len(m.Value) {
				m.CursorPos++
			}
		case tea.KeyHome:
			m.CursorPos = 0
		case tea.KeyEnd:
			m.CursorPos = len(m.Value)
		case tea.KeyUp:
			// Navigate history
			if len(m.History) > 0 && m.HistoryPos < len(m.History)-1 {
				m.HistoryPos++
				m.Value = m.History[len(m.History)-1-m.HistoryPos]
				m.CursorPos = len(m.Value)
			}
		case tea.KeyDown:
			// Navigate history
			if m.HistoryPos > 0 {
				m.HistoryPos--
				m.Value = m.History[len(m.History)-1-m.HistoryPos]
				m.CursorPos = len(m.Value)
			} else if m.HistoryPos == 0 {
				m.HistoryPos = -1
				m.Value = ""
				m.CursorPos = 0
			}
		case tea.KeyRunes:
			// Insert character at cursor position
			runes := msg.Runes
			m.Value = m.Value[:m.CursorPos] + string(runes) + m.Value[m.CursorPos:]
			m.CursorPos += len(runes)
			// Mirror typed text into the vim state for dot-repeat tracking.
			if m.VimEnabled && m.vimState != nil && m.vimState.Mode == "INSERT" {
				m.vimState.InsertedText += string(runes)
			}
		}
	}

	return nil
}

// vimKeyName maps a bubbletea key message to the vim key name used by the
// transition handler. It returns false for keys vim should ignore.
func vimKeyName(msg tea.Msg) (string, bool) {
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return "", false
	}
	switch keyMsg.Type {
	case tea.KeyRunes:
		return string(keyMsg.Runes), true
	case tea.KeyEsc:
		return "<Esc>", true
	default:
		return "", false
	}
}

// applyVimAction translates a vim action string into cursor/buffer operations
// against the single-line input value.
func (m *InputModel) applyVimAction(action string) {
	switch {
	case action == "" || strings.HasPrefix(action, "mode:insert") && action != "mode:insert:end":
		// mode:insert / :start — enter insert at current/start position.
		if action == "mode:insert:start" {
			m.CursorPos = 0
		}
	case action == "mode:insert:end":
		m.CursorPos = len(m.Value)
	case action == "mode:normal":
		if m.CursorPos > 0 {
			m.CursorPos--
		}
	case strings.HasPrefix(action, "motion:"):
		m.applyVimMotion(strings.TrimPrefix(action, "motion:"))
	case action == "delete:char":
		if m.CursorPos < len(m.Value) {
			m.Value = m.Value[:m.CursorPos] + m.Value[m.CursorPos+1:]
			if m.CursorPos >= len(m.Value) && m.CursorPos > 0 {
				m.CursorPos--
			}
		}
	case action == "paste:after", action == "paste:before":
		text := m.vimPersistent.Register
		if text == "" {
			return
		}
		at := m.CursorPos
		if action == "paste:after" && at < len(m.Value) {
			at++
		}
		if at > len(m.Value) {
			at = len(m.Value)
		}
		m.Value = m.Value[:at] + text + m.Value[at:]
		m.CursorPos = at + len(text) - 1
	}
}

// applyVimMotion moves the cursor for the given motion key within one line.
func (m *InputModel) applyVimMotion(key string) {
	switch key {
	case "h":
		if m.CursorPos > 0 {
			m.CursorPos--
		}
	case "l":
		if m.CursorPos < len(m.Value)-1 {
			m.CursorPos++
		}
	case "0", "^":
		m.CursorPos = 0
	case "$":
		if len(m.Value) > 0 {
			m.CursorPos = len(m.Value) - 1
		}
	case "w", "W":
		m.CursorPos = nextWordStart(m.Value, m.CursorPos)
	case "b", "B":
		m.CursorPos = prevWordStart(m.Value, m.CursorPos)
	case "e", "E":
		m.CursorPos = nextWordEnd(m.Value, m.CursorPos)
	case "gg", "G":
		// Single-line input: jump to start/end of the line.
		if key == "G" {
			m.CursorPos = max(0, len(m.Value)-1)
		} else {
			m.CursorPos = 0
		}
	}
}

func nextWordStart(s string, pos int) int {
	n := len(s)
	i := pos
	for i < n && s[i] != ' ' {
		i++
	}
	for i < n && s[i] == ' ' {
		i++
	}
	if i >= n {
		return max(0, n-1)
	}
	return i
}

func prevWordStart(s string, pos int) int {
	i := pos - 1
	for i > 0 && s[i] == ' ' {
		i--
	}
	for i > 0 && s[i-1] != ' ' {
		i--
	}
	if i < 0 {
		return 0
	}
	return i
}

func nextWordEnd(s string, pos int) int {
	n := len(s)
	i := pos + 1
	for i < n && s[i] == ' ' {
		i++
	}
	for i < n-1 && s[i+1] != ' ' {
		i++
	}
	if i >= n {
		return max(0, n-1)
	}
	return i
}

// View renders the input field.
func (m *InputModel) View() string {
	var b strings.Builder

	// Render prompt
	b.WriteString(promptStyle.Render(m.Prompt) + " ")

	// Render value with cursor
	if m.Value == "" {
		// Show placeholder
		b.WriteString(placeholderStyle.Render(m.Placeholder))
	} else {
		// Show value with cursor
		before := m.Value[:m.CursorPos]
		atCursor := " "
		after := ""
		if m.CursorPos < len(m.Value) {
			atCursor = string(m.Value[m.CursorPos])
			after = m.Value[m.CursorPos+1:]
		}

		b.WriteString(before + cursorStyle.Render(atCursor) + after)
	}

	// Multiline hint
	if m.Multiline {
		b.WriteString("\n" + multilineHintStyle.Render("Shift+Enter for new line"))
	}

	return inputBoxStyle.Render(b.String())
}

// SetValue sets the input value.
func (m *InputModel) SetValue(value string) {
	m.Value = value
	m.CursorPos = len(value)
}

// Clear clears the input.
func (m *InputModel) Clear() {
	// Save to history if not empty
	if m.Value != "" {
		m.History = append(m.History, m.Value)
	}
	m.Value = ""
	m.CursorPos = 0
	m.HistoryPos = -1
}

// Focus focuses the input.
func (m *InputModel) Focus() {
	m.Focused = true
}

// Blur unfocuses the input.
func (m *InputModel) Blur() {
	m.Focused = false
}

// =============================================================================
// Multiline Input Component
// =============================================================================

// MultilineInputModel represents a multiline text input.
type MultilineInputModel struct {
	*InputModel
	Lines []string
}

// NewMultilineInput creates a new multiline input.
func NewMultilineInput(prompt, placeholder string, width int) *MultilineInputModel {
	return &MultilineInputModel{
		InputModel: NewInput(prompt, placeholder, width),
		Lines:      []string{""},
	}
}

// View renders the multiline input.
func (m *MultilineInputModel) View() string {
	var b strings.Builder

	// Render prompt
	b.WriteString(promptStyle.Render(m.Prompt) + "\n")

	// Render each line
	for i, line := range m.Lines {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("  " + line)
	}

	// Show cursor on last line if empty
	if len(m.Lines) == 1 && m.Lines[0] == "" {
		b.WriteString(placeholderStyle.Render(m.Placeholder))
	}

	return inputBoxStyle.Render(b.String())
}
