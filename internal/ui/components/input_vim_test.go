package components

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func runeKey(r rune) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
}

func TestVimNormalModeMotions(t *testing.T) {
	m := NewInput(">", "", 80)
	m.EnableVim()
	m.SetValue("hello world")
	m.CursorPos = 0

	if got := m.VimMode(); got != "NORMAL" {
		t.Fatalf("VimMode = %q, want NORMAL", got)
	}

	// 'l' moves right
	m.Update(runeKey('l'))
	if m.CursorPos != 1 {
		t.Fatalf("after l, CursorPos = %d, want 1", m.CursorPos)
	}

	// '$' jumps to last char
	m.Update(runeKey('$'))
	if m.CursorPos != len("hello world")-1 {
		t.Fatalf("after $, CursorPos = %d, want %d", m.CursorPos, len("hello world")-1)
	}

	// '0' jumps to start
	m.Update(runeKey('0'))
	if m.CursorPos != 0 {
		t.Fatalf("after 0, CursorPos = %d, want 0", m.CursorPos)
	}

	// 'w' jumps to next word
	m.Update(runeKey('w'))
	if m.CursorPos != 6 {
		t.Fatalf("after w, CursorPos = %d, want 6 (start of 'world')", m.CursorPos)
	}
}

func TestVimNormalModeDoesNotInsert(t *testing.T) {
	m := NewInput(">", "", 80)
	m.EnableVim()
	m.SetValue("abc")
	m.CursorPos = 0

	// Typing 'x' in NORMAL mode should delete the char under cursor, not insert.
	m.Update(runeKey('x'))
	if m.Value != "bc" {
		t.Fatalf("after x, Value = %q, want \"bc\"", m.Value)
	}
}

func TestVimInsertModeEditsAndEscape(t *testing.T) {
	m := NewInput(">", "", 80)
	m.EnableVim()
	m.SetValue("")
	m.CursorPos = 0

	// 'i' enters INSERT
	m.Update(runeKey('i'))
	if m.VimMode() != "INSERT" {
		t.Fatalf("after i, mode = %q, want INSERT", m.VimMode())
	}

	// Typing inserts text
	m.Update(runeKey('h'))
	m.Update(runeKey('i'))
	if m.Value != "hi" {
		t.Fatalf("after typing, Value = %q, want \"hi\"", m.Value)
	}

	// Esc returns to NORMAL
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.VimMode() != "NORMAL" {
		t.Fatalf("after Esc, mode = %q, want NORMAL", m.VimMode())
	}

	// In NORMAL mode, typing 'i' must not insert literal 'i'
	m.Update(runeKey('x')) // delete char under cursor
	if m.Value == "hix" {
		t.Fatalf("NORMAL-mode key was inserted as text: %q", m.Value)
	}
}

func TestVimDisabledByDefault(t *testing.T) {
	m := NewInput(">", "", 80)
	if m.VimMode() != "" {
		t.Fatalf("VimMode = %q, want empty when disabled", m.VimMode())
	}
	// Normal typing works without vim
	m.Update(runeKey('a'))
	if m.Value != "a" {
		t.Fatalf("default typing failed: %q", m.Value)
	}
}
