package vim

import "testing"

// newTransition builds a Transition with fresh state/persistent state in NORMAL
// mode, which is the interesting mode for command sequences.
func newNormalTransition() (*Transition, *VimState, *PersistentState) {
	state := NewVimState()
	state.Mode = "NORMAL"
	state.Command = NewCommandState()
	persistent := NewPersistentState()
	return NewTransition(state, persistent), state, persistent
}

func TestInsertModeEscapeReturnsToNormalAndRecordsChange(t *testing.T) {
	state := NewVimState() // starts in INSERT
	persistent := NewPersistentState()
	tr := NewTransition(state, persistent)

	if _, err := tr.HandleKey("h"); err != nil {
		t.Fatalf("insert key err: %v", err)
	}
	if _, err := tr.HandleKey("i"); err != nil {
		t.Fatalf("insert key err: %v", err)
	}
	if state.InsertedText != "hi" {
		t.Fatalf("InsertedText = %q, want hi", state.InsertedText)
	}
	action, err := tr.HandleKey("<Esc>")
	if err != nil {
		t.Fatalf("esc err: %v", err)
	}
	if action != "mode:normal" {
		t.Fatalf("esc action = %q, want mode:normal", action)
	}
	if state.Mode != "NORMAL" {
		t.Fatalf("mode = %q, want NORMAL", state.Mode)
	}
	if persistent.LastChange == nil || persistent.LastChange.Text != "hi" {
		t.Fatalf("LastChange = %+v, want recorded insert 'hi'", persistent.LastChange)
	}
}

func TestNormalModeEnterInsert(t *testing.T) {
	tr, state, _ := newNormalTransition()
	action, _ := tr.HandleKey("i")
	if action != "mode:insert" || state.Mode != "INSERT" {
		t.Fatalf("i -> action=%q mode=%q, want mode:insert/INSERT", action, state.Mode)
	}
}

func TestNormalModeLinewiseDeleteDD(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	if action, _ := tr.HandleKey("d"); action != "" {
		t.Fatalf("first d action = %q, want empty (pending operator)", action)
	}
	action, _ := tr.HandleKey("d")
	if action != "delete:line" {
		t.Fatalf("dd action = %q, want delete:line", action)
	}
	if persistent.LastChange == nil || persistent.LastChange.Motion != "line" || persistent.LastChange.Op != OperatorDelete {
		t.Fatalf("LastChange = %+v, want linewise delete", persistent.LastChange)
	}
}

func TestNormalModeOperatorWithCount(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	// "2dw" => delete word with count 2
	tr.HandleKey("2")
	tr.HandleKey("d")
	action, _ := tr.HandleKey("w")
	if action != "delete:w" {
		t.Fatalf("2dw action = %q, want delete:w", action)
	}
	if persistent.LastChange == nil || persistent.LastChange.Count != 2 {
		t.Fatalf("LastChange count = %+v, want 2", persistent.LastChange)
	}
}

func TestNormalModeFindRecordsLastFind(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	tr.HandleKey("f")
	action, _ := tr.HandleKey("x")
	if action != "find:f:x" {
		t.Fatalf("fx action = %q, want find:f:x", action)
	}
	if persistent.LastFind == nil || persistent.LastFind.Char != "x" || persistent.LastFind.Type != FindTypeF {
		t.Fatalf("LastFind = %+v, want f/x", persistent.LastFind)
	}
}

func TestNormalModeGotoFirstLine(t *testing.T) {
	tr, _, _ := newNormalTransition()
	tr.HandleKey("g")
	action, _ := tr.HandleKey("g")
	if action != "goto:first_line" {
		t.Fatalf("gg action = %q, want goto:first_line", action)
	}
}

func TestNormalModeTextObjectDelete(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	// "diw" => delete inner word
	tr.HandleKey("d")
	tr.HandleKey("i")
	action, _ := tr.HandleKey("w")
	if action != "delete:textobj:w" {
		t.Fatalf("diw action = %q, want delete:textobj:w", action)
	}
	if persistent.LastChange == nil || persistent.LastChange.Scope != TextObjScopeInner {
		t.Fatalf("LastChange scope = %+v, want inner", persistent.LastChange)
	}
}

func TestNormalModeIndent(t *testing.T) {
	tr, _, _ := newNormalTransition()
	tr.HandleKey(">")
	action, _ := tr.HandleKey(">")
	if action != "indent:>" {
		t.Fatalf(">> action = %q, want indent:>", action)
	}
}

func TestNormalModeDotRepeatRequiresPriorChange(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	if action, _ := tr.HandleKey("."); action != "" {
		t.Fatalf("dot with no change = %q, want empty", action)
	}
	persistent.LastChange = &RecordedChange{Type: "x", Count: 1}
	if action, _ := tr.HandleKey("."); action != "repeat" {
		t.Fatalf("dot with change = %q, want repeat", action)
	}
}

func TestHelperClassifiers(t *testing.T) {
	if !IsOperatorKey("d") || IsOperatorKey("z") {
		t.Error("IsOperatorKey classification wrong")
	}
	if GetOperator("y") != OperatorYank {
		t.Error("GetOperator(y) wrong")
	}
	if !IsSimpleMotion("w") || IsSimpleMotion("z") {
		t.Error("IsSimpleMotion classification wrong")
	}
	if !IsFindKey("t") || IsFindKey("x") {
		t.Error("IsFindKey classification wrong")
	}
	if GetTextObjScope("a") != TextObjScopeAround {
		t.Error("GetTextObjScope(a) wrong")
	}
	if !IsTextObjType("(") || IsTextObjType("z") {
		t.Error("IsTextObjType classification wrong")
	}
}

func TestNormalModeReplace(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	tr.HandleKey("r")
	action, _ := tr.HandleKey("z")
	if action != "replace:z" {
		t.Fatalf("rz action = %q, want replace:z", action)
	}
	if persistent.LastChange == nil || persistent.LastChange.Char != "z" {
		t.Fatalf("LastChange = %+v, want replace z", persistent.LastChange)
	}
}

func TestNormalModeOperatorFind(t *testing.T) {
	tr, _, persistent := newNormalTransition()
	// "dfx" => delete to found char x
	tr.HandleKey("d")
	tr.HandleKey("f")
	action, _ := tr.HandleKey("x")
	if action != "delete:find:f:x" {
		t.Fatalf("dfx action = %q, want delete:find:f:x", action)
	}
	if persistent.LastChange == nil || persistent.LastChange.Char != "x" {
		t.Fatalf("LastChange = %+v, want operatorFind x", persistent.LastChange)
	}
}

func TestNormalModeSingleKeyActions(t *testing.T) {
	cases := map[string]string{
		"x": "delete:char",
		"~": "toggle:case",
		"J": "join:lines",
		"p": "paste:after",
		"P": "paste:before",
		"u": "undo",
	}
	for key, want := range cases {
		tr, _, _ := newNormalTransition()
		if action, _ := tr.HandleKey(key); action != want {
			t.Errorf("HandleKey(%q) = %q, want %q", key, action, want)
		}
	}
}

func TestNormalModeCountThenMotion(t *testing.T) {
	tr, _, _ := newNormalTransition()
	tr.HandleKey("3")
	action, _ := tr.HandleKey("j")
	if action != "motion:j" {
		t.Fatalf("3j action = %q, want motion:j", action)
	}
}

func TestParseCountAndOverflowGuard(t *testing.T) {
	tr, cmdState, _ := newNormalTransition()
	// Feed a huge count then a motion; the count is clamped at MaxVimCount.
	for _, d := range []string{"9", "9", "9", "9"} {
		tr.HandleKey(d)
	}
	_ = cmdState
	// 5th digit triggers overflow reset to idle in count state.
	tr.HandleKey("9")
	// A motion now should not panic and returns to a stable state.
	if _, err := tr.HandleKey("w"); err != nil {
		t.Fatalf("motion after overflow err: %v", err)
	}
}
