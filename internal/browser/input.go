package browser

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
)

// ClickAt dispatches a left mouse click at CSS-pixel coordinates in the
// viewport. It is used by the operator takeover layer; automation normally
// uses ClickSelector. Coordinates are validated but not clipped: the page may
// deliberately ignore out-of-viewport clicks.
func (s *Session) ClickAt(x, y float64) error {
	if math.IsNaN(x) || math.IsNaN(y) || math.IsInf(x, 0) || math.IsInf(y, 0) || x < 0 || y < 0 {
		return fmt.Errorf("invalid click coordinates (%v,%v)", x, y)
	}
	return s.do(
		chromedp.ActionFunc(func(ctx context.Context) error {
			return cdp.Execute(ctx, "Input.dispatchMouseEvent", map[string]any{
				"type": "mouseMoved", "x": x, "y": y, "button": "none", "buttons": 0,
			}, nil)
		}),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return cdp.Execute(ctx, "Input.dispatchMouseEvent", map[string]any{
				"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1,
			}, nil)
		}),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return cdp.Execute(ctx, "Input.dispatchMouseEvent", map[string]any{
				"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1,
			}, nil)
		}),
	)
}

// TypeText inserts literal text into the currently focused element (for example
// after ClickAt or ClickSelector focused an input). Line endings send Return.
func (s *Session) TypeText(text string) error {
	if text == "" {
		return nil
	}
	return s.do(chromedp.ActionFunc(func(ctx context.Context) error {
		return cdp.Execute(ctx, "Input.insertText", map[string]any{"text": text}, nil)
	}))
}

type specialKey struct {
	key  string
	code string
	vk   int
	text string
}

var specialKeys = map[string]specialKey{
	"Enter":      {"Enter", "Enter", 13, "\r"},
	"Tab":        {"Tab", "Tab", 9, ""},
	"Escape":     {"Escape", "Escape", 27, ""},
	"Backspace":  {"Backspace", "Backspace", 8, ""},
	"Delete":     {"Delete", "Delete", 46, ""},
	"ArrowUp":    {"ArrowUp", "ArrowUp", 38, ""},
	"ArrowDown":  {"ArrowDown", "ArrowDown", 40, ""},
	"ArrowLeft":  {"ArrowLeft", "ArrowLeft", 37, ""},
	"ArrowRight": {"ArrowRight", "ArrowRight", 39, ""},
}

// specialKeyAliases maps common case-insensitive model spellings to the
// canonical special key names.
var specialKeyAliases = map[string]string{
	"enter": "Enter", "return": "Enter", "tab": "Tab", "esc": "Escape", "escape": "Escape",
	"backspace": "Backspace", "delete": "Delete", "up": "ArrowUp", "down": "ArrowDown",
	"left": "ArrowLeft", "right": "ArrowRight",
}

// CanonicalSpecialKey returns the canonical key name for a supported special key
// (accepting the same case-insensitive aliases as PressKey) and whether the key
// is supported. It lets operator input validate a key before dispatching it to
// a remote drone.
func CanonicalSpecialKey(key string) (string, bool) {
	key = strings.TrimSpace(key)
	if _, ok := specialKeys[key]; ok {
		return key, true
	}
	if canonical, found := specialKeyAliases[strings.ToLower(key)]; found {
		if _, ok := specialKeys[canonical]; ok {
			return canonical, true
		}
	}
	return "", false
}

// PressKey dispatches a special key (Enter, Tab, Escape, Backspace, Delete or an
// arrow key) to the focused page element. Use TypeText for normal characters.
func (s *Session) PressKey(key string) error {
	canonical, ok := CanonicalSpecialKey(key)
	if !ok {
		return fmt.Errorf("unsupported special key %q", strings.TrimSpace(key))
	}
	def := specialKeys[canonical]
	down := map[string]any{
		"type": "keyDown", "key": def.key, "code": def.code,
		"windowsVirtualKeyCode": def.vk, "nativeVirtualKeyCode": def.vk,
	}
	if def.text != "" {
		down["text"] = def.text
	}
	up := map[string]any{
		"type": "keyUp", "key": def.key, "code": def.code,
		"windowsVirtualKeyCode": def.vk, "nativeVirtualKeyCode": def.vk,
	}
	return s.do(
		chromedp.ActionFunc(func(ctx context.Context) error {
			return cdp.Execute(ctx, "Input.dispatchKeyEvent", down, nil)
		}),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return cdp.Execute(ctx, "Input.dispatchKeyEvent", up, nil)
		}),
	)
}
