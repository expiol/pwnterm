package browser

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ElementHint is a bounded, selector-friendly description of one visible
// interactive element. It is included in snapshots so a model can address
// modern pages (which often keep hidden legacy inputs in the DOM) by a real
// selector instead of guessing from an old site layout. Values of inputs,
// cookies, storage and page text are never included here.
type ElementHint struct {
	Tag         string `json:"tag,omitempty"`
	ID          string `json:"id,omitempty"`
	Type        string `json:"type,omitempty"`
	Name        string `json:"name,omitempty"`
	Text        string `json:"text,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
	Selector    string `json:"selector,omitempty"`
	Editable    bool   `json:"editable,omitempty"`
}

// visibleElementsJS collects up to 40 visible interactive controls with a
// stable-ish selector. It deliberately excludes input values and disabled
// controls. The returned selector is validated unique before being used.
const visibleElementsJS = `(() => {
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return false;
    if (Number(cs.opacity) === 0) return false;
    if (el.disabled) return false;
    return true;
  };
  const esc = (v) => (window.CSS && CSS.escape) ? CSS.escape(String(v)) : String(v).replace(/[^a-zA-Z0-9_-]/g, '\\$&');
  const unique = (sel) => { try { return document.querySelectorAll(sel).length === 1; } catch (_) { return false; } };
  const selectorFor = (el) => {
    const tag = el.tagName.toLowerCase();
    if (el.id && unique('#' + esc(el.id))) return '#' + esc(el.id);
    const name = el.getAttribute('name');
    if (name) {
      const s = tag + '[name="' + String(name).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"]';
      if (unique(s)) return s;
    }
    const aria = el.getAttribute('aria-label');
    if (aria) {
      const s = tag + '[aria-label="' + String(aria).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"]';
      if (unique(s)) return s;
    }
    const parts = [];
    let n = el;
    while (n && n.nodeType === 1 && parts.length < 5) {
      let idx = 1;
      for (let s = n.previousElementSibling; s; s = s.previousElementSibling) {
        if (s.tagName === n.tagName) idx++;
      }
      parts.unshift(n.tagName.toLowerCase() + ':nth-of-type(' + idx + ')');
      n = n.parentElement;
    }
    return parts.join(' > ');
  };
  const editable = (el) => {
    const tag = el.tagName;
    if (tag === 'TEXTAREA') return true;
    if (tag === 'INPUT') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      return !['hidden', 'file', 'submit', 'button', 'reset', 'checkbox', 'radio', 'image', 'range', 'color'].includes(t);
    }
    return el.isContentEditable === true;
  };
  const q = 'a[href], button, input:not([type="hidden"]), select, textarea, [contenteditable="true"], [role="button"], [role="link"], [role="textbox"], [role="searchbox"], [tabindex]:not([tabindex="-1"]), summary';
  const out = [];
  const seen = new Set();
  for (const el of document.querySelectorAll(q)) {
    if (out.length >= 40) break;
    if (seen.has(el) || !visible(el)) continue;
    seen.add(el);
    const tag = el.tagName.toLowerCase();
    const t = (el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title') || el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    out.push({
      tag: tag,
      id: el.id || undefined,
      type: el.getAttribute('type') || undefined,
      name: el.getAttribute('name') || undefined,
      text: t || undefined,
      placeholder: el.getAttribute('placeholder') || undefined,
      selector: selectorFor(el),
      editable: editable(el) || undefined,
    });
  }
  return out;
})()`

// Elements returns up to 40 visible interactive controls with selectors.
func (s *Session) Elements() ([]ElementHint, error) {
	var out []ElementHint
	if err := s.Evaluate(visibleElementsJS, &out); err != nil {
		return nil, err
	}
	return out, nil
}

type visibleProbe struct {
	Count    int     `json:"count"`
	Visible  int     `json:"visible"`
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Tag      string  `json:"tag"`
	Editable bool    `json:"editable"`
	Focused  bool    `json:"focused"`
	Error    string  `json:"error"`
}

// probeVisibleJS checks whether a selector currently has a visible match (and
// optionally focuses it). Unlike chromedp's SendKeys/Click, which retry
// NodeVisible forever, this lets the Go caller apply a short, explicit timeout
// and report a useful error for pages that keep hidden legacy controls around.
const probeVisibleJS = `(function(sel, editableOnly, doFocus, doScroll) {
  try {
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) return false;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return false;
      if (Number(cs.opacity) === 0) return false;
      if (el.disabled) return false;
      return true;
    };
    const editable = (el) => {
      const tag = el.tagName;
      if (tag === 'TEXTAREA') return true;
      if (tag === 'INPUT') {
        const t = (el.getAttribute('type') || 'text').toLowerCase();
        return !['hidden', 'file', 'submit', 'button', 'reset', 'checkbox', 'radio', 'image', 'range', 'color'].includes(t);
      }
      return el.isContentEditable === true;
    };
    const all = Array.from(document.querySelectorAll(sel));
    const vis = all.filter((el) => visible(el) && (!editableOnly || editable(el)));
    if (!vis.length) return {count: all.length, visible: 0};
    const el = vis[0];
    if (doScroll) {
      try { el.scrollIntoView({block: 'center', inline: 'center'}); } catch (_) {}
    }
    if (doFocus) {
      try { el.focus(); } catch (_) {}
    }
    const r = el.getBoundingClientRect();
    return {count: all.length, visible: vis.length, x: r.left + r.width / 2, y: r.top + r.height / 2,
      tag: el.tagName.toLowerCase(), editable: editable(el), focused: document.activeElement === el};
  } catch (e) {
    return {error: String(e), count: 0, visible: 0};
  }
})(%s, %t, %t, %t)`

func probeVisible(selector string, editableOnly, focus, scroll bool) string {
	q, _ := json.Marshal(selector)
	return fmt.Sprintf(probeVisibleJS, q, editableOnly, focus, scroll)
}

// waitVisibleSelector waits a short bounded time for selector to match a
// visible element. It returns a useful error instead of blocking forever when
// only hidden matches exist (e.g. a legacy input retained behind a modern UI).
func (s *Session) waitVisibleSelector(selector string, timeout time.Duration, editableOnly, focus bool) (visibleProbe, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return visibleProbe{}, fmt.Errorf("empty selector")
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	expr := probeVisible(selector, editableOnly, focus, true)
	for {
		var p visibleProbe
		if err := s.Evaluate(expr, &p); err != nil {
			return p, err
		}
		if p.Error != "" {
			return p, fmt.Errorf("invalid selector %q: %s", selector, p.Error)
		}
		if p.Visible > 0 {
			if focus && !p.Focused {
				// A visible match may not be focusable (e.g. a plain div). For
				// typing we require the element to accept focus.
				return p, fmt.Errorf("selector %q matched a visible element (%s) that cannot be focused for typing; use click with a real input selector", selector, p.Tag)
			}
			return p, nil
		}
		if time.Now().After(deadline) {
			return p, fmt.Errorf("selector %q matched %d element(s) but none is visible (rect > 0 and visible style); use action=snapshot and pick an `elements` selector, or omit selector on type to use the first visible editable field", selector, p.Count)
		}
		time.Sleep(80 * time.Millisecond)
	}
}

// firstVisibleEditable focuses the first visible editable control. It is used by
// type when no selector is supplied, which makes simple search-box interactions
// resilient to sites that rename their input ids.
func (s *Session) focusVisibleEditable() (visibleProbe, error) {
	const editableSelector = `input:not([type="hidden"]):not([type="file"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="checkbox"]):not([type="radio"]), textarea, [contenteditable="true"]`
	return s.waitVisibleSelector(editableSelector, 1500*time.Millisecond, true, true)
}

var errNoVisibleEditable = fmt.Errorf("no visible editable field found on the page")
