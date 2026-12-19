package browser

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/runtime"
)

const (
	// MaxConsoleEntries is the bounded console ring per session. The oldest
	// entry is dropped when a new one arrives at the cap.
	MaxConsoleEntries = 500
	// MaxConsoleTextLen bounds one entry's rendered text in bytes.
	MaxConsoleTextLen = 4096
	// MaxConsoleURLLen bounds the source URL stored on an entry.
	MaxConsoleURLLen = 2048
	// MaxConsoleArgs bounds how many console.log arguments are rendered.
	MaxConsoleArgs = 16

	// ConsoleSourceAPI marks console.* calls captured through Runtime.
	ConsoleSourceAPI = "console-api"
	// ConsoleSourceException marks uncaught exceptions.
	ConsoleSourceException = "exception"
	// ConsoleSourceLog marks browser Log domain entries (network/security/etc).
	ConsoleSourceLog = "log"
)

// ConsoleEntry is one captured console/log entry. Type is the console call
// type ("log", "error", "warning", ...); Source identifies where it came from
// (console-api, exception, log). Text is page/browser supplied and must be
// treated as untrusted data (it may contain secrets printed by the page).
type ConsoleEntry struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Type   string    `json:"type"`
	Source string    `json:"source"`
	Text   string    `json:"text"`
	URL    string    `json:"url,omitempty"`
	Line   int       `json:"line,omitempty"`
	TabID  string    `json:"tab_id,omitempty"`
}

// ConsoleLog is the bounded console result returned by Session.Console.
type ConsoleLog struct {
	Entries   []ConsoleEntry `json:"entries"`
	Count     int            `json:"count"`
	Limit     int            `json:"limit"`
	Dropped   int            `json:"dropped"`
	Truncated bool           `json:"truncated"`
}

// appendConsole adds one entry to the ring, assigning its sequence number.
func (s *Session) appendConsole(e ConsoleEntry) {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.closed.Load() {
		return
	}
	s.consoleSeq++
	e.Seq = s.consoleSeq
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if len(s.console) >= MaxConsoleEntries {
		copy(s.console, s.console[1:])
		s.console[len(s.console)-1] = e
		s.consoleDropped++
	} else {
		s.console = append(s.console, e)
	}
}

// Console returns a copy of the captured console/log entries in arrival order.
// It is bounded to MaxConsoleEntries; Dropped counts entries evicted by the
// ring. An error is returned when observation setup failed at launch.
func (s *Session) Console() (ConsoleLog, error) {
	if s == nil || s.closed.Load() {
		return ConsoleLog{}, ErrSessionClosed
	}
	if err := s.observationSetupError(); err != nil {
		return ConsoleLog{}, err
	}
	out := ConsoleLog{Entries: make([]ConsoleEntry, 0), Limit: MaxConsoleEntries}
	s.obsMu.Lock()
	out.Entries = append(out.Entries, s.console...)
	out.Dropped = s.consoleDropped
	out.Truncated = s.consoleDropped > 0
	s.obsMu.Unlock()
	out.Count = len(out.Entries)
	return out, nil
}

// ClearConsole empties the console ring and returns how many entries were
// dropped. The sequence counter is not reset, so later entries keep increasing
// sequence numbers within the session.
func (s *Session) ClearConsole() int {
	if s == nil {
		return 0
	}
	s.obsMu.Lock()
	n := len(s.console)
	s.console = nil
	s.consoleDropped = 0
	s.obsMu.Unlock()
	return n
}

// consoleArgText renders one RemoteObject argument for a console entry. JSON
// values are kept compact and description/type fallbacks cover objects,
// functions and unserializable primitives.
func consoleArgText(arg *runtime.RemoteObject) string {
	if arg == nil {
		return ""
	}
	var out string
	switch {
	case len(arg.Value) > 0:
		var str string
		if json.Unmarshal(arg.Value, &str) == nil {
			out = str
		} else {
			out = string(arg.Value)
		}
	case arg.UnserializableValue != "":
		out = string(arg.UnserializableValue)
	case arg.Description != "":
		out = arg.Description
	case arg.Type == "undefined":
		out = "undefined"
	default:
		out = ""
	}
	if arg.Type == "string" && arg.Description != "" && out == "" {
		out = strings.Trim(arg.Description, `"`)
	}
	return clipString(out, MaxConsoleTextLen)
}

// consoleArgsText joins rendered console arguments, bounded by
// MaxConsoleArgs and MaxConsoleTextLen.
func consoleArgsText(args []*runtime.RemoteObject) string {
	parts := make([]string, 0, len(args))
	limit := len(args)
	if limit > MaxConsoleArgs {
		limit = MaxConsoleArgs
	}
	for _, arg := range args[:limit] {
		parts = append(parts, consoleArgText(arg))
	}
	if len(args) > limit {
		parts = append(parts, fmt.Sprintf("… (%d more args)", len(args)-limit))
	}
	return clipString(strings.Join(parts, " "), MaxConsoleTextLen)
}

func (s *Session) onConsoleAPICalled(tab *Tab, ev *runtime.EventConsoleAPICalled) {
	e := ConsoleEntry{
		Type:   strings.ToLower(strings.TrimSpace(string(ev.Type))),
		Source: ConsoleSourceAPI,
		Text:   consoleArgsText(ev.Args),
		TabID:  tab.ID,
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.Time = t.UTC()
		}
	}
	if e.Type == "" {
		e.Type = "log"
	}
	s.appendConsole(e)
}

func (s *Session) onExceptionThrown(tab *Tab, ev *runtime.EventExceptionThrown) {
	if ev.ExceptionDetails == nil {
		return
	}
	details := ev.ExceptionDetails
	text := strings.TrimSpace(details.Text)
	if ex := details.Exception; ex != nil && strings.TrimSpace(ex.Description) != "" {
		text = strings.TrimSpace(ex.Description)
	} else if text == "" {
		text = "uncaught exception"
	}
	e := ConsoleEntry{
		Type:   "error",
		Source: ConsoleSourceException,
		Text:   clipString(text, MaxConsoleTextLen),
		URL:    clipString(details.URL, MaxConsoleURLLen),
		Line:   int(details.LineNumber) + 1,
		TabID:  tab.ID,
	}
	if ev.Timestamp != nil {
		if t := ev.Timestamp.Time(); !t.IsZero() {
			e.Time = t.UTC()
		}
	}
	s.appendConsole(e)
}

func (s *Session) onLogEntry(tab *Tab, ev *log.EventEntryAdded) {
	if ev.Entry == nil {
		return
	}
	entry := ev.Entry
	e := ConsoleEntry{
		Type:   strings.ToLower(strings.TrimSpace(string(entry.Level))),
		Source: ConsoleSourceLog,
		Text:   clipString(strings.TrimSpace(entry.Text), MaxConsoleTextLen),
		URL:    clipString(entry.URL, MaxConsoleURLLen),
		Line:   int(entry.LineNumber) + 1,
		TabID:  tab.ID,
	}
	if entry.Timestamp != nil {
		if t := entry.Timestamp.Time(); !t.IsZero() {
			e.Time = t.UTC()
		}
	}
	if e.Type == "" {
		e.Type = "info"
	}
	s.appendConsole(e)
}
