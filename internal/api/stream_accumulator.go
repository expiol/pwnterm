package api

import (
	"encoding/json"
	"fmt"
	"sort"
)

// streamToolAccumulator collects streamed tool_use blocks by index and flushes
// them as provider-neutral StreamChunks. The Anthropic and OpenAI streaming
// paths accumulate partial tool-call JSON the same way — append argument
// fragments per index, validate the assembled JSON, emit sorted by index, and
// never emit the same block twice — so they share this helper instead of each
// maintaining its own map + flush logic.
type streamToolAccumulator struct {
	entries    map[int]*streamToolEntry
	activeSlot map[int]int // raw provider index -> effective entry slot
	nextSlot   int
	nextSeq    int
}

type streamToolEntry struct {
	slot     int
	rawIndex int
	seq      int
	id       string
	name     string
	partial  string
}

func newStreamToolAccumulator() *streamToolAccumulator {
	return &streamToolAccumulator{
		entries:    make(map[int]*streamToolEntry),
		activeSlot: make(map[int]int),
		nextSlot:   1000,
	}
}

// start records a tool block whose id and name are known up front (Anthropic
// content_block_start).
func (a *streamToolAccumulator) start(index int, id, name string) {
	a.nextSeq++
	a.entries[index] = &streamToolEntry{slot: index, rawIndex: index, seq: a.nextSeq, id: id, name: name}
	a.activeSlot[index] = index
}

// appendArgs merges an argument fragment, filling in id/name as they arrive
// across deltas. It also handles providers (such as Gemini OpenAI-compat,
// Ollama and Mistral) that emit multiple parallel tool_calls all with index=0
// distinguished by distinct non-empty IDs or distinct standalone calls.
func (a *streamToolAccumulator) appendArgs(index int, id, name, args string) {
	slot, hasActive := a.activeSlot[index]
	if !hasActive {
		slot = index
		if a.entries[slot] != nil {
			slot = a.nextSlot
			a.nextSlot++
		}
		a.activeSlot[index] = slot
	}
	item := a.entries[slot]
	if item != nil {
		// Detect a brand-new parallel tool call reusing the same raw index (e.g. index 0):
		// either it carries a different non-empty ID, or it carries a new tool name when
		// the current entry's JSON arguments are already a complete valid JSON object.
		differentID := id != "" && item.id != "" && id != item.id
		newToolAfterComplete := id == "" && item.id == "" && name != "" && item.name != "" && item.partial != "" && json.Valid([]byte(item.partial))
		if differentID || newToolAfterComplete {
			slot = a.nextSlot
			a.nextSlot++
			a.activeSlot[index] = slot
			item = nil
		}
	}
	if item == nil {
		a.nextSeq++
		item = &streamToolEntry{slot: slot, rawIndex: index, seq: a.nextSeq}
		a.entries[slot] = item
	}
	if id != "" {
		item.id = id
	}
	if name != "" {
		item.name = name
	}
	item.partial += args
}

// appendPartial appends a partial-JSON fragment to an already-started block
// (Anthropic input_json_delta); fragments for unknown indexes are ignored.
func (a *streamToolAccumulator) appendPartial(index int, partial string) {
	slot, ok := a.activeSlot[index]
	if !ok {
		slot = index
	}
	if item := a.entries[slot]; item != nil {
		item.partial += partial
	}
}

func (a *streamToolAccumulator) empty() bool {
	return len(a.entries) == 0
}

// emit flushes one accumulated tool_use block (if present) and removes it so it
// is never emitted twice.
func (a *streamToolAccumulator) emit(index int, onChunk func(StreamChunk) error) error {
	slot, ok := a.activeSlot[index]
	if !ok {
		slot = index
	}
	item := a.entries[slot]
	if item == nil {
		return nil
	}
	delete(a.entries, slot)
	delete(a.activeSlot, index)
	return item.flush(onChunk)
}

// flushAll emits every remaining tool block in ascending index order. Used when
// a stream ends without per-block stops or a finish_reason.
func (a *streamToolAccumulator) flushAll(onChunk func(StreamChunk) error) error {
	if len(a.entries) == 0 {
		return nil
	}
	items := make([]*streamToolEntry, 0, len(a.entries))
	for slot, item := range a.entries {
		delete(a.entries, slot)
		if item != nil {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].rawIndex != items[j].rawIndex {
			return items[i].rawIndex < items[j].rawIndex
		}
		return items[i].seq < items[j].seq
	})
	a.activeSlot = make(map[int]int)
	for _, item := range items {
		if err := item.flush(onChunk); err != nil {
			return err
		}
	}
	return nil
}

func (e *streamToolEntry) flush(onChunk func(StreamChunk) error) error {
	// A block that never received an id or name is an artifact of a bare
	// argument delta; there is nothing meaningful to emit.
	if e.id == "" && e.name == "" {
		return nil
	}
	toolID := e.id
	if toolID == "" {
		// Local servers (Ollama / llama.cpp / LocalAI) sometimes omit tool_call.id.
		// Synthesize a deterministic ID so Turn 2 tool_result pairing succeeds.
		toolID = fmt.Sprintf("call_%s_%d", e.name, e.slot)
	}
	toolInput, err := streamedToolJSON(e.partial)
	if err != nil {
		return onChunk(StreamChunk{
			Type:           "tool_use",
			Role:           "assistant",
			ToolID:         toolID,
			ToolName:       e.name,
			ToolInput:      json.RawMessage(`{}`),
			ToolInputError: fmt.Sprintf("invalid streamed input for tool %q: %v", e.name, err),
		})
	}
	return onChunk(StreamChunk{
		Type:      "tool_use",
		Role:      "assistant",
		ToolID:    toolID,
		ToolName:  e.name,
		ToolInput: toolInput,
	})
}
