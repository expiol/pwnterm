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
	entries map[int]*streamToolEntry
}

type streamToolEntry struct {
	id      string
	name    string
	partial string
}

func newStreamToolAccumulator() *streamToolAccumulator {
	return &streamToolAccumulator{entries: make(map[int]*streamToolEntry)}
}

// start records a tool block whose id and name are known up front (Anthropic
// content_block_start).
func (a *streamToolAccumulator) start(index int, id, name string) {
	a.entries[index] = &streamToolEntry{id: id, name: name}
}

// appendArgs merges an argument fragment, filling in id/name as they arrive
// across deltas (OpenAI tool_calls, which may send fields incrementally).
func (a *streamToolAccumulator) appendArgs(index int, id, name, args string) {
	item := a.entries[index]
	if item == nil {
		item = &streamToolEntry{}
		a.entries[index] = item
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
	if item := a.entries[index]; item != nil {
		item.partial += partial
	}
}

func (a *streamToolAccumulator) empty() bool {
	return len(a.entries) == 0
}

// emit flushes one accumulated tool_use block (if present) and removes it so it
// is never emitted twice.
func (a *streamToolAccumulator) emit(index int, onChunk func(StreamChunk) error) error {
	item := a.entries[index]
	if item == nil {
		return nil
	}
	delete(a.entries, index)
	return item.flush(onChunk)
}

// flushAll emits every remaining tool block in ascending index order. Used when
// a stream ends without per-block stops or a finish_reason.
func (a *streamToolAccumulator) flushAll(onChunk func(StreamChunk) error) error {
	if len(a.entries) == 0 {
		return nil
	}
	indexes := make([]int, 0, len(a.entries))
	for index := range a.entries {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	for _, index := range indexes {
		if err := a.emit(index, onChunk); err != nil {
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
	toolInput, err := streamedToolJSON(e.partial)
	if err != nil {
		// A malformed model-generated tool payload is a failed tool call, not a
		// failed transport. Preserve the call identity, replace the unsafe raw
		// JSON with a valid empty object, and carry an internal error marker so
		// the execution layer can return a tool_result without asking for
		// permission or invoking the tool. The model can then correct the call
		// on the next turn instead of terminating the whole agent run.
		return onChunk(StreamChunk{
			Type:           "tool_use",
			Role:           "assistant",
			ToolID:         e.id,
			ToolName:       e.name,
			ToolInput:      json.RawMessage(`{}`),
			ToolInputError: fmt.Sprintf("invalid streamed input for tool %q: %v", e.name, err),
		})
	}
	return onChunk(StreamChunk{
		Type:      "tool_use",
		Role:      "assistant",
		ToolID:    e.id,
		ToolName:  e.name,
		ToolInput: toolInput,
	})
}
