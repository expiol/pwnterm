package egress

import (
	"sync"

	"github.com/expiol/pwnterm/internal/platform"
)

// DefaultTrafficBufferCapacity is the default number of captured exchanges a
// TrafficBuffer keeps before dropping the oldest record.
const DefaultTrafficBufferCapacity = 128

// TrafficBuffer is a bounded, drop-oldest FIFO of allowed proxy traffic
// captures. It is intended to back egress.Config.TrafficSink on a drone, where
// there is no platform TrafficStore; the coordinator drains it through the next
// browser RPC reply and persists the batch.
//
// Add is safe for concurrent use because the gateway records traffic from
// several proxy handler goroutines at once. Drain is atomic: every buffered
// record (and the dropped counter) is handed to exactly one caller, so a reply
// can never duplicate or lose an already-drained record.
type TrafficBuffer struct {
	mu       sync.Mutex
	capacity int
	records  []platform.Traffic
	dropped  int
}

// NewTrafficBuffer returns a buffer holding at most capacity records. A
// non-positive capacity falls back to DefaultTrafficBufferCapacity.
func NewTrafficBuffer(capacity int) *TrafficBuffer {
	if capacity <= 0 {
		capacity = DefaultTrafficBufferCapacity
	}
	return &TrafficBuffer{capacity: capacity}
}

// Add appends one capture. When the buffer is full the oldest record is
// discarded and counted in the dropped total reported by the next Drain.
func (b *TrafficBuffer) Add(t platform.Traffic) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.capacity <= 0 {
		b.dropped++
		return
	}
	if len(b.records) >= b.capacity {
		// Drop the oldest record. Copy the tail down so the backing array does
		// not grow without bound across a long-lived session.
		copy(b.records, b.records[1:])
		b.records = b.records[:len(b.records)-1]
		b.dropped++
	}
	b.records = append(b.records, t)
}

// Len reports how many records are currently buffered.
func (b *TrafficBuffer) Len() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.records)
}

// Drain atomically returns the buffered records in capture order (oldest
// first) together with the number of records dropped by buffer overflow since
// the previous Drain. The buffer is empty afterwards.
func (b *TrafficBuffer) Drain() ([]platform.Traffic, int) {
	if b == nil {
		return nil, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	records := b.records
	dropped := b.dropped
	b.records = nil
	b.dropped = 0
	return records, dropped
}
