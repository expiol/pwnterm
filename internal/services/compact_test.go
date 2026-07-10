package services

import (
	"context"
	"testing"
)

func TestPartialCompactConversationRejectsOutOfRangePivot(t *testing.T) {
	s := NewCompactService()
	msgs := []*CompactMessage{{Type: "message", UUID: "u1"}}

	for _, pivot := range []int{-1, 2} {
		if _, err := s.PartialCompactConversation(context.Background(), msgs, pivot, CompactDirectionUpTo, "", "", nil); err == nil {
			t.Fatalf("pivot=%d: expected out-of-range error, got nil", pivot)
		}
	}

	if _, err := s.PartialCompactConversation(context.Background(), nil, 0, CompactDirectionUpTo, "", "", nil); err == nil {
		t.Fatal("empty messages: expected error, got nil")
	}
}
