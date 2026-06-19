package tasks

import "testing"

func TestTeammateBusSendAndDrain(t *testing.T) {
	bus := NewTeammateBus()
	alice := bus.Register("Alice")
	bob := bus.Register("Bob")

	delivered, err := bus.Send("alice", "bob", "hello")
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}
	if delivered != 1 {
		t.Fatalf("delivered = %d, want 1", delivered)
	}
	if got := bus.Drain(alice); len(got) != 1 || got[0] != "Message from bob: hello" {
		t.Fatalf("alice messages = %#v", got)
	}
	if got := bus.Drain(bob); len(got) != 0 {
		t.Fatalf("bob messages = %#v, want empty", got)
	}
}

func TestTeammateBusBroadcast(t *testing.T) {
	bus := NewTeammateBus()
	alice := bus.Register("Alice")
	bob := bus.Register("Bob")

	delivered, err := bus.Send("*", "lead", "status?")
	if err != nil {
		t.Fatalf("Send broadcast error: %v", err)
	}
	if delivered != 2 {
		t.Fatalf("delivered = %d, want 2", delivered)
	}
	if len(bus.Drain(alice)) != 1 || len(bus.Drain(bob)) != 1 {
		t.Fatal("broadcast was not delivered to all teammates")
	}
}
