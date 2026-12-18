package types

import "testing"

func TestBackgroundControlArmRequestRelease(t *testing.T) {
	control := NewBackgroundControl()
	if control.RequestBackground() {
		t.Fatal("RequestBackground() before Arm = true, want false")
	}

	ch, release := control.Arm()
	if !control.RequestBackground() {
		t.Fatal("RequestBackground() while armed = false, want true")
	}
	select {
	case <-ch:
	default:
		t.Fatal("armed channel did not receive the background request")
	}
	// A second request while one is pending is coalesced without blocking.
	if !control.RequestBackground() {
		t.Fatal("second RequestBackground() = false, want true")
	}
	release()
	if control.RequestBackground() {
		t.Fatal("RequestBackground() after release = true, want false")
	}
	select {
	case <-ch:
		t.Fatal("release did not drain the pending request")
	default:
	}

	// Two armed operations share the signal; releasing one keeps the other armed.
	_, release1 := control.Arm()
	_, release2 := control.Arm()
	release1()
	if !control.RequestBackground() {
		t.Fatal("request should still be possible while one operation is armed")
	}
	release2()
	if control.RequestBackground() {
		t.Fatal("request after all releases = true, want false")
	}
}

func TestBackgroundControlNilSafety(t *testing.T) {
	var control *BackgroundControl
	if control.RequestBackground() {
		t.Fatal("nil RequestBackground = true, want false")
	}
	ch, release := control.Arm()
	if ch != nil {
		t.Fatal("nil Arm returned a channel, want nil")
	}
	release()
}

func TestBackgroundControlCanBackground(t *testing.T) {
	control := NewBackgroundControl()
	if control.CanBackground() {
		t.Fatal("CanBackground() before Arm = true, want false")
	}
	_, release := control.Arm()
	if !control.CanBackground() {
		t.Fatal("CanBackground() while armed = false, want true")
	}
	release()
	if control.CanBackground() {
		t.Fatal("CanBackground() after release = true, want false")
	}
	var nilControl *BackgroundControl
	if nilControl.CanBackground() {
		t.Fatal("nil CanBackground() = true, want false")
	}
}
