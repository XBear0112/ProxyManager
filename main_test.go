package main

import "testing"

func TestParseStartupOptionsValid(t *testing.T) {
	got := parseStartupOptions([]string{"--wait-pid", "4321", "--view", "l3"})
	if got.WaitPID != 4321 {
		t.Fatalf("WaitPID = %d, want 4321", got.WaitPID)
	}
	if got.View != "l3" {
		t.Fatalf("View = %q, want \"l3\"", got.View)
	}
}

func TestParseStartupOptionsDefaults(t *testing.T) {
	got := parseStartupOptions(nil)
	if got.WaitPID != 0 || got.View != "" {
		t.Fatalf("expected zero options, got %+v", got)
	}
}

func TestParseStartupOptionsIgnoresInvalid(t *testing.T) {
	cases := [][]string{
		{"--wait-pid"},
		{"--view"},
		{"--wait-pid", "abc"},
		{"--wait-pid", "-1"},
		{"--wait-pid", "99999999999999999999"},
		{"--view", "../../evil"},
		{"--view", "L3;calc"},
		{"--unknown", "x"},
	}
	for _, args := range cases {
		got := parseStartupOptions(args)
		if got.WaitPID != 0 {
			t.Fatalf("args %v: WaitPID = %d, want 0", args, got.WaitPID)
		}
		if got.View != "" {
			t.Fatalf("args %v: View = %q, want empty", args, got.View)
		}
	}
}

func TestParseStartupOptionsNormalizesViewCase(t *testing.T) {
	got := parseStartupOptions([]string{"--view", " L3 "})
	if got.View != "l3" {
		t.Fatalf("View = %q, want \"l3\"", got.View)
	}
}

func TestParseStartupOptionsLaterValidViewWins(t *testing.T) {
	got := parseStartupOptions([]string{"--view", "evil", "--view", "probe"})
	if got.View != "probe" {
		t.Fatalf("View = %q, want \"probe\"", got.View)
	}
}