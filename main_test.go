package main

import (
	"os"
	"sync/atomic"
	"testing"
	"time"
)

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

func TestParseStartupOptionsWatchdogFlags(t *testing.T) {
	got := parseStartupOptions([]string{"--l3-watchdog", "--parent-pid", "4321", "--config-dir", `C:\cfg`})
	if !got.L3Watchdog {
		t.Fatal("L3Watchdog must be true")
	}
	if got.WatchdogParentPID != 4321 {
		t.Fatalf("WatchdogParentPID = %d, want 4321", got.WatchdogParentPID)
	}
	if got.WatchdogConfigDir != `C:\cfg` {
		t.Fatalf("WatchdogConfigDir = %q", got.WatchdogConfigDir)
	}
}

func TestParseStartupOptionsWatchdogDefaults(t *testing.T) {
	got := parseStartupOptions(nil)
	if got.L3Watchdog || got.WatchdogParentPID != 0 || got.WatchdogConfigDir != "" {
		t.Fatalf("expected zero watchdog options, got %+v", got)
	}
}

func TestParseStartupOptionsWatchdogIgnoresInvalid(t *testing.T) {
	cases := [][]string{
		{"--l3-watchdog", "--parent-pid"},
		{"--l3-watchdog", "--parent-pid", "abc"},
		{"--l3-watchdog", "--parent-pid", "-1"},
		{"--l3-watchdog", "--parent-pid", "99999999999999999999"},
		{"--l3-watchdog", "--config-dir"},
	}
	for _, args := range cases {
		got := parseStartupOptions(args)
		if got.WatchdogParentPID != 0 {
			t.Fatalf("args %v: WatchdogParentPID = %d, want 0", args, got.WatchdogParentPID)
		}
		if got.WatchdogConfigDir != "" {
			t.Fatalf("args %v: WatchdogConfigDir = %q, want empty", args, got.WatchdogConfigDir)
		}
	}
}

func TestParseStartupOptionsWatchdogCombinesWithExistingFlags(t *testing.T) {
	got := parseStartupOptions([]string{"--wait-pid", "12", "--view", "l3", "--l3-watchdog", "--parent-pid", "77", "--config-dir", " D:/cfg "})
	if got.WaitPID != 12 || got.View != "l3" {
		t.Fatalf("existing flags broken: %+v", got)
	}
	if !got.L3Watchdog || got.WatchdogParentPID != 77 || got.WatchdogConfigDir != "D:/cfg" {
		t.Fatalf("watchdog flags broken: %+v", got)
	}
}

// ---------------------------------------------------------------- 訊號監聽

func TestStartSignalWatcherInvokesCallbackOnSignal(t *testing.T) {
	sigCh := make(chan os.Signal, 1)
	fired := make(chan struct{}, 1)
	stop := startSignalWatcher(sigCh, func() { fired <- struct{}{} })
	defer stop()

	sigCh <- os.Interrupt

	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("callback must run when a real signal arrives")
	}
}

func TestStartSignalWatcherDoesNotFireOnNormalStop(t *testing.T) {
	sigCh := make(chan os.Signal, 1)
	var calls int32
	stop := startSignalWatcher(sigCh, func() { atomic.AddInt32(&calls, 1) })

	// 正常結束路徑：stop() 必須讓 goroutine 安靜收斂，且可重複呼叫。
	stop()
	stop()
	time.Sleep(150 * time.Millisecond)

	// 停止投遞後殘留的訊號不得再觸發回呼（否則會對已銷毀的 runtime 呼叫 Quit）。
	sigCh <- os.Interrupt
	time.Sleep(150 * time.Millisecond)

	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("callback fired %d times on normal stop, want 0", got)
	}
}
