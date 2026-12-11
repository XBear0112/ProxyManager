//go:build windows

package l3

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"proxymanager/internal/jobrunner"
)

// ---------------------------------------------------------------- 單元測試接縫

type fakeWatchdog struct {
	mu       sync.Mutex
	cancels  int
	timeouts []time.Duration
	err      error
	onCancel func()
}

func (f *fakeWatchdog) CancelAndWait(timeout time.Duration) error {
	f.mu.Lock()
	f.cancels++
	f.timeouts = append(f.timeouts, timeout)
	hook := f.onCancel
	err := f.err
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (f *fakeWatchdog) cancelCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cancels
}

type fakeWatchdogStarter struct {
	mu      sync.Mutex
	starts  int
	pids    []uint32
	dirs    []string
	handle  *fakeWatchdog
	err     error
	started chan struct{}
}

func (s *fakeWatchdogStarter) start(pid uint32, dir string) (WatchdogHandle, error) {
	s.mu.Lock()
	s.starts++
	s.pids = append(s.pids, pid)
	s.dirs = append(s.dirs, dir)
	h, err := s.handle, s.err
	started := s.started
	s.mu.Unlock()
	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (s *fakeWatchdogStarter) startCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts
}

func newWatchdogHarness(t *testing.T) (*harness, *fakeWatchdogStarter, *fakeWatchdog) {
	t.Helper()
	h := newHarness(t)
	wd := &fakeWatchdog{}
	st := &fakeWatchdogStarter{handle: wd, started: make(chan struct{})}
	a := NewProxiFyreAdapter(ProxiFyreOptions{
		ExePathProvider:        func() string { return h.exePath },
		SearchPaths:            []string{filepath.Join(h.dir, "nope.exe")},
		IsAdmin:                func() bool { return true },
		DriverChecker:          func() DriverStatus { return DriverStatus{Installed: true, Running: true, Detail: "ok"} },
		ServiceConflictChecker: func() bool { return false },
		Starter:                h.starter.start,
		Clock:                  func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		StartupCheckWait:       -1,
		WatchInterval:          5 * time.Millisecond,
		WatchdogStarter:        st.start,
		SelfPID:                func() uint32 { return 4242 },
	})
	h.adapter = a
	return h, st, wd
}

func TestColdStartStartsWatchdog(t *testing.T) {
	h, st, wd := newWatchdogHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if st.startCount() != 1 {
		t.Fatalf("watchdog started %d times, want 1", st.startCount())
	}
	if st.pids[0] != 4242 || st.dirs[0] != h.dir {
		t.Fatalf("unexpected watchdog target pid=%d dir=%q", st.pids[0], st.dirs[0])
	}
	if wd.cancelCount() != 0 {
		t.Fatalf("watchdog must stay alive while running")
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if wd.cancelCount() != 1 {
		t.Fatalf("watchdog cancelled %d times, want 1", wd.cancelCount())
	}
}

func TestHotUpdateKeepsWatchdogRunning(t *testing.T) {
	h, st, wd := newWatchdogHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a", "b")); err != nil {
		t.Fatalf("hot update: %v", err)
	}
	if st.startCount() != 1 {
		t.Fatalf("hot update must not restart the watchdog, got %d starts", st.startCount())
	}
	if wd.cancelCount() != 0 {
		t.Fatalf("hot update must keep the watchdog alive")
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if wd.cancelCount() != 1 {
		t.Fatalf("watchdog cancelled %d times, want 1", wd.cancelCount())
	}
}

func TestStopCancelsWatchdogOnlyAfterRestore(t *testing.T) {
	h, _, wd := newWatchdogHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	stateAtCancel := true
	wd.onCancel = func() {
		stateAtCancel = HasBackupState(h.dir)
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stateAtCancel {
		t.Fatal("watchdog was cancelled before the backup was restored")
	}
}

func TestLaunchFailureCancelsWatchdog(t *testing.T) {
	h, _, wd := newWatchdogHarness(t)
	h.starter.fail = true
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err == nil {
		t.Fatal("expected start failure")
	}
	if wd.cancelCount() != 1 {
		t.Fatalf("watchdog cancelled %d times, want 1", wd.cancelCount())
	}
	if HasBackupState(h.dir) {
		t.Fatal("backup must be restored")
	}
}

func TestHotUpdateLaunchFailureCancelsWatchdog(t *testing.T) {
	h, _, wd := newWatchdogHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	h.starter.failFromCall = 2
	if _, err := h.adapter.Apply(context.Background(), specWith("a", "b")); err == nil {
		t.Fatal("expected hot update failure")
	}
	if wd.cancelCount() != 1 {
		t.Fatalf("watchdog cancelled %d times, want 1", wd.cancelCount())
	}
	if HasBackupState(h.dir) {
		t.Fatal("backup must be restored")
	}
}

func TestWatchdogStartFailureRollsBackBackup(t *testing.T) {
	h, st, _ := newWatchdogHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	st.err = errors.New("watchdog boom")
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err == nil {
		t.Fatal("expected watchdog start failure")
	}
	if HasBackupState(h.dir) {
		t.Fatal("orphan backup state must be rolled back")
	}
	if _, err := os.Stat(filepath.Join(h.dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan .bak must be removed: %v", err)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("original config must survive, got %q", got)
	}
	if h.adapter.Status().LastError == "" {
		t.Fatal("lastError must report the watchdog failure")
	}
	if len(h.starter.calls) != 0 {
		t.Fatal("must not start ProxiFyre when the watchdog cannot start")
	}
}

func TestUnexpectedExitCancelsWatchdog(t *testing.T) {
	h, _, wd := newWatchdogHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	h.starter.last().crash()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !h.adapter.Status().Running && wd.cancelCount() == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if h.adapter.Status().Running {
		t.Fatal("adapter must converge to stopped")
	}
	if wd.cancelCount() != 1 {
		t.Fatalf("watchdog cancelled %d times, want 1", wd.cancelCount())
	}
	if HasBackupState(h.dir) {
		t.Fatal("backup must be restored")
	}
}

func TestRunWatchdogRejectsInvalidArguments(t *testing.T) {
	dir := t.TempDir()
	if err := RunWatchdog(0, dir, nil); err == nil {
		t.Fatal("expected error for pid 0")
	}
	if err := RunWatchdog(uint32(os.Getpid()), "   ", nil); err == nil {
		t.Fatal("expected error for blank config dir")
	}
	if err := RunWatchdog(uint32(os.Getpid()), "relative/dir", nil); err == nil {
		t.Fatal("expected error for relative config dir")
	}
}

func TestRunWatchdogNormalCancelDoesNotTouchFiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ConfigFileName)
	const original = "{\"orig\":true}"
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := BeginBackup(dir, time.Now()); err != nil {
		t.Fatalf("BeginBackup: %v", err)
	}
	if err := WriteConfigAtomic(dir, []byte("DIRTY")); err != nil {
		t.Fatalf("dirty write: %v", err)
	}

	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, "CANCEL\n")
		_ = pw.Close()
	}()

	done := make(chan error, 1)
	go func() { done <- RunWatchdog(uint32(os.Getpid()), dir, pr) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWatchdog: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not return on cancel")
	}

	if !HasBackupState(dir) {
		t.Fatal("normal cancel must not touch the backup state")
	}
	if got := mustRead(t, cfgPath); got != "DIRTY" {
		t.Fatalf("normal cancel must not restore the config, got %q", got)
	}
}

// ---------------------------------------------------------------- 真實進程整合測試

const (
	watchdogHelperEnv = "PM_WATCHDOG_HELPER"
	watchdogModeEnv   = "PM_WATCHDOG_MODE"
	watchdogDirEnv    = "PM_WATCHDOG_DIR"
	watchdogReadyName = "ready.json"
	watchdogDoneName  = "done.txt"
)

type watchdogReady struct {
	ProxifyrePID uint32 `json:"proxifyre_pid"`
	WatchdogPID  uint32 `json:"watchdog_pid"`
}

func testExePath() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

func capturingWatchdogStarter(pidOut *uint32) WatchdogStarter {
	base := NewCommandWatchdogStarter(
		testExePath(),
		[]string{"-test.run=^TestWatchdogHelperProcess$", "--"},
		[]string{watchdogHelperEnv + "=1", watchdogModeEnv + "=watchdog"},
	)
	return func(parentPID uint32, configDir string) (WatchdogHandle, error) {
		h, err := base(parentPID, configDir)
		if err != nil {
			return nil, err
		}
		if cw, ok := h.(*commandWatchdog); ok && cw.cmd.Process != nil {
			*pidOut = uint32(cw.cmd.Process.Pid)
		}
		return h, nil
	}
}

func runWatchdogChild() int {
	var pid uint32
	var dir string
	args := os.Args
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case WatchdogParentPIDFlag:
			if i+1 < len(args) {
				if v, err := strconv.ParseUint(args[i+1], 10, 32); err == nil {
					pid = uint32(v)
				}
				i++
			}
		case WatchdogConfigDirFlag:
			if i+1 < len(args) {
				dir = args[i+1]
				i++
			}
		}
	}
	if err := RunWatchdog(pid, dir, os.Stdin); err != nil {
		return 7
	}
	return 0
}

func runWatchdogParent(cleanStop bool) int {
	dir := os.Getenv(watchdogDirEnv)
	if dir == "" {
		return 9
	}
	var watchdogPID uint32
	adapter := NewProxiFyreAdapter(ProxiFyreOptions{
		ExePathProvider: func() string { return filepath.Join(dir, "ProxiFyre.exe") },
		SearchPaths:     []string{filepath.Join(dir, "nope.exe")},
		IsAdmin:         func() bool { return true },
		DriverChecker:   func() DriverStatus { return DriverStatus{Installed: true, Detail: "ok"} },
		ServiceConflictChecker: func() bool { return false },
		Starter: func(cfg jobrunner.LaunchConfig) (ProcessHandle, error) {
			return jobrunner.Start(jobrunner.LaunchConfig{
				Command:       []string{testExePath(), "-test.run=^TestWatchdogHelperProcess$"},
				Dir:           cfg.Dir,
				SkipEnvProxy:  true,
				SkipArgExpand: true,
				Env: map[string]string{
					watchdogHelperEnv: "1",
					watchdogModeEnv:   "fake-proxifyre",
				},
			})
		},
		Clock:            time.Now,
		StartupCheckWait: -1,
		WatchInterval:    -1,
		WatchdogStarter:  capturingWatchdogStarter(&watchdogPID),
		SelfPID:          func() uint32 { return uint32(os.Getpid()) },
	})

	st, err := adapter.Apply(context.Background(), specWith("app"))
	if err != nil {
		return 10
	}
	ready := watchdogReady{ProxifyrePID: st.PID, WatchdogPID: watchdogPID}
	buf, err := json.Marshal(ready)
	if err != nil {
		return 11
	}
	if err := os.WriteFile(filepath.Join(dir, watchdogReadyName), buf, 0o644); err != nil {
		return 12
	}
	if cleanStop {
		if err := adapter.Stop(context.Background()); err != nil {
			return 13
		}
		if err := os.WriteFile(filepath.Join(dir, watchdogDoneName), []byte("ok"), 0o644); err != nil {
			return 14
		}
		return 0
	}
	// 以長睡眠維持存活（select{} 會觸發 Go runtime 的 deadlock 偵測而提前退出）。
	time.Sleep(120 * time.Second)
	return 0
}

func TestWatchdogHelperProcess(t *testing.T) {
	if os.Getenv(watchdogHelperEnv) != "1" {
		return
	}
	switch os.Getenv(watchdogModeEnv) {
	case "fake-proxifyre":
		time.Sleep(120 * time.Second)
	case "watchdog":
		os.Exit(runWatchdogChild())
	case "parent":
		os.Exit(runWatchdogParent(false))
	case "parent-clean":
		os.Exit(runWatchdogParent(true))
	}
	os.Exit(0)
}

// pidTerminated 統一委派給 pidTerminatedWithin，避免兩套輪詢邏輯漂移。
func pidTerminated(pid uint32) bool { return pidTerminatedWithin(pid, 3*time.Second) }

func seedWatchdogDir(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	original := "{\"logLevel\":\"All\",\"proxies\":[]}"
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(original), 0o644); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ProxiFyre.exe"), []byte("MZ"), 0o644); err != nil {
		t.Fatalf("seed exe: %v", err)
	}
	return dir, original
}

func startWatchdogParent(t *testing.T, dir, mode string) (*exec.Cmd, watchdogReady) {
	t.Helper()
	cmd := exec.Command(testExePath(), "-test.run=^TestWatchdogHelperProcess$")
	cmd.Env = append(os.Environ(),
		watchdogHelperEnv+"=1",
		watchdogModeEnv+"="+mode,
		watchdogDirEnv+"="+dir,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start parent: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	readyPath := filepath.Join(dir, watchdogReadyName)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(readyPath)
		if err == nil {
			var ready watchdogReady
			if err := json.Unmarshal(raw, &ready); err != nil {
				t.Fatalf("parse ready: %v", err)
			}
			if ready.ProxifyrePID == 0 || ready.WatchdogPID == 0 {
				t.Fatalf("ready file missing pids: %+v", ready)
			}
			return cmd, ready
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("parent never became ready")
	return nil, watchdogReady{}
}

func TestHardKillParentRestoresBackupAndLeavesZeroResiduals(t *testing.T) {
	dir, original := seedWatchdogDir(t)
	cmd, ready := startWatchdogParent(t, dir, "parent")

	if got := mustRead(t, filepath.Join(dir, ConfigFileName)); got == original {
		t.Fatal("config must be rewritten while running")
	}
	if !HasBackupState(dir) {
		t.Fatal("backup state must exist while running")
	}

	// 真實 OS 級強殺父進程（TerminateProcess），不留任何收尾機會。
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("OpenProcess: %v", err)
	}
	killErr := windows.TerminateProcess(h, 1)
	windows.CloseHandle(h)
	if killErr != nil && !pidTerminatedQuick(uint32(cmd.Process.Pid)) {
		t.Fatalf("TerminateProcess: %v", killErr)
	}

	for _, pid := range []uint32{uint32(cmd.Process.Pid), ready.ProxifyrePID, ready.WatchdogPID} {
		if !pidTerminated(pid) {
			t.Fatalf("pid %d survived the hard kill (zero-residual violated)", pid)
		}
	}

	if got := mustRead(t, filepath.Join(dir, ConfigFileName)); got != original {
		t.Fatalf("config not restored: %q", got)
	}
	if HasBackupState(dir) {
		t.Fatal("state file must be removed")
	}
	if _, err := os.Stat(filepath.Join(dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup file must be removed: %v", err)
	}
}

func TestWatchdogCleanStopLeavesZeroResiduals(t *testing.T) {
	dir, original := seedWatchdogDir(t)
	cmd, ready := startWatchdogParent(t, dir, "parent-clean")

	donePath := filepath.Join(dir, watchdogDoneName)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(donePath); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(donePath); err != nil {
		t.Fatalf("parent never completed a clean stop: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("parent exited with error: %v", err)
	}

	// 看門狗與假 ProxiFyre 必須在 2 秒內乾淨退出。
	if !pidTerminatedWithin(ready.WatchdogPID, 2*time.Second) {
		t.Fatalf("watchdog pid %d still alive after clean stop", ready.WatchdogPID)
	}
	if !pidTerminatedWithin(ready.ProxifyrePID, 2*time.Second) {
		t.Fatalf("proxifyre pid %d still alive after clean stop", ready.ProxifyrePID)
	}
	if got := mustRead(t, filepath.Join(dir, ConfigFileName)); got != original {
		t.Fatalf("config not restored after clean stop: %q", got)
	}
	if HasBackupState(dir) {
		t.Fatal("state file must be removed after clean stop")
	}
	if _, err := os.Stat(filepath.Join(dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup file must be removed: %v", err)
	}
	if strings.TrimSpace(mustRead(t, donePath)) != "ok" {
		t.Fatal("unexpected done marker")
	}
}

func pidTerminatedWithin(pid uint32, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if pidTerminatedQuick(pid) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func pidTerminatedQuick(pid uint32) bool {
	if pid == 0 {
		return true
	}
	const queryLimited = 0x1000
	h, err := windows.OpenProcess(queryLimited|windows.SYNCHRONIZE, false, pid)
	if err != nil || h == 0 {
		return true
	}
	defer windows.CloseHandle(h)
	rc, _ := windows.WaitForSingleObject(h, 0)
	return rc == windows.WAIT_OBJECT_0
}

// TestRunWatchdogNormalCancelConvergesWithoutLeak 回歸「正常取消後看門狗必須立刻收斂」：
// 舊實作在取消路徑直接返回，父進程 waiter goroutine 會永遠阻塞在 INFINITE 等待並
// 握著行程句柄；此測試以 goroutine 數量回落到基線作為零洩漏的證據。
func TestRunWatchdogNormalCancelConvergesWithoutLeak(t *testing.T) {
	dir := t.TempDir()
	base := runtime.NumGoroutine()

	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, "CANCEL\n")
		_ = pw.Close()
	}()

	done := make(chan error, 1)
	go func() { done <- RunWatchdog(uint32(os.Getpid()), dir, pr) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWatchdog: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not return on cancel")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= base {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after normal cancel: %d -> %d", base, runtime.NumGoroutine())
}
