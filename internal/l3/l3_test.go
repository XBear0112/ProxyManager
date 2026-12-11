//go:build windows

package l3

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/profile"
)

type fakeProc struct {
	mu      sync.Mutex
	pid     uint32
	exited  bool
	closed  bool
	waitErr error
}

func (f *fakeProc) RootPID() uint32 { return f.pid }

func (f *fakeProc) WaitExit(timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		f.mu.Lock()
		e := f.exited
		we := f.waitErr
		f.mu.Unlock()
		if we != nil {
			return false, we
		}
		if e {
			return true, nil
		}
		if timeout <= 0 || !time.Now().Before(deadline) {
			return false, nil
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *fakeProc) Close() error {
	f.mu.Lock()
	f.closed = true
	f.exited = true
	f.mu.Unlock()
	return nil
}

func (f *fakeProc) failWait(err error) {
	f.mu.Lock()
	f.waitErr = err
	f.mu.Unlock()
}

func (f *fakeProc) crash() {
	f.mu.Lock()
	f.exited = true
	f.mu.Unlock()
}

type fakeStarter struct {
	mu              sync.Mutex
	calls           []jobrunner.LaunchConfig
	procs           []*fakeProc
	fail            bool
	failFromCall    int
	exitImmediately bool
}

func (s *fakeStarter) start(cfg jobrunner.LaunchConfig) (ProcessHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, cfg)
	if s.fail || (s.failFromCall > 0 && len(s.calls) >= s.failFromCall) {
		return nil, errors.New("fake start failure")
	}
	p := &fakeProc{pid: uint32(4000 + len(s.calls)), exited: s.exitImmediately}
	s.procs = append(s.procs, p)
	return p, nil
}

func (s *fakeStarter) last() *fakeProc {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.procs) == 0 {
		return nil
	}
	return s.procs[len(s.procs)-1]
}

func (s *fakeStarter) cfgAt(i int) jobrunner.LaunchConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[i]
}

type harness struct {
	dir      string
	exePath  string
	starter  *fakeStarter
	adapter  *ProxiFyreAdapter
	admin    bool
	driver   DriverStatus
	conflict bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "ProxiFyre.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	h := &harness{
		dir:     dir,
		exePath: exe,
		starter: &fakeStarter{},
		admin:   true,
		driver:  DriverStatus{Installed: true, Running: true, Detail: "ok"},
	}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h.adapter = NewProxiFyreAdapter(ProxiFyreOptions{
		ExePathProvider:        func() string { return h.exePath },
		SearchPaths:            []string{filepath.Join(dir, "nope.exe")},
		IsAdmin:                func() bool { return h.admin },
		DriverChecker:          func() DriverStatus { return h.driver },
		ServiceConflictChecker: func() bool { return h.conflict },
		Starter:                h.starter.start,
		Clock:                  func() time.Time { return clock },
		StartupCheckWait:       -1,
		WatchInterval:          5 * time.Millisecond,
	})
	return h
}

func specWith(ids ...string) SessionSpec {
	rules := make([]Rule, 0, len(ids))
	for _, id := range ids {
		rules = append(rules, Rule{
			AppID:         id,
			AppName:       strings.ToUpper(id),
			ExePath:       "C:/apps/" + id + ".exe",
			ProxyHost:     "127.0.0.1",
			ProxyPort:     1080,
			ProxyUsername: "u",
			ProxyPassword: "s3cr3t",
		})
	}
	return SessionSpec{Rules: rules, BypassLAN: true, LogLevel: "Info"}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestBuildAppNames_OrderDedupAndValidation(t *testing.T) {
	got, err := BuildAppNames("C:/apps/Game.exe", []string{"  C:/dl/ ", "c:/DL", "C:/other"})
	if err != nil {
		t.Fatalf("BuildAppNames: %v", err)
	}
	want := []string{"Game.exe", filepath.Clean("C:/dl"), filepath.Clean("C:/other")}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"   ", ".", "..", "\\", "/"} {
		if _, err := BuildAppNames(bad, nil); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for %q, got %v", bad, err)
		}
	}
}

func TestBuildProxiFyreConfig_DeterministicAndValidated(t *testing.T) {
	if _, _, err := BuildProxiFyreConfig(SessionSpec{}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for empty rules, got %v", err)
	}
	if _, _, err := BuildProxiFyreConfig(SessionSpec{Rules: []Rule{{AppID: "a", ExePath: "x.exe", ProxyHost: "h", ProxyPort: 1}}, LogLevel: "Verbose"}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected log level error, got %v", err)
	}
	for _, r := range []Rule{
		{AppID: "  ", ExePath: "x.exe", ProxyHost: "h", ProxyPort: 1},
		{AppID: "a", ExePath: "  ", ProxyHost: "h", ProxyPort: 1},
		{AppID: "a", ExePath: "x.exe", ProxyHost: "  ", ProxyPort: 1},
		{AppID: "a", ExePath: "x.exe", ProxyHost: "h", ProxyPort: 0},
		{AppID: "a", ExePath: "x.exe", ProxyHost: "h", ProxyPort: 65536},
	} {
		if _, _, err := BuildProxiFyreConfig(SessionSpec{Rules: []Rule{r}}); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for %+v, got %v", r, err)
		}
	}
	dup := SessionSpec{Rules: []Rule{
		{AppID: "a", ExePath: "x.exe", ProxyHost: "h", ProxyPort: 1},
		{AppID: " a ", ExePath: "y.exe", ProxyHost: "h", ProxyPort: 2},
	}}
	if _, _, err := BuildProxiFyreConfig(dup); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected duplicate app id error, got %v", err)
	}

	spec := SessionSpec{
		Rules: []Rule{
			{AppID: "b", AppName: "B", ExePath: "C:/b.exe", ProxyHost: "::1", ProxyPort: 1080, ProxyUsername: "u", ProxyPassword: "p"},
			{AppID: "a", AppName: "A", ExePath: "C:/a.exe", ProxyHost: "127.0.0.1", ProxyPort: 7897},
		},
		BypassLAN: true,
	}
	cfg, summaries, err := BuildProxiFyreConfig(spec)
	if err != nil {
		t.Fatalf("BuildProxiFyreConfig: %v", err)
	}
	first, _ := MarshalProxiFyreConfig(cfg)
	for i := 0; i < 50; i++ {
		again, againSum, err := BuildProxiFyreConfig(spec)
		if err != nil {
			t.Fatalf("rebuild: %v", err)
		}
		b, _ := MarshalProxiFyreConfig(again)
		if string(first) != string(b) {
			t.Fatalf("non-deterministic output at iteration %d", i)
		}
		if len(againSum) != len(summaries) {
			t.Fatalf("summary mismatch")
		}
	}
	if len(cfg.Proxies) != 2 || cfg.Proxies[0].AppNames[0] != "a.exe" || cfg.Proxies[1].AppNames[0] != "b.exe" {
		t.Fatalf("rules not sorted by AppID: %+v", cfg.Proxies)
	}
	if cfg.Proxies[0].Socks5ProxyEndpoint != "127.0.0.1:7897" || cfg.Proxies[1].Socks5ProxyEndpoint != "[::1]:1080" {
		t.Fatalf("unexpected endpoints: %+v", cfg.Proxies)
	}
	if cfg.LogLevel != profile.DefaultL3LogLevel || !cfg.BypassLan {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if summaries[1].ProxyDisplay != "socks5://[::1]:1080" {
		t.Fatalf("unexpected proxy display %q", summaries[1].ProxyDisplay)
	}
	if strings.Contains(summaries[0].ProxyDisplay, "@") {
		t.Fatalf("summary must not contain credentials: %q", summaries[0].ProxyDisplay)
	}
}

func TestMarshalProxiFyreConfig_ShapeAndTrailingNewline(t *testing.T) {
	cfg, _, err := BuildProxiFyreConfig(specWith("a"))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	buf, err := MarshalProxiFyreConfig(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.HasSuffix(string(buf), "\n") {
		t.Fatalf("missing trailing newline: %q", string(buf))
	}
	var raw map[string]any
	if err := json.Unmarshal(buf, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	proxies, ok := raw["proxies"].([]any)
	if !ok || len(proxies) != 1 {
		t.Fatalf("unexpected proxies: %v", raw["proxies"])
	}
	p := proxies[0].(map[string]any)
	if p["socks5Transport"] != "TCP" {
		t.Fatalf("socks5Transport = %v", p["socks5Transport"])
	}
	if p["socks5ProxyEndpoint"] != "127.0.0.1:1080" {
		t.Fatalf("endpoint = %v", p["socks5ProxyEndpoint"])
	}
	if raw["logLevel"] != "Info" || raw["bypassLan"] != true {
		t.Fatalf("unexpected header: %v", raw)
	}
}

func TestBackupLifecycle(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := RestoreBackup(dir); err != nil {
		t.Fatalf("restore without state must be a no-op: %v", err)
	}
	if HasBackupState(dir) {
		t.Fatalf("unexpected state file")
	}

	cfgPath := filepath.Join(dir, ConfigFileName)
	const original = "{\"logLevel\":\"All\"}"
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	st, err := BeginBackup(dir, now)
	if err != nil || !st.ExistedBefore {
		t.Fatalf("BeginBackup = %+v, %v", st, err)
	}
	if !HasBackupState(dir) {
		t.Fatalf("state file missing")
	}
	if _, err := BeginBackup(dir, now); !errors.Is(err, ErrOrphanBackup) {
		t.Fatalf("expected ErrOrphanBackup, got %v", err)
	}
	if got := mustRead(t, filepath.Join(dir, BackupFileName)); got != original {
		t.Fatalf("orphan protection violated, backup = %q", got)
	}

	if err := WriteConfigAtomic(dir, []byte("NEW")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := mustRead(t, cfgPath); got != "NEW" {
		t.Fatalf("config not written: %q", got)
	}
	if err := RestoreBackup(dir); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("restore mismatch: %q", got)
	}
	if HasBackupState(dir) {
		t.Fatalf("state not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup not removed: %v", err)
	}

	dir2 := t.TempDir()
	st2, err := BeginBackup(dir2, now)
	if err != nil || st2.ExistedBefore {
		t.Fatalf("BeginBackup(no config) = %+v, %v", st2, err)
	}
	if err := WriteConfigAtomic(dir2, []byte("X")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := RestoreBackup(dir2); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, ConfigFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config must be removed: %v", err)
	}
	if HasBackupState(dir2) {
		t.Fatalf("state not removed")
	}
}

func TestApplyPreconditions(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		prepare func(*harness)
		want    error
	}{
		{"not elevated", func(h *harness) { h.admin = false }, ErrNotElevated},
		{"exe missing", func(h *harness) { h.exePath = filepath.Join(h.dir, "gone.exe") }, ErrExeNotFound},
		{"driver missing", func(h *harness) { h.driver = DriverStatus{} }, ErrDriverMissing},
		{"service conflict", func(h *harness) { h.conflict = true }, ErrServiceConflict},
		{"orphan backup", func(h *harness) {
			if _, err := BeginBackup(h.dir, now); err != nil {
				t.Fatalf("seed orphan: %v", err)
			}
		}, ErrOrphanBackup},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.prepare(h)
			_, err := h.adapter.Apply(context.Background(), specWith("a"))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Apply error = %v, want %v", err, tc.want)
			}
			if h.adapter.Status().Running {
				t.Fatalf("must stay stopped")
			}
			if _, statErr := os.Stat(filepath.Join(h.dir, ConfigFileName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failed preflight must not write config: %v", statErr)
			}
			if len(h.starter.calls) != 0 {
				t.Fatalf("must not start a process")
			}
		})
	}
}

func TestApplyStartsProxiFyreHidden(t *testing.T) {
	h := newHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !h.starter.cfgAt(0).HideWindow {
		t.Fatalf("ProxiFyre must be started with HideWindow=true, got %+v", h.starter.cfgAt(0))
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestApplyStartFailureRestoresOriginal(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	if err := os.WriteFile(filepath.Join(h.dir, ConfigFileName), []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	h.starter.fail = true
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err == nil {
		t.Fatalf("expected start failure")
	}
	if got := mustRead(t, filepath.Join(h.dir, ConfigFileName)); got != original {
		t.Fatalf("original config not restored: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be cleaned up")
	}
	if _, err := os.Stat(filepath.Join(h.dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup must be cleaned up: %v", err)
	}
	st := h.adapter.Status()
	if st.Running || st.LastError == "" {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestApplyStartupExitRestoresOriginal(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	if err := os.WriteFile(filepath.Join(h.dir, ConfigFileName), []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	h.starter.exitImmediately = true
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err == nil {
		t.Fatalf("expected immediate-exit failure")
	}
	if got := mustRead(t, filepath.Join(h.dir, ConfigFileName)); got != original {
		t.Fatalf("original config not restored: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be cleaned up")
	}
	if h.adapter.Status().Running {
		t.Fatalf("must stay stopped")
	}
}

func TestHotUpdateKeepsOriginalBackup(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a", "b")); err != nil {
		t.Fatalf("hot update: %v", err)
	}
	if got := mustRead(t, filepath.Join(h.dir, BackupFileName)); got != original {
		t.Fatalf("hot update must keep original backup, got %q", got)
	}
	var cfg ProxiFyreConfig
	if err := json.Unmarshal([]byte(mustRead(t, cfgPath)), &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	if len(cfg.Proxies) != 2 {
		t.Fatalf("expected 2 proxies after hot update, got %d", len(cfg.Proxies))
	}
	if st := h.adapter.Status(); !st.Running || len(st.ActiveRules) != 2 {
		t.Fatalf("unexpected status %+v", st)
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("stop must restore original config, got %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be removed after stop")
	}
	if h.adapter.Status().Running {
		t.Fatalf("must be stopped")
	}
}

func TestUnexpectedExitRestoresBackup(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	h.starter.last().crash()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !h.adapter.Status().Running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := h.adapter.Status()
	if st.Running {
		t.Fatalf("watcher did not clear running state")
	}
	if !strings.Contains(st.LastError, "unexpectedly") {
		t.Fatalf("unexpected LastError %q", st.LastError)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("backup not restored after crash: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be removed")
	}
}

func TestRecoverBackup(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := BeginBackup(h.dir, now); err != nil {
		t.Fatalf("seed backup: %v", err)
	}
	if err := WriteConfigAtomic(h.dir, []byte("DIRTY")); err != nil {
		t.Fatalf("dirty write: %v", err)
	}
	if err := h.adapter.RecoverBackup(); err != nil {
		t.Fatalf("RecoverBackup: %v", err)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("recover mismatch: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be removed")
	}

	h2 := newHarness(t)
	if _, err := h2.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := h2.adapter.RecoverBackup(); !errors.Is(err, ErrBackupInUse) {
		t.Fatalf("expected ErrBackupInUse, got %v", err)
	}
	if err := h2.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}

	h3 := newHarness(t)
	h3.exePath = filepath.Join(h3.dir, "gone.exe")
	if err := h3.adapter.RecoverBackup(); !errors.Is(err, ErrExeNotFound) {
		t.Fatalf("expected ErrExeNotFound, got %v", err)
	}
}

func TestNoPasswordLeak(t *testing.T) {
	h := newHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	st := h.adapter.Status()
	buf, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if strings.Contains(string(buf), "s3cr3t") || strings.Contains(string(buf), "password") {
		t.Fatalf("status leaked credentials: %s", buf)
	}
	ruleBuf, err := json.Marshal(specWith("a").Rules[0])
	if err != nil {
		t.Fatalf("marshal rule: %v", err)
	}
	if strings.Contains(string(ruleBuf), "s3cr3t") {
		t.Fatalf("rule JSON leaked password: %s", ruleBuf)
	}
	rep := h.adapter.Preflight(context.Background())
	repBuf, _ := json.Marshal(rep)
	if strings.Contains(string(repBuf), "s3cr3t") {
		t.Fatalf("preflight leaked password: %s", repBuf)
	}
	if rep.Issues == nil {
		t.Fatalf("Issues must be non-nil")
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if st := h.adapter.Status(); st.ActiveRules == nil {
		t.Fatalf("ActiveRules must be non-nil")
	}
}

func TestConcurrentStatusAndStop(t *testing.T) {
	h := newHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				st := h.adapter.Status()
				if st.ActiveRules == nil {
					t.Errorf("ActiveRules must be non-nil")
					return
				}
				_ = h.adapter.Preflight(context.Background())
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.adapter.Stop(context.Background()); err != nil {
				t.Errorf("stop: %v", err)
			}
		}()
	}
	wg.Wait()
	if h.adapter.Status().Running {
		t.Fatalf("must be stopped")
	}
	if HasBackupState(h.dir) {
		t.Fatalf("no backup state may remain")
	}
}
func TestApplyLaunchConfig(t *testing.T) {
	h := newHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cfg := h.starter.cfgAt(0)
	if len(cfg.Command) != 1 || cfg.Command[0] != h.exePath {
		t.Fatalf("unexpected command %v", cfg.Command)
	}
	if cfg.Dir != h.dir {
		t.Fatalf("Dir = %q, want %q", cfg.Dir, h.dir)
	}
	if !cfg.SkipEnvProxy || !cfg.SkipArgExpand {
		t.Fatalf("SkipEnvProxy/SkipArgExpand must be true: %+v", cfg)
	}
	if cfg.ProxyURL != "" || len(cfg.Env) != 0 {
		t.Fatalf("must not inject proxy env: %+v", cfg)
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestApplyStopWithoutPreexistingConfig(t *testing.T) {
	h := newHarness(t)
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, ConfigFileName)); err != nil {
		t.Fatalf("config must exist while running: %v", err)
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	for _, name := range []string{ConfigFileName, BackupFileName, BackupStateFileName} {
		if _, err := os.Stat(filepath.Join(h.dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s must be removed, err = %v", name, err)
		}
	}
	if h.adapter.Status().Running {
		t.Fatalf("must be stopped")
	}
}

func TestHotUpdateStarterFailureRestoresOriginal(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	h.starter.failFromCall = 2
	if _, err := h.adapter.Apply(context.Background(), specWith("a", "b")); err == nil {
		t.Fatalf("expected hot update start failure")
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("original config not restored: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be cleaned up")
	}
	if _, err := os.Stat(filepath.Join(h.dir, BackupFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup must be cleaned up: %v", err)
	}
	st := h.adapter.Status()
	if st.Running || st.LastError == "" {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestPreflightFallsBackToSearchPaths(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "ProxiFyre.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	starter := &fakeStarter{}
	a := NewProxiFyreAdapter(ProxiFyreOptions{
		ExePathProvider:        func() string { return "   " },
		SearchPaths:            []string{filepath.Join(dir, "missing.exe"), exe},
		IsAdmin:                func() bool { return true },
		DriverChecker:          func() DriverStatus { return DriverStatus{Installed: true, Detail: "ok"} },
		ServiceConflictChecker: func() bool { return false },
		Starter:                starter.start,
		StartupCheckWait:       -1,
		WatchInterval:          -1,
	})
	rep := a.Preflight(context.Background())
	if !rep.ExeFound || rep.ExePath != exe {
		t.Fatalf("search path fallback failed: %+v", rep)
	}
	if rep.ConfigPath != filepath.Join(dir, ConfigFileName) {
		t.Fatalf("unexpected ConfigPath %q", rep.ConfigPath)
	}
	if !rep.Ready || len(rep.Issues) != 0 {
		t.Fatalf("expected ready report, got %+v", rep)
	}
}

func TestWaitExitErrorRestoresBackup(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	h.starter.last().failWait(errors.New("wait boom"))

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !h.adapter.Status().Running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := h.adapter.Status()
	if st.Running {
		t.Fatalf("watcher must clear running state on WaitExit error")
	}
	if st.LastError == "" || !strings.Contains(st.LastError, "wait failed") {
		t.Fatalf("unexpected LastError %q", st.LastError)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("backup not restored: %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("state must be removed")
	}
}

func TestConcurrentHotUpdateAndCrashKeepsOriginal(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.starter.last().crash()
	}()
	go func() {
		defer wg.Done()
		_, _ = h.adapter.Apply(context.Background(), specWith("a", "b"))
	}()
	wg.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !h.adapter.Status().Running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := h.adapter.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := mustRead(t, cfgPath); got != original {
		t.Fatalf("original config must survive concurrent hot update + crash, got %q", got)
	}
	if HasBackupState(h.dir) {
		t.Fatalf("no backup state may remain")
	}
}

func TestUnexpectedExitReportsRestoreFailure(t *testing.T) {
	h := newHarness(t)
	const original = "{\"orig\":true}"
	cfgPath := filepath.Join(h.dir, ConfigFileName)
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := h.adapter.Apply(context.Background(), specWith("a")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, BackupStateFileName), []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("corrupt state: %v", err)
	}
	h.starter.last().crash()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !h.adapter.Status().Running {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := h.adapter.Status()
	if st.Running {
		t.Fatalf("watcher did not clear running state")
	}
	if !strings.Contains(st.LastError, "restore failed") {
		t.Fatalf("LastError must report restore failure, got %q", st.LastError)
	}
	if strings.Contains(st.LastError, "backup restored") {
		t.Fatalf("must not claim backup restored, got %q", st.LastError)
	}
}
