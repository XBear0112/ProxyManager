package app_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"proxymanager/internal/app"
	"proxymanager/internal/jobrunner"
	"proxymanager/internal/nettable"
	"proxymanager/internal/probe"
	"proxymanager/internal/profile"
	"proxymanager/internal/socksprobe"
)

func newStore(t *testing.T) *profile.Store {
	t.Helper()
	st, err := profile.NewStore(filepath.Join(t.TempDir(), "profiles.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return st
}

type fakeHandle struct {
	pid     uint32
	exitCh  chan struct{}
	exitOne sync.Once

	mu      sync.Mutex
	closes  int
	waitErr error
}

func newFakeHandle(pid uint32) *fakeHandle {
	return &fakeHandle{pid: pid, exitCh: make(chan struct{})}
}

func (h *fakeHandle) RootPID() uint32 { return h.pid }

func (h *fakeHandle) WaitExit(timeout time.Duration) (bool, error) {
	h.mu.Lock()
	err := h.waitErr
	h.mu.Unlock()
	if err != nil {
		return false, err
	}
	if timeout <= 0 {
		timeout = time.Millisecond
	}
	select {
	case <-h.exitCh:
		return true, nil
	case <-time.After(timeout):
		return false, nil
	}
}

func (h *fakeHandle) Close() error {
	h.mu.Lock()
	h.closes++
	h.mu.Unlock()
	h.signalExit()
	return nil
}

func (h *fakeHandle) signalExit() { h.exitOne.Do(func() { close(h.exitCh) }) }

func (h *fakeHandle) closeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closes
}

type fakeStarter struct {
	mu      sync.Mutex
	cfgs    []jobrunner.LaunchConfig
	handles []*fakeHandle
	err     error
}

func (s *fakeStarter) start(cfg jobrunner.LaunchConfig) (app.ProcessHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	s.cfgs = append(s.cfgs, cfg)
	h := newFakeHandle(uint32(1000 + len(s.cfgs)))
	s.handles = append(s.handles, h)
	return h, nil
}

func (s *fakeStarter) last() jobrunner.LaunchConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfgs[len(s.cfgs)-1]
}

func (s *fakeStarter) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cfgs)
}

func (s *fakeStarter) handle(i int) *fakeHandle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[i]
}

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ------------------------------------------------------------------ 1. 基礎

func TestNewServiceRejectsNilStore(t *testing.T) {
	if _, err := app.NewService(nil, app.Options{}); err == nil {
		t.Fatal("expected error for nil store")
	}
}

func TestGetAppInfo(t *testing.T) {
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	info := svc.GetAppInfo()
	if info.Version != "0.1.0-m2" {
		t.Fatalf("version = %q", info.Version)
	}
	if info.DataPath != st.Path() {
		t.Fatalf("data path = %q want %q", info.DataPath, st.Path())
	}
	if info.Platform == "" {
		t.Fatal("platform must not be empty")
	}
}

// ------------------------------------------------------------------ 2. Proxy CRUD

func TestProxyCRUD(t *testing.T) {
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	p1, err := svc.SaveProxy(profile.ProxyProfile{Name: "A", Protocol: profile.ProtocolSOCKS5, Host: "127.0.0.1", Port: 1080})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}
	if !strings.HasPrefix(p1.ID, "proxy-") {
		t.Fatalf("auto id = %q", p1.ID)
	}
	p2, err := svc.SaveProxy(profile.ProxyProfile{Name: "B", Protocol: profile.ProtocolHTTP, Host: "127.0.0.1", Port: 8080})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}
	if p1.ID == p2.ID {
		t.Fatal("auto generated IDs must be unique")
	}

	p1.Name = "A2"
	p1.Port = 1081
	updated, err := svc.SaveProxy(p1)
	if err != nil {
		t.Fatalf("SaveProxy update: %v", err)
	}
	if updated.Name != "A2" || updated.Port != 1081 {
		t.Fatalf("update not applied: %+v", updated)
	}
	if got := len(svc.ListProxies()); got != 2 {
		t.Fatalf("proxy count = %d want 2", got)
	}

	if _, err := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", ProxyID: p1.ID, Mode: profile.ModeL1}); err != nil {
		t.Fatalf("SaveApp: %v", err)
	}
	if err := svc.DeleteProxy(p1.ID); err == nil {
		t.Fatal("expected delete of referenced proxy to fail")
	}
	if _, ok := st.GetProxy(p1.ID); !ok {
		t.Fatal("referenced proxy must survive the failed delete")
	}
	if err := svc.DeleteProxy(p2.ID); err != nil {
		t.Fatalf("DeleteProxy: %v", err)
	}
}

func TestSaveProxyAndAppStampUpdatedAt(t *testing.T) {
	st := newStore(t)
	now := time.Date(2026, 12, 10, 3, 4, 5, 0, time.UTC)
	svc, err := app.NewService(st, app.Options{Clock: fixedClock(now)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	p, err := svc.SaveProxy(profile.ProxyProfile{Name: "A", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}
	if !p.UpdatedAt.Equal(now) {
		t.Fatalf("proxy UpdatedAt = %v want %v", p.UpdatedAt, now)
	}
	a, err := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", Mode: profile.ModeL1})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}
	if !a.UpdatedAt.Equal(now) {
		t.Fatalf("app UpdatedAt = %v want %v", a.UpdatedAt, now)
	}
}

// ------------------------------------------------------------------ 3. SOCKS5 自檢

func TestProxySOCKS5SelfTest(t *testing.T) {
	t.Run("http rejected", func(t *testing.T) {
		st := newStore(t)
		svc, _ := app.NewService(st, app.Options{})
		defer svc.Shutdown(context.Background())

		p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "H", Protocol: profile.ProtocolHTTP, Host: "h", Port: 8080})
		_, err := svc.TestProxySOCKS5(p.ID)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "socks5") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("missing id", func(t *testing.T) {
		st := newStore(t)
		svc, _ := app.NewService(st, app.Options{})
		defer svc.Shutdown(context.Background())
		if _, err := svc.TestProxySOCKS5("nope"); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("tcp ok writes udp", func(t *testing.T) {
		st := newStore(t)
		svc, _ := app.NewService(st, app.Options{
			SocksProber: func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error) {
				return &socksprobe.Result{TCPOK: true, UDPASSOCIATE: true, AuthMethod: "none", LatencyMs: 12}, nil
			},
		})
		defer svc.Shutdown(context.Background())

		p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "S", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1080})
		res, err := svc.TestProxySOCKS5(p.ID)
		if err != nil {
			t.Fatalf("TestProxySOCKS5: %v", err)
		}
		if !res.TCPOK || !res.UDPASSOCIATE {
			t.Fatalf("unexpected result %+v", res)
		}
		saved, ok := st.GetProxy(p.ID)
		if !ok || saved.UDPSupported == nil || !*saved.UDPSupported {
			t.Fatalf("UDPSupported not written back: %+v", saved)
		}
	})

	t.Run("tcp down keeps previous flag", func(t *testing.T) {
		st := newStore(t)
		svc, _ := app.NewService(st, app.Options{
			SocksProber: func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error) {
				return &socksprobe.Result{TCPOK: false, UDPASSOCIATE: false, Detail: "tcp connect failed"}, nil
			},
		})
		defer svc.Shutdown(context.Background())

		no := false
		p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "S", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1080, UDPSupported: &no})
		if _, err := svc.TestProxySOCKS5(p.ID); err != nil {
			t.Fatalf("TestProxySOCKS5: %v", err)
		}
		saved, _ := st.GetProxy(p.ID)
		if saved.UDPSupported == nil || *saved.UDPSupported {
			t.Fatalf("offline node must not be re-marked: %+v", saved)
		}
	})

	t.Run("deleted during probe is not resurrected", func(t *testing.T) {
		st := newStore(t)
		targetID := ""
		svc, _ := app.NewService(st, app.Options{
			SocksProber: func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error) {
				if err := st.DeleteProxy(targetID); err != nil {
					t.Errorf("DeleteProxy during probe: %v", err)
				}
				return &socksprobe.Result{TCPOK: true, UDPASSOCIATE: true}, nil
			},
		})
		defer svc.Shutdown(context.Background())

		p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "S", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1080})
		targetID = p.ID
		if _, err := svc.TestProxySOCKS5(p.ID); err != nil {
			t.Fatalf("TestProxySOCKS5: %v", err)
		}
		if _, ok := st.GetProxy(p.ID); ok {
			t.Fatal("proxy deleted during probe must not be resurrected")
		}
	})
}

// ------------------------------------------------------------------ 4. App CRUD / 選檔

func TestAppCRUDAndPickExecutable(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{})
	defer svc.Shutdown(context.Background())

	a1, err := svc.SaveApp(profile.AppProfile{Name: "app1", ExePath: "C:\\a.exe", Mode: profile.ModeL1})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}
	if !strings.HasPrefix(a1.ID, "app-") {
		t.Fatalf("auto id = %q", a1.ID)
	}
	a1.Name = "app1b"
	if _, err := svc.SaveApp(a1); err != nil {
		t.Fatalf("SaveApp update: %v", err)
	}
	if got := len(svc.ListApps()); got != 1 {
		t.Fatalf("app count = %d want 1", got)
	}
	if err := svc.DeleteApp(a1.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}

	if _, err := svc.PickExecutable(); err == nil {
		t.Fatal("expected error when no file picker configured")
	}

	svc2, _ := app.NewService(st, app.Options{
		FilePicker: func(ctx context.Context) (string, error) { return "C:\\Windows\\notepad.exe", nil },
	})
	defer svc2.Shutdown(context.Background())
	got, err := svc2.PickExecutable()
	if err != nil || got != "C:\\Windows\\notepad.exe" {
		t.Fatalf("PickExecutable = %q, %v", got, err)
	}

	svc3, _ := app.NewService(st, app.Options{
		FilePicker: func(ctx context.Context) (string, error) { return "", nil },
	})
	defer svc3.Shutdown(context.Background())
	got, err = svc3.PickExecutable()
	if err != nil || got != "" {
		t.Fatalf("cancelled pick = %q, %v", got, err)
	}
}

// ------------------------------------------------------------------ 5. 會話

func TestLaunchRejectsUnboundApp(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	svc, _ := app.NewService(st, app.Options{Starter: starter.start})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", Mode: profile.ModeL1})
	if _, err := svc.LaunchApp(a.ID); err == nil {
		t.Fatal("expected error for app without proxy")
	}
	if starter.calls() != 0 {
		t.Fatal("starter must not be called")
	}
}

func TestLaunchAndSessionLifecycle(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	base := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	svc, _ := app.NewService(st, app.Options{Starter: starter.start, Clock: fixedClock(base)})
	defer svc.Shutdown(context.Background())

	p, _ := svc.SaveProxy(profile.ProxyProfile{
		Name: "P", Protocol: profile.ProtocolSOCKS5, Host: "127.0.0.1", Port: 7897,
		Username: "user", Password: "s3cr3t",
	})
	a, _ := svc.SaveApp(profile.AppProfile{
		Name: "app", ExePath: "C:\\app.exe", Args: []string{"--proxy", "{{PROXY_URL}}"},
		WorkDir: "C:\\work", ProxyID: p.ID, Mode: profile.ModeL1,
		NoProxy: "localhost", ExtraEnv: map[string]string{"FOO": "bar"},
	})

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	if !sess.Running || sess.RootPID == 0 {
		t.Fatalf("session = %+v", sess)
	}
	if sess.ProxyDisplay != "socks5://127.0.0.1:7897" {
		t.Fatalf("ProxyDisplay = %q", sess.ProxyDisplay)
	}
	if strings.Contains(sess.ProxyDisplay, "s3cr3t") {
		t.Fatal("ProxyDisplay must never contain the password")
	}

	cfg := starter.last()
	if cfg.ProxyURL != p.URL() {
		t.Fatalf("ProxyURL = %q want %q", cfg.ProxyURL, p.URL())
	}
	if !strings.Contains(cfg.ProxyURL, "s3cr3t") {
		t.Fatal("ProxyURL is expected to carry credentials (test sanity)")
	}
	if cfg.NoProxy != "localhost" || cfg.Dir != "C:\\work" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.Env["FOO"] != "bar" {
		t.Fatalf("env = %+v", cfg.Env)
	}
	if len(cfg.Command) != 3 || cfg.Command[0] != "C:\\app.exe" || cfg.Command[1] != "--proxy" {
		t.Fatalf("command = %+v", cfg.Command)
	}

	// 自然退出
	h := starter.handle(0)
	h.signalExit()
	waitFor(t, func() bool {
		for _, s := range svc.ListSessions() {
			if s.ID == sess.ID && !s.Running && s.ExitedAt != nil {
				return true
			}
		}
		return false
	}, "session marked exited")
	if h.closeCount() != 1 {
		t.Fatalf("handle closes = %d want 1", h.closeCount())
	}

	if n := svc.ClearExitedSessions(); n != 1 {
		t.Fatalf("cleared = %d want 1", n)
	}
	if got := len(svc.ListSessions()); got != 0 {
		t.Fatalf("sessions after clear = %d", got)
	}
}

func TestStopSessionIdempotent(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	svc, _ := app.NewService(st, app.Options{Starter: starter.start})
	defer svc.Shutdown(context.Background())

	p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "P", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1})
	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", ProxyID: p.ID, Mode: profile.ModeL1})
	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}

	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession (2nd): %v", err)
	}
	if got := starter.handle(0).closeCount(); got != 1 {
		t.Fatalf("handle closes = %d want 1", got)
	}
	if err := svc.StopSession("missing"); err == nil {
		t.Fatal("expected error for unknown session")
	}
}

func TestListSessionsDeterministicOrder(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	fixed := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	svc, _ := app.NewService(st, app.Options{Starter: starter.start, Clock: fixedClock(fixed)})
	defer svc.Shutdown(context.Background())

	p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "P", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1})
	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", ProxyID: p.ID, Mode: profile.ModeL1})

	ids := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		s, err := svc.LaunchApp(a.ID)
		if err != nil {
			t.Fatalf("LaunchApp: %v", err)
		}
		ids = append(ids, s.ID)
	}

	first := svc.ListSessions()
	if len(first) != 5 {
		t.Fatalf("sessions = %d", len(first))
	}
	for i := 1; i < len(first); i++ {
		if first[i-1].ID < first[i].ID {
			t.Fatalf("equal StartedAt must fall back to ID desc: %s < %s", first[i-1].ID, first[i].ID)
		}
	}
	for round := 0; round < 10; round++ {
		next := svc.ListSessions()
		for i := range next {
			if next[i].ID != first[i].ID {
				t.Fatalf("order changed between calls: %v vs %v", next, first)
			}
		}
	}
	_ = ids
}

func TestShutdownClosesLiveSessionsAndRejectsNewWork(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	svc, _ := app.NewService(st, app.Options{
		Starter:      starter.start,
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) { return &probe.Report{}, nil },
	})

	p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "P", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1})
	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\a.exe", ProxyID: p.ID, Mode: profile.ModeL1})
	if _, err := svc.LaunchApp(a.ID); err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}

	done := make(chan struct{})
	go func() {
		svc.Shutdown(context.Background())
		svc.Shutdown(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not converge")
	}

	if got := starter.handle(0).closeCount(); got != 1 {
		t.Fatalf("handle closes = %d want 1", got)
	}
	if _, err := svc.LaunchApp(a.ID); err == nil {
		t.Fatal("LaunchApp after shutdown must fail")
	}
	if _, err := svc.RunBypassProbe(app.ProbeRequest{Command: []string{"x.exe"}}); err == nil {
		t.Fatal("RunBypassProbe after shutdown must fail")
	}
}

// ------------------------------------------------------------------ 6. 探測

func TestRunBypassProbeByAppWritesHistory(t *testing.T) {
	st := newStore(t)
	fixed := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	var gotCfg probe.RunConfig
	svc, _ := app.NewService(st, app.Options{
		Clock: fixedClock(fixed),
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			gotCfg = cfg
			return &probe.Report{
				Verdict:          probe.VerdictMixedBypass,
				RecommendedLevel: probe.LevelL3,
				ProbeHits:        3,
				BypassTCP:        []nettable.TCPEntry{},
				Command:          cfg.Command,
			}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	p, _ := svc.SaveProxy(profile.ProxyProfile{Name: "P", Protocol: profile.ProtocolSOCKS5, Host: "h", Port: 1})
	a, _ := svc.SaveApp(profile.AppProfile{
		Name: "app", ExePath: "C:\\a.exe", Args: []string{"-x"}, WorkDir: "C:\\w",
		ProxyID: p.ID, Mode: profile.ModeL1, NoProxy: "localhost", ExtraEnv: map[string]string{"K": "V"},
	})

	rep, err := svc.RunBypassProbe(app.ProbeRequest{AppID: a.ID, DurationSec: 1, PollMs: 20})
	if err != nil {
		t.Fatalf("RunBypassProbe: %v", err)
	}
	if rep.Verdict != probe.VerdictMixedBypass {
		t.Fatalf("verdict = %q", rep.Verdict)
	}
	if gotCfg.Dir != "C:\\w" || gotCfg.NoProxy != "localhost" || gotCfg.Env["K"] != "V" {
		t.Fatalf("cfg = %+v", gotCfg)
	}
	if len(gotCfg.Command) != 2 || gotCfg.Command[0] != "C:\\a.exe" || gotCfg.Command[1] != "-x" {
		t.Fatalf("command = %+v", gotCfg.Command)
	}
	if gotCfg.Duration != time.Second || gotCfg.PollInterval != 20*time.Millisecond {
		t.Fatalf("duration/poll = %v/%v", gotCfg.Duration, gotCfg.PollInterval)
	}

	hist := svc.ListHistory(a.ID)
	if len(hist) != 1 {
		t.Fatalf("history = %d want 1", len(hist))
	}
	e := hist[0]
	if e.Verdict != probe.VerdictMixedBypass || e.RecommendedLevel != probe.LevelL3 || e.ProbeHits != 3 {
		t.Fatalf("entry = %+v", e)
	}
	if !e.Timestamp.Equal(fixed) {
		t.Fatalf("timestamp = %v want %v", e.Timestamp, fixed)
	}
	saved, _ := st.GetApp(a.ID)
	if saved.LastVerdict != probe.VerdictMixedBypass {
		t.Fatalf("LastVerdict = %q", saved.LastVerdict)
	}
}

func TestRunBypassProbeCustomCommand(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			return &probe.Report{Verdict: probe.VerdictProxiedOnly, RecommendedLevel: probe.LevelL1}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	if _, err := svc.RunBypassProbe(app.ProbeRequest{Command: []string{"curl.exe", "-sS", "https://example.com"}}); err != nil {
		t.Fatalf("RunBypassProbe: %v", err)
	}
	hist := svc.ListHistory("")
	if len(hist) != 1 || hist[0].AppID != "" {
		t.Fatalf("history = %+v", hist)
	}
}

func TestRunBypassProbeDefaultsAndBounds(t *testing.T) {
	st := newStore(t)
	var gotCfg probe.RunConfig
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			gotCfg = cfg
			return &probe.Report{Verdict: probe.VerdictNoNetwork, RecommendedLevel: probe.LevelUnknown}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	if _, err := svc.RunBypassProbe(app.ProbeRequest{Command: []string{"x.exe"}}); err != nil {
		t.Fatalf("RunBypassProbe: %v", err)
	}
	if gotCfg.Duration != 3*time.Second || gotCfg.PollInterval != 50*time.Millisecond {
		t.Fatalf("defaults = %v/%v", gotCfg.Duration, gotCfg.PollInterval)
	}

	for _, tc := range []app.ProbeRequest{
		{Command: []string{"x.exe"}, DurationSec: 61},
		{Command: []string{"x.exe"}, DurationSec: -1},
		{Command: []string{"x.exe"}, PollMs: 5},
		{Command: []string{"x.exe"}, PollMs: -1},
		{Command: []string{"x.exe"}, PollMs: 1001},
	} {
		if _, err := svc.RunBypassProbe(tc); err == nil {
			t.Fatalf("expected error for %+v", tc)
		}
	}
	if _, err := svc.RunBypassProbe(app.ProbeRequest{}); err == nil {
		t.Fatal("expected error for empty command")
	}
}

func TestRunBypassProbeSingleInstance(t *testing.T) {
	st := newStore(t)
	started := make(chan struct{})
	release := make(chan struct{})
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			close(started)
			<-release
			return &probe.Report{Verdict: probe.VerdictProxiedOnly, RecommendedLevel: probe.LevelL1}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	req := app.ProbeRequest{Command: []string{"x.exe"}, DurationSec: 1}
	done := make(chan struct{})
	var firstErr error
	go func() {
		_, firstErr = svc.RunBypassProbe(req)
		close(done)
	}()

	<-started
	_, err := svc.RunBypassProbe(req)
	if !errors.Is(err, app.ErrProbeRunning) {
		t.Fatalf("err = %v want ErrProbeRunning", err)
	}
	if err.Error() != "probe already running" {
		t.Fatalf("message = %q", err.Error())
	}
	close(release)
	<-done
	if firstErr != nil {
		t.Fatalf("first probe: %v", firstErr)
	}
}

func TestCancelBypassProbe(t *testing.T) {
	st := newStore(t)
	started := make(chan struct{})
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			close(started)
			<-ctx.Done()
			return &probe.Report{Verdict: probe.VerdictNoNetwork, RecommendedLevel: probe.LevelUnknown}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	if svc.CancelBypassProbe() {
		t.Fatal("cancel without a running probe must return false")
	}

	done := make(chan struct{})
	go func() {
		_, _ = svc.RunBypassProbe(app.ProbeRequest{Command: []string{"x.exe"}, DurationSec: 30})
		close(done)
	}()
	<-started
	if !svc.CancelBypassProbe() {
		t.Fatal("cancel must return true while a probe runs")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled probe did not converge")
	}
	if svc.CancelBypassProbe() {
		t.Fatal("cancel after convergence must return false")
	}
}

func TestGetSystemProxyUsesInjectedReader(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{
		SystemProxyReader: func() probe.SystemProxyStatus {
			return probe.SystemProxyStatus{
				Enabled:   true,
				RawServer: "127.0.0.1:7897",
				Endpoints: []probe.Endpoint{{Host: "127.0.0.1", Port: 7897}},
			}
		},
	})
	defer svc.Shutdown(context.Background())

	got := svc.GetSystemProxy()
	if !got.Enabled || len(got.Endpoints) != 1 || got.Endpoints[0].Port != 7897 {
		t.Fatalf("unexpected status: %+v", got)
	}
}

func TestGetSystemProxyNormalisesNilEndpoints(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{
		SystemProxyReader: func() probe.SystemProxyStatus { return probe.SystemProxyStatus{} },
	})
	defer svc.Shutdown(context.Background())

	if got := svc.GetSystemProxy(); got.Endpoints == nil {
		t.Fatal("endpoints must never be nil")
	}
}

func TestRunBypassProbePassesInjectionModeAndExtraArgs(t *testing.T) {
	st := newStore(t)
	var gotCfg probe.RunConfig
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			gotCfg = cfg
			return &probe.Report{Verdict: probe.VerdictProxiedOnly, RecommendedLevel: probe.LevelL1}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	_, err := svc.RunBypassProbe(app.ProbeRequest{
		Command:       []string{"C:\\app.exe", "-x"},
		InjectionMode: "arg_only",
		ExtraArgs:     []string{"--proxy-server={{PROXY_URL}}", "  "},
	})
	if err != nil {
		t.Fatalf("RunBypassProbe: %v", err)
	}
	if gotCfg.InjectionMode != "arg_only" {
		t.Fatalf("injection mode = %q", gotCfg.InjectionMode)
	}
	if len(gotCfg.Command) != 3 || gotCfg.Command[2] != "--proxy-server={{PROXY_URL}}" {
		t.Fatalf("command = %+v", gotCfg.Command)
	}
}

func TestRunBypassProbeRejectsUnknownInjectionMode(t *testing.T) {
	st := newStore(t)
	called := false
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			called = true
			return &probe.Report{}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	if _, err := svc.RunBypassProbe(app.ProbeRequest{Command: []string{"x.exe"}, InjectionMode: "bogus"}); err == nil {
		t.Fatal("expected error for unknown injection mode")
	}
	if called {
		t.Fatal("prober must not run for an invalid injection mode")
	}
}

// ------------------------------------------------------------------ 7. 原生啟動（SYSTEM）與退出

func TestLaunchAppSystemModeNeedsNoProxy(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	svc, _ := app.NewService(st, app.Options{Starter: starter.start})
	defer svc.Shutdown(context.Background())

	a, err := svc.SaveApp(profile.AppProfile{
		Name: "native", ExePath: "C:\\app.exe", Args: []string{"--proxy", "{{PROXY_URL}}"},
		WorkDir: "C:\\w", Mode: profile.ModeSystem, ExtraEnv: map[string]string{"K": "V"},
	})
	if err != nil {
		t.Fatalf("SaveApp(SYSTEM): %v", err)
	}

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	if !sess.Running || sess.RootPID == 0 {
		t.Fatalf("session = %+v", sess)
	}
	if sess.ProxyName != "系統代理" {
		t.Fatalf("ProxyName = %q", sess.ProxyName)
	}
	if sess.ProxyDisplay != "跟隨 Windows 系統代理" {
		t.Fatalf("ProxyDisplay = %q", sess.ProxyDisplay)
	}

	cfg := starter.last()
	if !cfg.SkipEnvProxy || !cfg.SkipArgExpand {
		t.Fatalf("SYSTEM launch must skip proxy injection and arg expansion: %+v", cfg)
	}
	if cfg.ProxyURL != "" || cfg.NoProxy != "" {
		t.Fatalf("SYSTEM launch must not inject proxy settings: %+v", cfg)
	}
	if cfg.Dir != "C:\\w" || cfg.Env["K"] != "V" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if len(cfg.Command) != 3 || cfg.Command[2] != "{{PROXY_URL}}" {
		t.Fatalf("command = %+v", cfg.Command)
	}
}

func TestLaunchAppRejectsL3(t *testing.T) {
	st := newStore(t)
	starter := &fakeStarter{}
	svc, _ := app.NewService(st, app.Options{Starter: starter.start})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "l3app", ExePath: "C:\\app.exe", Mode: profile.ModeL3})
	_, err := svc.LaunchApp(a.ID)
	if err == nil || !strings.Contains(err.Error(), "M3") {
		t.Fatalf("err = %v, want M3 rejection", err)
	}
	if starter.calls() != 0 {
		t.Fatal("starter must not be called for L3")
	}
}

func TestRequestQuit(t *testing.T) {
	st := newStore(t)
	calls := 0
	svc, _ := app.NewService(st, app.Options{Quitter: func(ctx context.Context) { calls++ }})
	defer svc.Shutdown(context.Background())

	if err := svc.RequestQuit(); err != nil {
		t.Fatalf("RequestQuit: %v", err)
	}
	if calls != 1 {
		t.Fatalf("quitter calls = %d want 1", calls)
	}

	svc2, _ := app.NewService(st, app.Options{})
	defer svc2.Shutdown(context.Background())
	if err := svc2.RequestQuit(); err == nil {
		t.Fatal("expected error when no quitter is configured")
	}
}
