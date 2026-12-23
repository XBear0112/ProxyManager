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
	"proxymanager/internal/l3"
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
	onStart func(jobrunner.LaunchConfig)
}

func (s *fakeStarter) setErr(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *fakeStarter) start(cfg jobrunner.LaunchConfig) (app.ProcessHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onStart != nil {
		s.onStart(cfg)
	}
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
	if info.Version != "1.0.0" {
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


// ------------------------------------------------------------------ 推薦配置套用

func TestApplyProbeRecommendation_L1Env(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{})
	defer svc.Shutdown(context.Background())

	a, err := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\apps\\tool.exe", Args: []string{"-x"}, Mode: profile.ModeSystem})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}
	got, err := svc.ApplyProbeRecommendation(a.ID, probe.Recommendation{
		Mode:            "L1",
		AutoInjectedEnv: []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"},
	})
	if err != nil {
		t.Fatalf("ApplyProbeRecommendation: %v", err)
	}
	if got.Mode != profile.ModeL1 {
		t.Fatalf("mode=%q", got.Mode)
	}
	if len(got.Args) != 1 || got.Args[0] != "-x" {
		t.Fatalf("args must stay untouched: %v", got.Args)
	}
}

func TestApplyProbeRecommendation_L1ArgIdempotent(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\apps\\tool.exe", Mode: profile.ModeSystem})
	rec := probe.Recommendation{Mode: "L1", RecommendedArgs: []string{"--proxy-server={{PROXY_URL}}"}}

	got, err := svc.ApplyProbeRecommendation(a.ID, rec)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(got.Args) != 1 || got.Args[0] != "--proxy-server={{PROXY_URL}}" {
		t.Fatalf("args=%v", got.Args)
	}
	again, err := svc.ApplyProbeRecommendation(a.ID, rec)
	if err != nil {
		t.Fatalf("apply again: %v", err)
	}
	if len(again.Args) != 1 {
		t.Fatalf("must be idempotent, args=%v", again.Args)
	}
}

func TestApplyProbeRecommendation_L3Whitelist(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\apps\\tool.exe", Mode: profile.ModeL1})
	rec := probe.Recommendation{Mode: "L3", RequiresUDP: true, SuggestL3DirWhitelist: true}

	got, err := svc.ApplyProbeRecommendation(a.ID, rec)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(got.L3DirWhitelist) != 1 || got.L3DirWhitelist[0] != filepath.Dir("C:\\apps\\tool.exe") {
		t.Fatalf("whitelist=%v", got.L3DirWhitelist)
	}

	b, _ := svc.SaveApp(profile.AppProfile{
		Name: "app2", ExePath: "C:\\apps\\other.exe", Mode: profile.ModeL1,
		L3DirWhitelist: []string{"D:\\keep"},
	})
	got2, err := svc.ApplyProbeRecommendation(b.ID, rec)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(got2.L3DirWhitelist) != 1 || got2.L3DirWhitelist[0] != "D:\\keep" {
		t.Fatalf("must never overwrite existing whitelist: %v", got2.L3DirWhitelist)
	}
}

func TestApplyProbeRecommendation_SystemAndRejections(t *testing.T) {
	st := newStore(t)
	svc, _ := app.NewService(st, app.Options{})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\apps\\tool.exe", Mode: profile.ModeL1})
	got, err := svc.ApplyProbeRecommendation(a.ID, probe.Recommendation{Mode: "SYSTEM"})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got.Mode != profile.ModeSystem {
		t.Fatalf("mode=%q", got.Mode)
	}

	if _, err := svc.ApplyProbeRecommendation(a.ID, probe.Recommendation{Mode: ""}); err == nil {
		t.Fatal("empty mode must be rejected")
	}
	if _, err := svc.ApplyProbeRecommendation(a.ID, probe.Recommendation{Mode: "L2"}); err == nil {
		t.Fatal("unknown mode must be rejected")
	}
	if _, err := svc.ApplyProbeRecommendation("nope", probe.Recommendation{Mode: "L1"}); err == nil {
		t.Fatal("unknown app must be rejected")
	}
}

func TestRunBypassProbeAutoWritesLastMechanism(t *testing.T) {
	st := newStore(t)
	var gotCfg probe.RunConfig
	svc, _ := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			gotCfg = cfg
			return &probe.Report{
				Verdict:        probe.VerdictProxiedOnly,
				ProxyMechanism: probe.MechanismArg,
				InjectionMode:  probe.InjectAuto,
			}, nil
		},
	})
	defer svc.Shutdown(context.Background())

	a, _ := svc.SaveApp(profile.AppProfile{Name: "app", ExePath: "C:\\apps\\tool.exe", Mode: profile.ModeL1})
	if _, err := svc.RunBypassProbe(app.ProbeRequest{AppID: a.ID, InjectionMode: "auto", DurationSec: 1, PollMs: 20}); err != nil {
		t.Fatalf("RunBypassProbe: %v", err)
	}
	if gotCfg.InjectionMode != "auto" {
		t.Fatalf("cfg mode=%q", gotCfg.InjectionMode)
	}
	saved, _ := st.GetApp(a.ID)
	if saved.LastMechanism != probe.MechanismArg || saved.LastVerdict != probe.VerdictProxiedOnly {
		t.Fatalf("saved=%+v", saved)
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

func TestServiceClearHistory(t *testing.T) {
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	a1, err := svc.SaveApp(profile.AppProfile{
		Name: "A1", ExePath: `C:\a1.exe`, Mode: profile.ModeL1,
		LastVerdict: "DIRECT_BYPASS", LastMechanism: "bypass",
	})
	if err != nil {
		t.Fatalf("SaveApp a1: %v", err)
	}
	a2, err := svc.SaveApp(profile.AppProfile{Name: "A2", ExePath: `C:\a2.exe`, Mode: profile.ModeL1})
	if err != nil {
		t.Fatalf("SaveApp a2: %v", err)
	}
	seed := []profile.ProbeHistoryEntry{
		{ID: "h1", AppID: a1.ID, Verdict: "DIRECT_BYPASS"},
		{ID: "h2", AppID: a2.ID, Verdict: "PROXIED_ONLY"},
		{ID: "h3", AppID: a1.ID, Verdict: "DIRECT_BYPASS"},
		{ID: "h4", AppID: "", Verdict: "NO_NETWORK"},
	}
	for _, e := range seed {
		if err := st.AppendHistory(e); err != nil {
			t.Fatalf("AppendHistory %s: %v", e.ID, err)
		}
	}

	n, err := svc.ClearHistory(a1.ID)
	if err != nil {
		t.Fatalf("ClearHistory(appID): %v", err)
	}
	if n != 2 {
		t.Fatalf("removed by appID = %d, want 2", n)
	}
	rest := svc.ListHistory("")
	if len(rest) != 2 {
		t.Fatalf("remaining = %+v, want 2", rest)
	}
	for _, h := range rest {
		if h.AppID == a1.ID {
			t.Fatalf("a1 entry survived: %+v", h)
		}
	}
	if got := svc.ListHistory(a1.ID); len(got) != 0 {
		t.Fatalf("a1 history must be empty: %+v", got)
	}

	n, err = svc.ClearHistory("")
	if err != nil {
		t.Fatalf("ClearHistory(all): %v", err)
	}
	if n != 2 {
		t.Fatalf("removed all = %d, want 2", n)
	}
	if got := svc.ListHistory(""); got == nil || len(got) != 0 {
		t.Fatalf("history must be empty non-nil: %#v", got)
	}

	n, err = svc.ClearHistory("")
	if n != 0 || err != nil {
		t.Fatalf("second ClearHistory(all) = (%d, %v), want (0, nil)", n, err)
	}

	if got := len(svc.ListApps()); got != 2 {
		t.Fatalf("apps = %d, want 2", got)
	}
	got, ok := st.GetApp(a1.ID)
	if !ok || got.LastVerdict != "DIRECT_BYPASS" || got.LastMechanism != "bypass" {
		t.Fatalf("app verdict/mechanism lost: %+v ok=%v", got, ok)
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

// ------------------------------------------------------------------ 8. L3 接縫（M3）

type l3Recorder struct {
	mu sync.Mutex
	ev []string
}

func (r *l3Recorder) add(name string) {
	r.mu.Lock()
	r.ev = append(r.ev, name)
	r.mu.Unlock()
}

func (r *l3Recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.ev))
	copy(out, r.ev)
	return out
}

func (r *l3Recorder) count(name string) int {
	n := 0
	for _, e := range r.snapshot() {
		if e == name {
			n++
		}
	}
	return n
}

func (r *l3Recorder) indexOf(name string) int {
	for i, e := range r.snapshot() {
		if e == name {
			return i
		}
	}
	return -1
}

type mockL3Backend struct {
	rec *l3Recorder

	mu           sync.Mutex
	applySpecs   []l3.SessionSpec
	stopCalls    int
	recoverCalls int
	running      bool
	pid          uint32
	applyErr     error
	// applyErrStopsBackend 模擬 ProxiFyreAdapter：Apply 失敗時還原備份並停止。
	applyErrStopsBackend bool
	stopErr              error
	recoverErr           error
	preflight            l3.PreflightReport
}

var _ l3.Backend = (*mockL3Backend)(nil)

func newMockL3(rec *l3Recorder) *mockL3Backend {
	return &mockL3Backend{rec: rec, pid: 4000}
}

func (m *mockL3Backend) Name() string { return "mock" }

func (m *mockL3Backend) Preflight(ctx context.Context) l3.PreflightReport {
	m.rec.add("preflight")
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.preflight
}

func (m *mockL3Backend) Apply(ctx context.Context, spec l3.SessionSpec) (l3.Status, error) {
	m.rec.add("apply")
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := l3.SessionSpec{
		Rules:     append([]l3.Rule(nil), spec.Rules...),
		BypassLAN: spec.BypassLAN,
		LogLevel:  spec.LogLevel,
	}
	m.applySpecs = append(m.applySpecs, cp)
	if m.applyErr != nil {
		if m.applyErrStopsBackend {
			m.running = false
		}
		return l3.Status{}, m.applyErr
	}
	// 每次成功套用都重啟後端子進程，因此 PID 遞增（模擬真實熱更新）。
	m.pid++
	m.running = true
	return l3.Status{Backend: "mock", Running: true, PID: m.pid}, nil
}

// setApplyFailure 讓後續 Apply 失敗；backendDies 模擬真實後端還原備份並停止。
func (m *mockL3Backend) setApplyFailure(err error, backendDies bool) {
	m.mu.Lock()
	m.applyErr = err
	m.applyErrStopsBackend = backendDies
	m.mu.Unlock()
}

func (m *mockL3Backend) Stop(ctx context.Context) error {
	m.rec.add("stop")
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopCalls++
	m.running = false
	return m.stopErr
}

func (m *mockL3Backend) Status() l3.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return l3.Status{Backend: "mock", Running: m.running, PID: m.pid}
}

func (m *mockL3Backend) RecoverBackup() error {
	m.rec.add("recover")
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recoverCalls++
	return m.recoverErr
}

func (m *mockL3Backend) applyCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.applySpecs)
}

func (m *mockL3Backend) stopCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopCalls
}

func (m *mockL3Backend) recoverCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recoverCalls
}

func (m *mockL3Backend) lastSpec() l3.SessionSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.applySpecs) == 0 {
		return l3.SessionSpec{}
	}
	return m.applySpecs[len(m.applySpecs)-1]
}

func okProber(rec *l3Recorder) func(context.Context, socksprobe.Config) (*socksprobe.Result, error) {
	return func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error) {
		rec.add("probe")
		return &socksprobe.Result{TCPOK: true, UDPASSOCIATE: true, AuthMethod: "none"}, nil
	}
}

func newL3Svc(t *testing.T, be *mockL3Backend, starter *fakeStarter, prober func(context.Context, socksprobe.Config) (*socksprobe.Result, error)) (*app.Service, *profile.Store) {
	t.Helper()
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{
		L3Backend:    be,
		Starter:      starter.start,
		SocksProber:  prober,
		Clock:        fixedClock(time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)),
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) { return &probe.Report{}, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, st
}

func mustSocks5(t *testing.T, svc *app.Service, name string) profile.ProxyProfile {
	t.Helper()
	p, err := svc.SaveProxy(profile.ProxyProfile{
		Name: name, Protocol: profile.ProtocolSOCKS5,
		Host: "127.0.0.1", Port: 7897, Username: "u", Password: "s3cr3t",
	})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}
	return p
}

func mustL3App(t *testing.T, svc *app.Service, name, exe, proxyID string) profile.AppProfile {
	t.Helper()
	a, err := svc.SaveApp(profile.AppProfile{
		Name: name, ExePath: exe, ProxyID: proxyID, Mode: profile.ModeL3,
		L3DirWhitelist: []string{"C:\\games\\" + name},
	})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}
	return a
}

func TestL3SettingsCRUDAndGuards(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	if got := svc.GetL3Settings(); got.Backend != profile.L3BackendProxiFyre {
		t.Fatalf("default backend = %q", got.Backend)
	}

	saved, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: `C:\\pf\\ProxiFyre.exe`, LogLevel: "Info"})
	if err != nil {
		t.Fatalf("SaveL3Settings: %v", err)
	}
	if saved.ProxiFyrePath != `C:\\pf\\ProxiFyre.exe` || saved.LogLevel != "Info" {
		t.Fatalf("saved = %+v", saved)
	}
	if got := svc.GetL3Settings(); got.LogLevel != "Info" {
		t.Fatalf("GetL3Settings = %+v", got)
	}

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "l3app", `C:\\game.exe`, p.ID)
	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}

	if _, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: `D:\\other\\ProxiFyre.exe`}); err == nil {
		t.Fatal("changing ProxiFyrePath while L3 runs must be rejected")
	}
	if _, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: `C:\\pf\\ProxiFyre.exe`, LogLevel: "Debug"}); err != nil {
		t.Fatalf("same-path save must be allowed: %v", err)
	}

	if err := svc.RecoverL3Backup(); !errors.Is(err, l3.ErrBackupInUse) {
		t.Fatalf("RecoverL3Backup while running = %v, want ErrBackupInUse", err)
	}
	if be.recoverCount() != 0 {
		t.Fatal("backend.RecoverBackup must not be called while L3 runs")
	}

	rep := svc.GetL3Preflight()
	if rep.Issues == nil {
		t.Fatal("preflight issues must never be nil")
	}
	if rec.count("preflight") != 1 {
		t.Fatalf("preflight passthrough calls = %d", rec.count("preflight"))
	}
	st := svc.GetL3Status()
	if st.ActiveRules == nil {
		t.Fatal("status active rules must never be nil")
	}

	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if _, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: `D:\\other\\ProxiFyre.exe`}); err != nil {
		t.Fatalf("path change after stop: %v", err)
	}
	if err := svc.RecoverL3Backup(); err != nil {
		t.Fatalf("RecoverL3Backup: %v", err)
	}
	if be.recoverCount() != 1 {
		t.Fatalf("recover calls = %d want 1", be.recoverCount())
	}
}

func TestL3RequiresLiveSocks5UDP(t *testing.T) {
	newCase := func(t *testing.T, res *socksprobe.Result, probeErr error) (*app.Service, *profile.Store, *mockL3Backend, *fakeStarter, *l3Recorder, profile.ProxyProfile, profile.AppProfile) {
		t.Helper()
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
		svc, st := newL3Svc(t, be, starter, func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error) {
			rec.add("probe")
			return res, probeErr
		})
		p := mustSocks5(t, svc, "S")
		a := mustL3App(t, svc, "l3app", `C:\\game.exe`, p.ID)
		return svc, st, be, starter, rec, p, a
	}

	t.Run("unbound proxy rejected", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))
		defer svc.Shutdown(context.Background())

		a, _ := svc.SaveApp(profile.AppProfile{Name: "l3app", ExePath: `C:\\game.exe`, Mode: profile.ModeL3})
		if _, err := svc.LaunchApp(a.ID); err == nil {
			t.Fatal("expected error for unbound L3 app")
		}
		if rec.count("probe") != 0 || be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatalf("nothing may run for an unbound app: %v", rec.snapshot())
		}
	})

	t.Run("http proxy rejected without probing", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))
		defer svc.Shutdown(context.Background())

		hp, _ := svc.SaveProxy(profile.ProxyProfile{Name: "H", Protocol: profile.ProtocolHTTP, Host: "127.0.0.1", Port: 8080})
		a := mustL3App(t, svc, "l3app", `C:\\game.exe`, hp.ID)
		_, err := svc.LaunchApp(a.ID)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "socks5") {
			t.Fatalf("err = %v", err)
		}
		if rec.count("probe") != 0 || be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatalf("http node must not be probed or applied: %v", rec.snapshot())
		}
	})

	t.Run("tcp unreachable keeps cached flag", func(t *testing.T) {
		svc, st, be, starter, rec, p, a := newCase(t, &socksprobe.Result{TCPOK: false, Detail: "connect refused"}, nil)
		defer svc.Shutdown(context.Background())

		yes := true
		saved, _ := svc.SaveProxy(p)
		saved.UDPSupported = &yes
		if _, err := svc.SaveProxy(saved); err != nil {
			t.Fatalf("SaveProxy: %v", err)
		}

		if _, err := svc.LaunchApp(a.ID); err == nil {
			t.Fatal("expected error when TCP handshake fails")
		}
		if be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatalf("backend/starter must not run: %v", rec.snapshot())
		}
		after, _ := st.GetProxy(p.ID)
		if after.UDPSupported == nil || !*after.UDPSupported {
			t.Fatalf("offline node must not be re-marked: %+v", after)
		}
	})

	t.Run("udp unsupported blocks and writes back", func(t *testing.T) {
		svc, st, be, starter, rec, p, a := newCase(t, &socksprobe.Result{TCPOK: true, UDPASSOCIATE: false, Detail: "command not supported"}, nil)
		defer svc.Shutdown(context.Background())

		_, err := svc.LaunchApp(a.ID)
		if err == nil || !strings.Contains(err.Error(), "節點不支援 UDP") {
			t.Fatalf("err = %v, want 節點不支援 UDP", err)
		}
		if be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatalf("backend/starter must not run: %v", rec.snapshot())
		}
		after, _ := st.GetProxy(p.ID)
		if after.UDPSupported == nil || *after.UDPSupported {
			t.Fatalf("UDPSupported must be written back as false: %+v", after)
		}
	})

	t.Run("stale cached udp flag is not trusted", func(t *testing.T) {
		svc, st, be, starter, rec, p, a := newCase(t, &socksprobe.Result{TCPOK: true, UDPASSOCIATE: false, Detail: "udp refused"}, nil)
		defer svc.Shutdown(context.Background())

		yes := true
		saved, _ := svc.SaveProxy(p)
		saved.UDPSupported = &yes
		if _, err := svc.SaveProxy(saved); err != nil {
			t.Fatalf("SaveProxy: %v", err)
		}

		_, err := svc.LaunchApp(a.ID)
		if err == nil || !strings.Contains(err.Error(), "節點不支援 UDP") {
			t.Fatalf("err = %v, want live probe to override the stale flag", err)
		}
		if rec.count("probe") != 1 {
			t.Fatalf("a live probe must run on every launch, got %d", rec.count("probe"))
		}
		if be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatalf("backend/starter must not run: %v", rec.snapshot())
		}
		after, _ := st.GetProxy(p.ID)
		if after.UDPSupported == nil || *after.UDPSupported {
			t.Fatalf("stale flag must be corrected to false: %+v", after)
		}
	})

	t.Run("prober error rejected", func(t *testing.T) {
		svc, _, be, starter, _, _, a := newCase(t, nil, errors.New("probe boom"))
		defer svc.Shutdown(context.Background())

		if _, err := svc.LaunchApp(a.ID); err == nil {
			t.Fatal("expected error when the prober fails")
		}
		if be.applyCount() != 0 || starter.calls() != 0 {
			t.Fatal("backend/starter must not run")
		}
	})
}

func TestLaunchAppL3HappyPathAndAutoStopOnExit(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	if _, err := svc.SaveL3Settings(profile.L3Settings{LogLevel: "Info", BypassLAN: boolPtr(false)}); err != nil {
		t.Fatalf("SaveL3Settings: %v", err)
	}

	p := mustSocks5(t, svc, "S")
	a, err := svc.SaveApp(profile.AppProfile{
		Name: "game", ExePath: `C:\\game.exe`, Args: []string{"--launch"},
		WorkDir: `C:\\w`, ProxyID: p.ID, Mode: profile.ModeL3,
		L3DirWhitelist: []string{`C:\\games`},
		ExtraEnv:       map[string]string{"K": "V"},
	})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}

	if pi, ai, si := rec.indexOf("probe"), rec.indexOf("apply"), rec.indexOf("start"); !(pi >= 0 && pi < ai && ai < si) {
		t.Fatalf("order must be probe → apply → start, got %v", rec.snapshot())
	}

	if sess.Mode != profile.ModeL3 || !sess.Running || sess.RootPID == 0 || sess.L3PID == 0 || sess.RuleOnly {
		t.Fatalf("session = %+v", sess)
	}
	if strings.Contains(sess.ProxyDisplay, "s3cr3t") || strings.Contains(sess.ProxyName, "s3cr3t") {
		t.Fatalf("credentials leaked: %+v", sess)
	}
	if sess.ProxyDisplay != "socks5://127.0.0.1:7897" {
		t.Fatalf("ProxyDisplay = %q", sess.ProxyDisplay)
	}

	spec := be.lastSpec()
	if len(spec.Rules) != 1 {
		t.Fatalf("rules = %d want 1", len(spec.Rules))
	}
	r := spec.Rules[0]
	if r.AppID != a.ID || r.ExePath != `C:\\game.exe` || len(r.DirWhitelist) != 1 || r.DirWhitelist[0] != `C:\\games` {
		t.Fatalf("rule = %+v", r)
	}
	if r.ProxyHost != "127.0.0.1" || r.ProxyPort != 7897 || r.ProxyUsername != "u" || r.ProxyPassword != "s3cr3t" {
		t.Fatalf("rule proxy = %+v", r)
	}
	if spec.BypassLAN || spec.LogLevel != "Info" {
		t.Fatalf("spec = %+v", spec)
	}

	cfg := starter.last()
	if !cfg.SkipEnvProxy || !cfg.SkipArgExpand || cfg.ProxyURL != "" || cfg.NoProxy != "" {
		t.Fatalf("L3 launch must not inject proxy env: %+v", cfg)
	}
	if cfg.Dir != `C:\\w` || cfg.Env["K"] != "V" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if len(cfg.Command) != 2 || cfg.Command[1] != "--launch" {
		t.Fatalf("command = %+v", cfg.Command)
	}

	// 目標行程樹全部退出：L3 規則必須自動撤銷，後端停止並還原設定。
	h := starter.handle(0)
	h.signalExit()
	waitFor(t, func() bool { return be.stopCount() == 1 }, "backend stopped automatically")

	var found bool
	for _, s := range svc.ListSessions() {
		if s.ID != sess.ID {
			continue
		}
		found = true
		if s.Running || s.ExitedAt == nil {
			t.Fatalf("L3 session must be marked exited after the target exits: %+v", s)
		}
	}
	if !found {
		t.Fatal("session record disappeared")
	}
	if got := svc.GetL3Status(); got.Running {
		t.Fatal("L3 backend must be stopped after the last L3 session exits")
	}
}

// treeHandle 模擬「根行程已退出但 Job Object 內仍有子行程」的情境。
type treeHandle struct {
	*fakeHandle

	pmu  sync.Mutex
	pids []uint32
}

func (h *treeHandle) ListPIDs() ([]uint32, error) {
	h.pmu.Lock()
	defer h.pmu.Unlock()
	return append([]uint32(nil), h.pids...), nil
}

func (h *treeHandle) setPIDs(pids []uint32) {
	h.pmu.Lock()
	h.pids = pids
	h.pmu.Unlock()
}

type treeStarter struct {
	mu      sync.Mutex
	handles []*treeHandle
}

func (s *treeStarter) start(cfg jobrunner.LaunchConfig) (app.ProcessHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := &treeHandle{fakeHandle: newFakeHandle(uint32(2000 + len(s.handles) + 1))}
	s.handles = append(s.handles, h)
	return h, nil
}

func (s *treeStarter) handle(i int) *treeHandle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[i]
}

func newTreeSvc(t *testing.T, be *mockL3Backend, starter *treeStarter, prober func(context.Context, socksprobe.Config) (*socksprobe.Result, error)) *app.Service {
	t.Helper()
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{
		L3Backend:    be,
		Starter:      starter.start,
		SocksProber:  prober,
		Clock:        fixedClock(time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)),
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) { return &probe.Report{}, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestLaunchAppL3AutoStopHotUpdatesWhenOtherRuleActive(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "appA", `C:\\a.exe`, p.ID)
	b := mustL3App(t, svc, "appB", `C:\\b.exe`, p.ID)

	sessA, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp(A): %v", err)
	}
	sessB, err := svc.StartL3Rule(b.ID)
	if err != nil {
		t.Fatalf("StartL3Rule(B): %v", err)
	}

	starter.handle(0).signalExit()
	waitFor(t, func() bool {
		for _, s := range svc.ListSessions() {
			if s.ID == sessA.ID {
				return !s.Running
			}
		}
		return false
	}, "app A session marked exited")

	if be.stopCount() != 0 {
		t.Fatalf("backend must not be stopped while app B rule is active (stop calls = %d)", be.stopCount())
	}
	spec := be.lastSpec()
	if len(spec.Rules) != 1 || spec.Rules[0].AppID != b.ID {
		t.Fatalf("backend must be hot-updated to only app B's rule, got %+v", spec.Rules)
	}
	for _, s := range svc.ListSessions() {
		if s.ID == sessB.ID && !s.Running {
			t.Fatalf("app B rule-only session must stay running: %+v", s)
		}
	}
}

func TestLaunchAppL3WaitsForJobTreeBeforeAutoStop(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &treeStarter{}
	svc := newTreeSvc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "game", `C:\\game.exe`, p.ID)

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	h := starter.handle(0)
	h.setPIDs([]uint32{4242})

	h.signalExit()
	// 根行程退出但 Job 內仍有子行程：規則必須維持運行。
	time.Sleep(900 * time.Millisecond)
	if be.stopCount() != 0 {
		t.Fatalf("backend must stay running while the job tree is alive (stop calls = %d)", be.stopCount())
	}
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID && !s.Running {
			t.Fatalf("session must stay running while child processes remain: %+v", s)
		}
	}

	h.setPIDs(nil)
	waitFor(t, func() bool { return be.stopCount() == 1 }, "backend stopped after the job tree emptied")
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID && s.Running {
			t.Fatalf("session must be marked exited: %+v", s)
		}
	}
}

func TestWatchL3AutoStopConcurrentWithStopAndShutdown(t *testing.T) {
	for i := 0; i < 20; i++ {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))

		p := mustSocks5(t, svc, "S")
		a := mustL3App(t, svc, "game", `C:\\game.exe`, p.ID)
		sess, err := svc.LaunchApp(a.ID)
		if err != nil {
			t.Fatalf("LaunchApp: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); starter.handle(0).signalExit() }()
		go func() { defer wg.Done(); _ = svc.StopSession(sess.ID) }()
		go func() { defer wg.Done(); svc.Shutdown(context.Background()) }()

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("deadlock between watchL3 auto-stop, StopSession and Shutdown")
		}
	}
}

func boolPtr(b bool) *bool { return &b }

func TestLaunchAppL3RollbackOnStarterFailure(t *testing.T) {
	t.Run("single app rolls back to a stopped backend", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))
		defer svc.Shutdown(context.Background())

		p := mustSocks5(t, svc, "S")
		a := mustL3App(t, svc, "game", `C:\\game.exe`, p.ID)

		starter.setErr(errors.New("spawn failed"))
		if _, err := svc.LaunchApp(a.ID); err == nil {
			t.Fatal("expected starter failure")
		}
		if be.stopCount() != 1 {
			t.Fatalf("rollback must stop the backend, stop calls = %d", be.stopCount())
		}
		if got := len(svc.ListSessions()); got != 0 {
			t.Fatalf("no session may remain, got %d", got)
		}
	})

	t.Run("second app rolls back to the first rule set", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))
		defer svc.Shutdown(context.Background())

		p := mustSocks5(t, svc, "S")
		a1 := mustL3App(t, svc, "game1", `C:\\game1.exe`, p.ID)
		a2 := mustL3App(t, svc, "game2", `C:\\game2.exe`, p.ID)

		sess1, err := svc.LaunchApp(a1.ID)
		if err != nil {
			t.Fatalf("LaunchApp(a1): %v", err)
		}

		starter.setErr(errors.New("spawn failed"))
		if _, err := svc.LaunchApp(a2.ID); err == nil {
			t.Fatal("expected starter failure for the second app")
		}

		if be.stopCount() != 0 {
			t.Fatalf("must not stop the backend while another rule is live (stop calls = %d)", be.stopCount())
		}
		spec := be.lastSpec()
		if len(spec.Rules) != 1 || spec.Rules[0].AppID != a1.ID {
			t.Fatalf("rollback must restore only the first rule, got %+v", spec.Rules)
		}

		for _, s := range svc.ListSessions() {
			if s.ID == sess1.ID && !s.Running {
				t.Fatal("the first L3 session must be unaffected")
			}
		}
	})
}

func TestL3MultiAppRuleMergeAndIndependentStop(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{onStart: func(jobrunner.LaunchConfig) { rec.add("start") }}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "gameA", `C:\\a.exe`, p.ID)
	b := mustL3App(t, svc, "gameB", `C:\\b.exe`, p.ID)

	sessA, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp(A): %v", err)
	}
	sessB, err := svc.StartL3Rule(b.ID)
	if err != nil {
		t.Fatalf("StartL3Rule(B): %v", err)
	}
	if !sessB.RuleOnly || sessB.RootPID != 0 || sessB.L3PID == 0 || !sessB.Running || sessB.Mode != profile.ModeL3 {
		t.Fatalf("rule-only session = %+v", sessB)
	}
	if starter.calls() != 1 {
		t.Fatalf("StartL3Rule must not spawn the target exe (starter calls = %d)", starter.calls())
	}

	spec := be.lastSpec()
	if len(spec.Rules) != 2 {
		t.Fatalf("merged rules = %d want 2", len(spec.Rules))
	}

	if _, err := svc.LaunchApp(a.ID); err == nil {
		t.Fatal("duplicate L3 launch for the same app must be rejected")
	}

	if err := svc.StopSession(sessA.ID); err != nil {
		t.Fatalf("StopSession(A): %v", err)
	}
	spec = be.lastSpec()
	if len(spec.Rules) != 1 || spec.Rules[0].AppID != b.ID {
		t.Fatalf("remaining rules = %+v", spec.Rules)
	}
	if be.stopCount() != 0 {
		t.Fatalf("backend must be hot-updated, not stopped (stop calls = %d)", be.stopCount())
	}

	if err := svc.StopSession(sessB.ID); err != nil {
		t.Fatalf("StopSession(B): %v", err)
	}
	if be.stopCount() != 1 {
		t.Fatalf("last rule must stop the backend, stop calls = %d", be.stopCount())
	}
	if err := svc.StopSession(sessB.ID); err != nil {
		t.Fatalf("StopSession must be idempotent: %v", err)
	}
}

func TestStartL3RuleRejectsNonL3App(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a, _ := svc.SaveApp(profile.AppProfile{Name: "l1app", ExePath: `C:\\a.exe`, ProxyID: p.ID, Mode: profile.ModeL1})
	if _, err := svc.StartL3Rule(a.ID); err == nil {
		t.Fatal("StartL3Rule must reject a non-L3 app")
	}
	if _, err := svc.StartL3Rule("missing"); err == nil {
		t.Fatal("StartL3Rule must reject an unknown app")
	}
	if be.applyCount() != 0 || starter.calls() != 0 {
		t.Fatal("nothing may run for a rejected StartL3Rule")
	}
}

func TestDeleteAppBlockedWhileL3Running(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "game", `C:\\game.exe`, p.ID)
	sess, err := svc.StartL3Rule(a.ID)
	if err != nil {
		t.Fatalf("StartL3Rule: %v", err)
	}

	if err := svc.DeleteApp(a.ID); err == nil {
		t.Fatal("DeleteApp must be rejected while an L3 session is running")
	}
	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if err := svc.DeleteApp(a.ID); err != nil {
		t.Fatalf("DeleteApp after stop: %v", err)
	}
}

func TestStopAllL3AndShutdown(t *testing.T) {
	t.Run("stop all", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))
		defer svc.Shutdown(context.Background())

		p := mustSocks5(t, svc, "S")
		a := mustL3App(t, svc, "gameA", `C:\\a.exe`, p.ID)
		b := mustL3App(t, svc, "gameB", `C:\\b.exe`, p.ID)
		if _, err := svc.LaunchApp(a.ID); err != nil {
			t.Fatalf("LaunchApp(A): %v", err)
		}
		if _, err := svc.LaunchApp(b.ID); err != nil {
			t.Fatalf("LaunchApp(B): %v", err)
		}

		n, err := svc.StopAllL3()
		if err != nil {
			t.Fatalf("StopAllL3: %v", err)
		}
		if n != 2 {
			t.Fatalf("stopped = %d want 2", n)
		}
		if be.stopCount() != 1 {
			t.Fatalf("stop calls = %d want 1", be.stopCount())
		}
		for _, s := range svc.ListSessions() {
			if s.Running {
				t.Fatalf("session still running: %+v", s)
			}
		}
		for i := 0; i < 2; i++ {
			if got := starter.handle(i).closeCount(); got != 1 {
				t.Fatalf("handle[%d] closes = %d want 1", i, got)
			}
		}
	})

	t.Run("shutdown stops the backend", func(t *testing.T) {
		rec := &l3Recorder{}
		be := newMockL3(rec)
		starter := &fakeStarter{}
		svc, _ := newL3Svc(t, be, starter, okProber(rec))

		p := mustSocks5(t, svc, "S")
		a := mustL3App(t, svc, "gameA", `C:\\a.exe`, p.ID)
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

		if be.stopCount() != 1 {
			t.Fatalf("stop calls = %d want 1", be.stopCount())
		}
		if got := starter.handle(0).closeCount(); got != 1 {
			t.Fatalf("handle closes = %d want 1", got)
		}
		if _, err := svc.LaunchApp(a.ID); err == nil {
			t.Fatal("LaunchApp after shutdown must fail")
		}
	})
}

func TestL3HotUpdateKeepsSessionPIDsInSync(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "gameA", `C:\\a.exe`, p.ID)
	b := mustL3App(t, svc, "gameB", `C:\\b.exe`, p.ID)

	if _, err := svc.LaunchApp(a.ID); err != nil {
		t.Fatalf("LaunchApp(A): %v", err)
	}
	if _, err := svc.StartL3Rule(b.ID); err != nil {
		t.Fatalf("StartL3Rule(B): %v", err)
	}

	assertSynced := func(what string) uint32 {
		t.Helper()
		latest := svc.GetL3Status().PID
		if latest == 0 {
			t.Fatalf("%s: backend PID must be non-zero", what)
		}
		for _, s := range svc.ListSessions() {
			if s.Running && s.Mode == profile.ModeL3 && s.L3PID != latest {
				t.Fatalf("%s: session %s L3PID = %d, want %d", what, s.ID, s.L3PID, latest)
			}
		}
		return latest
	}

	first := assertSynced("after second app hot update")
	if first != 4002 {
		t.Fatalf("expected the hot update to restart the backend (pid = %d, want 4002)", first)
	}

	// 停止其中一個 App 會再次熱更新：存活會話的 PID 必須跟著前進。
	sessA := ""
	for _, s := range svc.ListSessions() {
		if s.AppID == a.ID {
			sessA = s.ID
		}
	}
	if sessA == "" {
		t.Fatal("session for app A not found")
	}
	if err := svc.StopSession(sessA); err != nil {
		t.Fatalf("StopSession(A): %v", err)
	}
	second := assertSynced("after stop hot update")
	if second != 4003 {
		t.Fatalf("pid after stop = %d, want 4003", second)
	}
}

func TestStopL3SessionMarksRemainingExitedWhenBackendDies(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a := mustL3App(t, svc, "gameA", `C:\\a.exe`, p.ID)
	b := mustL3App(t, svc, "gameB", `C:\\b.exe`, p.ID)

	sessA, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp(A): %v", err)
	}
	sessB, err := svc.LaunchApp(b.ID)
	if err != nil {
		t.Fatalf("LaunchApp(B): %v", err)
	}

	// 熱更新剩餘規則失敗，且真實後端此時已還原備份並停止。
	be.setApplyFailure(errors.New("relaunch failed"), true)
	if err := svc.StopSession(sessA.ID); err == nil {
		t.Fatal("expected the failed hot update to be reported")
	}
	if svc.GetL3Status().Running {
		t.Fatal("test precondition: backend must be stopped")
	}

	for _, s := range svc.ListSessions() {
		if s.ID == sessB.ID {
			if s.Running || s.ExitedAt == nil {
				t.Fatalf("remaining session must be marked exited: %+v", s)
			}
		}
	}
	if got := starter.handle(1).closeCount(); got != 1 {
		t.Fatalf("remaining target handle closes = %d want 1", got)
	}
	if got := starter.handle(0).closeCount(); got != 1 {
		t.Fatalf("stopped target handle closes = %d want 1", got)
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

func TestL3UnexpectedBackendCrashReconcilesSessions(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	starter := &fakeStarter{}
	svc, _ := newL3Svc(t, be, starter, okProber(rec))
	defer svc.Shutdown(context.Background())

	p := mustSocks5(t, svc, "S")
	a1 := mustL3App(t, svc, "l3a", `C:\a.exe`, p.ID)
	a2 := mustL3App(t, svc, "l3b", `C:\b.exe`, p.ID)

	if _, err := svc.LaunchApp(a1.ID); err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	if _, err := svc.StartL3Rule(a2.ID); err != nil {
		t.Fatalf("StartL3Rule: %v", err)
	}

	be.mu.Lock()
	be.running = false
	be.mu.Unlock()

	sessions := svc.ListSessions()
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}
	for _, s := range sessions {
		if s.Running || s.ExitedAt == nil {
			t.Fatalf("session %s must be reconciled to exited, got %+v", s.ID, s)
		}
	}
	if starter.handle(0).closeCount() == 0 {
		t.Fatalf("target process handle must be closed after reconcile")
	}

	if err := svc.DeleteApp(a1.ID); err != nil {
		t.Fatalf("DeleteApp after crash: %v", err)
	}
	if _, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: `C:\pf\ProxiFyre.exe`}); err != nil {
		t.Fatalf("SaveL3Settings after crash: %v", err)
	}
	// 後端仍處於崩潰後的未運行狀態：此時必須可以還原殘留備份。
	if err := svc.RecoverL3Backup(); err != nil {
		t.Fatalf("RecoverL3Backup after crash: %v", err)
	}
	if _, err := svc.StartL3Rule(a2.ID); err != nil {
		t.Fatalf("relaunch after crash: %v", err)
	}
}

// ---------------------------------------------------------------- L3 安裝／卸載／提權重啟

type fakeInstaller struct {
	mu sync.Mutex

	state     l3.InstallState
	installs  []l3.InstallOptions
	uninstall []bool
	installErr error
	uninstallErr error
	block     chan struct{}
	// entered 在 Install 真正卡住前關閉，讓測試 100% 確定性地等待背景 goroutine 取得安裝鎖。
	entered   chan struct{}
	enterOnce sync.Once
}

func (f *fakeInstaller) Inspect(ctx context.Context) l3.InstallState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

func (f *fakeInstaller) Install(ctx context.Context, opts l3.InstallOptions) (*l3.InstallResult, error) {
	f.mu.Lock()
	f.installs = append(f.installs, opts)
	err := f.installErr
	block := f.block
	f.mu.Unlock()
	if f.entered != nil {
		f.enterOnce.Do(func() { close(f.entered) })
	}
	if block != nil {
		<-block
	}
	if err != nil {
		return nil, err
	}
	return &l3.InstallResult{Version: "v1.2.3", InstallerPath: "ProxiFyre-win-x64-setup.exe"}, nil
}

func (f *fakeInstaller) Uninstall(ctx context.Context, includeDriver bool) (*l3.UninstallResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uninstall = append(f.uninstall, includeDriver)
	if f.uninstallErr != nil {
		return nil, f.uninstallErr
	}
	return &l3.UninstallResult{ProxiFyreRemoved: true}, nil
}

func newInstallService(t *testing.T, inst *fakeInstaller, backend *mockL3Backend, relaunch func([]string) error, quit func(context.Context)) *app.Service {
	t.Helper()
	svc, err := app.NewService(newStore(t), app.Options{
		L3Backend:        backend,
		L3Installer:      inst,
		RelaunchElevated: relaunch,
		Quitter:          quit,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestInstallL3AutoElevatesAndQuits(t *testing.T) {
	inst := &fakeInstaller{}
	backend := newMockL3(&l3Recorder{})
	var relaunchArgs []string
	quit := 0
	svc := newInstallService(t, inst, backend, func(a []string) error { relaunchArgs = a; return nil }, func(context.Context) { quit++ })

	res, err := svc.InstallL3(app.L3InstallRequest{Source: "github", AutoElevate: true})
	if err != nil {
		t.Fatalf("InstallL3: %v", err)
	}
	if !res.RestartingAsAdmin || quit != 1 {
		t.Fatalf("expected relaunch + quit, got %+v quit=%d", res, quit)
	}
	if len(relaunchArgs) != 4 || relaunchArgs[0] != "--wait-pid" || relaunchArgs[2] != "--view" || relaunchArgs[3] != "l3" {
		t.Fatalf("unexpected relaunch args: %v", relaunchArgs)
	}
}

func TestInstallL3ElevationCancelledKeepsInstallSuccess(t *testing.T) {
	inst := &fakeInstaller{}
	backend := newMockL3(&l3Recorder{})
	quit := 0
	svc := newInstallService(t, inst, backend, func([]string) error { return l3.ErrElevationCancelled }, func(context.Context) { quit++ })

	res, err := svc.InstallL3(app.L3InstallRequest{Source: "github", AutoElevate: true})
	if err != nil {
		t.Fatalf("install must still succeed: %v", err)
	}
	if res.RestartingAsAdmin {
		t.Fatal("must not report restarting as admin")
	}
	if res.ElevateError == "" {
		t.Fatal("expected elevate error detail")
	}
	if quit != 0 {
		t.Fatal("UAC cancel must never quit the current instance")
	}
}

func TestInstallL3ConcurrentBusyProtection(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{})
	inst := &fakeInstaller{block: block, entered: entered}
	backend := newMockL3(&l3Recorder{})
	svc := newInstallService(t, inst, backend, func([]string) error { return nil }, func(context.Context) {})

	done := make(chan error, 1)
	go func() {
		_, err := svc.InstallL3(app.L3InstallRequest{Source: "github"})
		done <- err
	}()

	// 確定性同步：背景 goroutine 已進入 Install 並持有安裝鎖，零忙等。
	<-entered

	if _, err := svc.InstallL3(app.L3InstallRequest{Source: "github"}); !errors.Is(err, l3.ErrInstallBusy) {
		t.Fatalf("err = %v, want l3.ErrInstallBusy", err)
	}
	if !svc.GetL3InstallState().Busy {
		t.Fatal("Busy must be true while an install is running")
	}

	close(block)
	if err := <-done; err != nil {
		t.Fatalf("first install: %v", err)
	}
	if svc.GetL3InstallState().Busy {
		t.Fatal("Busy must be cleared after the install finishes")
	}
}

func TestUninstallL3StopsBackendAndClearsPath(t *testing.T) {
	inst := &fakeInstaller{}
	rec := &l3Recorder{}
	backend := newMockL3(rec)
	svc := newInstallService(t, inst, backend, func([]string) error { return nil }, func(context.Context) {})

	if _, err := svc.SaveL3Settings(profile.L3Settings{ProxiFyrePath: filepath.Join(t.TempDir(), "gone.exe")}); err != nil {
		t.Fatalf("SaveL3Settings: %v", err)
	}
	res, err := svc.UninstallL3(true)
	if err != nil {
		t.Fatalf("UninstallL3: %v", err)
	}
	if !res.ProxiFyreRemoved {
		t.Fatalf("unexpected result: %+v", res)
	}
	if rec.count("stop") == 0 {
		t.Fatal("L3 must be stopped before uninstall")
	}
	if len(inst.uninstall) != 1 || !inst.uninstall[0] {
		t.Fatalf("includeDriver not forwarded: %v", inst.uninstall)
	}
	if got := svc.GetL3Settings().ProxiFyrePath; got != "" {
		t.Fatalf("stale ProxiFyrePath must be cleared, got %q", got)
	}
}

func TestRestartAsAdminValidation(t *testing.T) {
	backend := newMockL3(&l3Recorder{})
	called := false
	svc := newInstallService(t, &fakeInstaller{}, backend, func([]string) error { called = true; return nil }, func(context.Context) {})

	if err := svc.RestartAsAdmin("../../evil"); err == nil {
		t.Fatal("expected view whitelist rejection")
	}
	if called {
		t.Fatal("relaunch must not run for a rejected view")
	}

	backend.preflight = l3.PreflightReport{IsAdmin: true}
	if err := svc.RestartAsAdmin("l3"); !errors.Is(err, l3.ErrAlreadyAdmin) {
		t.Fatalf("err = %v, want ErrAlreadyAdmin", err)
	}
}

func TestGetL3InstallStateForwardsBusy(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{})
	inst := &fakeInstaller{block: block, entered: entered, state: l3.InstallState{ProxiFyreInstalled: true}}
	backend := newMockL3(&l3Recorder{})
	svc := newInstallService(t, inst, backend, func([]string) error { return nil }, func(context.Context) {})

	done := make(chan struct{})
	go func() {
		_, _ = svc.InstallL3(app.L3InstallRequest{Source: "github"})
		close(done)
	}()

	<-entered
	if !svc.GetL3InstallState().Busy {
		t.Fatal("expected Busy=true while installing")
	}

	close(block)
	<-done
	if svc.GetL3InstallState().Busy {
		t.Fatal("Busy must be false after the install finishes")
	}
	if !svc.GetL3InstallState().ProxiFyreInstalled {
		t.Fatal("state must be forwarded from installer")
	}
}

func TestListAppPresetsReturnsIndependentCopies(t *testing.T) {
	rec := &l3Recorder{}
	svc, _ := newL3Svc(t, newMockL3(rec), &fakeStarter{}, okProber(rec))

	first := svc.ListAppPresets()
	if len(first) < 4 {
		t.Fatalf("expected at least 4 presets, got %d", len(first))
	}
	want := len(profile.DefaultAppPresets())
	first[0].Name = "MUTATED"
	first[0].Args = append(first[0].Args, "--mutated")

	second := svc.ListAppPresets()
	if second[0].Name == "MUTATED" {
		t.Fatal("presets must be deep copies")
	}
	if len(second[0].Args) != len(profile.DefaultAppPresets()[0].Args) || want != len(second) {
		t.Fatalf("preset args were shared between calls: %+v", second[0])
	}
}

func TestStartupCrashRecoveryNoOrphanBackup(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))

	svc.Startup(context.Background())

	rep := svc.GetCrashRecovery()
	if !rep.Checked || rep.Detected || rep.AutoRecovered || rep.Error != "" {
		t.Fatalf("unexpected report %+v", rep)
	}
	if be.recoverCount() != 0 {
		t.Fatal("must not recover when no orphan backup exists")
	}
	if rep.CheckedAt == nil {
		t.Fatal("CheckedAt must be set")
	}
}

func TestStartupCrashRecoveryAutoRestores(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	be.preflight = l3.PreflightReport{HasOrphanBackup: true, IsAdmin: true, ConfigPath: `C:\cfg\app-config.json`}
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))

	svc.Startup(context.Background())

	rep := svc.GetCrashRecovery()
	if !rep.Detected || !rep.AutoRecovered || !rep.Resolved || rep.NeedsAdmin || rep.ServiceConflict {
		t.Fatalf("unexpected report %+v", rep)
	}
	if be.recoverCount() != 1 {
		t.Fatalf("RecoverBackup called %d times, want 1", be.recoverCount())
	}
	if rep.ConfigPath == "" {
		t.Fatal("ConfigPath must be reported")
	}
}

func TestStartupCrashRecoverySkipsOnServiceConflict(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	be.preflight = l3.PreflightReport{HasOrphanBackup: true, IsAdmin: true, ServiceConflict: true}
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))

	svc.Startup(context.Background())

	rep := svc.GetCrashRecovery()
	if !rep.Detected || rep.AutoRecovered || rep.Resolved || !rep.ServiceConflict {
		t.Fatalf("unexpected report %+v", rep)
	}
	if be.recoverCount() != 0 {
		t.Fatal("must never auto-restore while the service is running")
	}
	if rep.Detail == "" {
		t.Fatal("conflict must be explained")
	}
}

func TestStartupCrashRecoveryFailureThenManualRecoverClearsState(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	be.preflight = l3.PreflightReport{HasOrphanBackup: true, IsAdmin: false}
	be.recoverErr = errors.New("access denied")
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))

	svc.Startup(nil)

	rep := svc.GetCrashRecovery()
	if !rep.Detected || rep.AutoRecovered || !rep.NeedsAdmin || rep.Error == "" {
		t.Fatalf("unexpected report %+v", rep)
	}

	be.mu.Lock()
	be.recoverErr = nil
	be.mu.Unlock()
	if err := svc.RecoverL3Backup(); err != nil {
		t.Fatalf("RecoverL3Backup: %v", err)
	}
	rep = svc.GetCrashRecovery()
	// 手動還原必須標記為已解決，但絕不可宣稱是「啟動時自動還原」。
	if !rep.Resolved || rep.AutoRecovered || rep.NeedsAdmin || rep.ServiceConflict || rep.Error != "" {
		t.Fatalf("manual recovery must mark resolved without claiming auto-recovery, got %+v", rep)
	}
}

func TestStartupCrashRecoveryFailureAsAdminDoesNotAskForElevation(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	be.preflight = l3.PreflightReport{HasOrphanBackup: true, IsAdmin: true}
	be.recoverErr = errors.New("disk locked")
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))

	svc.Startup(context.Background())

	rep := svc.GetCrashRecovery()
	if !rep.Detected || rep.AutoRecovered || rep.Resolved {
		t.Fatalf("unexpected report %+v", rep)
	}
	if rep.NeedsAdmin {
		t.Fatal("must not ask for elevation when already running as administrator")
	}
	if rep.Error == "" {
		t.Fatal("error must be reported")
	}
	if strings.Contains(rep.Detail, "系統管理員身分重新啟動") {
		t.Fatalf("detail must not ask for elevation, got %q", rep.Detail)
	}
	if !strings.Contains(rep.Detail, "手動還原") {
		t.Fatalf("detail must guide a manual recovery, got %q", rep.Detail)
	}
}

func TestGetCrashRecoverySnapshotIsDetached(t *testing.T) {
	rec := &l3Recorder{}
	be := newMockL3(rec)
	be.preflight = l3.PreflightReport{HasOrphanBackup: true, IsAdmin: true}
	svc, _ := newL3Svc(t, be, &fakeStarter{}, okProber(rec))
	svc.Startup(context.Background())

	rep := svc.GetCrashRecovery()
	if rep.CheckedAt == nil {
		t.Fatal("CheckedAt must be set")
	}
	*rep.CheckedAt = time.Time{}
	rep.Detail = "MUTATED"

	fresh := svc.GetCrashRecovery()
	if fresh.CheckedAt == nil || fresh.CheckedAt.IsZero() {
		t.Fatal("CheckedAt must be a detached copy")
	}
	if fresh.Detail == "MUTATED" {
		t.Fatal("report must be a snapshot")
	}
}

func TestLaunchAppL1WaitsForJobTreeBeforeClosing(t *testing.T) {
	st := newStore(t)
	starter := &treeStarter{}
	svc, err := app.NewService(st, app.Options{Starter: starter.start})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	p, err := svc.SaveProxy(profile.ProxyProfile{
		Name:     "local",
		Protocol: profile.ProtocolHTTP,
		Host:     "127.0.0.1",
		Port:     7890,
	})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}
	a, err := svc.SaveApp(profile.AppProfile{
		Name:    "Gemini",
		ExePath: `C:\Apps\Gemini\Gemini.exe`,
		ProxyID: p.ID,
		Mode:    profile.ModeL1,
	})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	h := starter.handle(0)
	// 模擬啟動器外殼（如 Squirrel / Gemini Launcher）拉起真正子進程後立即退出。
	h.setPIDs([]uint32{4242})
	h.signalExit()

	time.Sleep(700 * time.Millisecond)
	if h.closeCount() != 0 {
		t.Fatalf("L1 job handle must NOT be closed while child processes remain (closes=%d)", h.closeCount())
	}
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID && !s.Running {
			t.Fatalf("L1 session must stay running while child processes remain: %+v", s)
		}
	}

	// 所有子進程都退出後才標記結束並釋放 Job 句柄。
	h.setPIDs(nil)
	waitFor(t, func() bool { return h.closeCount() == 1 }, "L1 job handle closed after job tree emptied")
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID && s.Running {
			t.Fatalf("L1 session must be marked exited once job tree empties: %+v", s)
		}
	}
}

func TestLaunchAppSystemWaitsForJobTreeAndStopSessionCloses(t *testing.T) {
	st := newStore(t)
	starter := &treeStarter{}
	svc, err := app.NewService(st, app.Options{Starter: starter.start})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	a, err := svc.SaveApp(profile.AppProfile{
		Name:    "SysLauncher",
		ExePath: `C:\Apps\Sys\Launcher.exe`,
		Mode:    profile.ModeSystem,
	})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}
	h := starter.handle(0)
	h.setPIDs([]uint32{5151})
	h.signalExit()

	time.Sleep(700 * time.Millisecond)
	if h.closeCount() != 0 {
		t.Fatalf("SYSTEM job handle must NOT be closed while child processes remain (closes=%d)", h.closeCount())
	}

	// 使用者主動點停止進程樹時，必須立即關閉 Job 句柄（觸發 KILL_ON_JOB_CLOSE）並標記結束。
	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if h.closeCount() != 1 {
		t.Fatalf("StopSession must close job handle once, got %d", h.closeCount())
	}
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID && s.Running {
			t.Fatalf("session must be marked exited after StopSession: %+v", s)
		}
	}
}

func TestRunBypassProbeForwardsManualStopAndCancelsCleanly(t *testing.T) {
	st := newStore(t)
	started := make(chan probe.RunConfig, 1)
	svc, err := app.NewService(st, app.Options{
		BypassProber: func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error) {
			started <- cfg
			<-ctx.Done()
			return &probe.Report{
				Verdict:          probe.VerdictDirectBypass,
				RecommendedLevel: probe.LevelL3,
				ProxyMechanism:   probe.MechanismBypass,
				Command:          cfg.Command,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	done := make(chan *probe.Report, 1)
	errCh := make(chan error, 1)
	go func() {
		rep, err := svc.RunBypassProbe(app.ProbeRequest{
			Command:       []string{`C:\Apps\Gemini\Gemini.exe`},
			DurationSec:   999, // ManualStop 必須忽略停用的秒數欄位。
			InjectionMode: probe.InjectAuto,
			ManualStop:    true,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- rep
	}()

	var gotCfg probe.RunConfig
	select {
	case gotCfg = <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("prober did not start")
	}
	if !gotCfg.ManualStop {
		t.Fatal("expected ManualStop=true forwarded to BypassProber")
	}
	if !svc.CancelBypassProbe() {
		t.Fatal("expected CancelBypassProbe to cancel the active manual_stop probe")
	}

	select {
	case err := <-errCh:
		t.Fatalf("RunBypassProbe failed: %v", err)
	case rep := <-done:
		if rep.Verdict != probe.VerdictDirectBypass {
			t.Fatalf("unexpected verdict: %+v", rep)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunBypassProbe did not finish after CancelBypassProbe")
	}
}



