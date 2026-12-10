package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/probe"
	"proxymanager/internal/profile"
	"proxymanager/internal/socksprobe"
)

// ErrProbeRunning 是同一時間僅允許一個探測的併發保護錯誤。
var ErrProbeRunning = errors.New("probe already running")

type session struct {
	dto    RunningSession
	handle ProcessHandle

	stopCh    chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
}

func (s *session) signalStop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}

func (s *session) closeHandle() {
	s.closeOnce.Do(func() { _ = s.handle.Close() })
}

// Service 是 Wails 綁定服務層，所有公開方法皆執行緒安全。
type Service struct {
	store *profile.Store
	opts  Options

	mu       sync.Mutex
	sessions map[string]*session
	closed   bool

	probeCancel  context.CancelFunc
	probeDone    chan struct{}
	probeRunning bool

	ctx context.Context
	wg  sync.WaitGroup
}

// NewService 建立服務層；store 為 nil 時回傳錯誤。
func NewService(store *profile.Store, opts Options) (*Service, error) {
	if store == nil {
		return nil, errors.New("app: store is required")
	}
	if opts.SocksProber == nil {
		opts.SocksProber = socksprobe.Probe
	}
	if opts.BypassProber == nil {
		opts.BypassProber = probe.Run
	}
	if opts.Starter == nil {
		opts.Starter = func(cfg jobrunner.LaunchConfig) (ProcessHandle, error) {
			return jobrunner.Start(cfg)
		}
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.SystemProxyReader == nil {
		opts.SystemProxyReader = probe.ReadSystemProxy
	}
	return &Service{
		store:    store,
		opts:     opts,
		sessions: make(map[string]*session),
		ctx:      context.Background(),
	}, nil
}

// Startup 保存 Wails runtime context，供選檔等需要 context 的接縫使用。
func (s *Service) Startup(ctx context.Context) {
	if ctx == nil {
		return
	}
	s.mu.Lock()
	s.ctx = ctx
	s.mu.Unlock()
}

func (s *Service) runtimeCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

// Shutdown 取消進行中的探測、關閉所有仍在執行的 L1 行程並等待監看 goroutine 收斂，
// 確保 GUI 關閉後零殘留行程與零 goroutine 洩漏。
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	cancel := s.probeCancel
	probeDone := s.probeDone
	live := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		live = append(live, sess)
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if probeDone != nil {
		<-probeDone
	}

	for _, sess := range live {
		sess.signalStop()
		s.markExited(sess)
	}
	s.wg.Wait()
}

// ---------------------------------------------------------------- 應用資訊

// GetAppInfo 回傳版本、資料路徑與平台。
func (s *Service) GetAppInfo() AppInfo {
	return AppInfo{
		Version:  Version,
		DataPath: s.store.Path(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// GetSystemProxy 回傳唯讀的 Windows 系統代理狀態（絕不改寫註冊表）。
func (s *Service) GetSystemProxy() probe.SystemProxyStatus {
	status := s.opts.SystemProxyReader()
	if status.Endpoints == nil {
		status.Endpoints = []probe.Endpoint{}
	}
	return status
}

// ---------------------------------------------------------------- 代理節點

func newID(prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("app: generate id: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(buf[:]), nil
}

// ListProxies 回傳代理節點清單。
func (s *Service) ListProxies() []profile.ProxyProfile { return s.store.ListProxies() }

// SaveProxy 新增或更新代理節點；ID 為空時自動產生唯一 ID。
func (s *Service) SaveProxy(p profile.ProxyProfile) (profile.ProxyProfile, error) {
	if strings.TrimSpace(p.ID) == "" {
		id, err := newID("proxy")
		if err != nil {
			return profile.ProxyProfile{}, err
		}
		p.ID = id
	}
	p.UpdatedAt = s.opts.Clock().UTC()
	if err := s.store.UpsertProxy(p); err != nil {
		return profile.ProxyProfile{}, err
	}
	saved, ok := s.store.GetProxy(strings.TrimSpace(p.ID))
	if !ok {
		return p, nil
	}
	return saved, nil
}

// DeleteProxy 刪除代理節點；被 App 引用時保留明確錯誤訊息。
func (s *Service) DeleteProxy(id string) error {
	return s.store.DeleteProxy(strings.TrimSpace(id))
}

// TestProxySOCKS5 對 SOCKS5 節點執行 TCP + UDP Associate 自檢。
//
// 僅當 TCP 握手成功時才把 UDP 結果回寫節點，避免把離線節點誤標為永久不支援 UDP。
func (s *Service) TestProxySOCKS5(id string) (*socksprobe.Result, error) {
	p, ok := s.store.GetProxy(strings.TrimSpace(id))
	if !ok {
		return nil, fmt.Errorf("app: proxy %q not found", id)
	}
	if p.Protocol != profile.ProtocolSOCKS5 {
		return nil, fmt.Errorf("app: proxy %q uses protocol %q; only socks5 nodes support the UDP Associate self-test", id, p.Protocol)
	}

	ctx, cancel := context.WithTimeout(s.runtimeCtx(), SocksProbeTimeout)
	defer cancel()

	res, err := s.opts.SocksProber(ctx, socksprobe.Config{
		Host:     p.Host,
		Port:     p.Port,
		Username: p.Username,
		Password: p.Password,
		Timeout:  SocksProbeTimeout,
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("app: socks prober returned no result")
	}
	if !res.TCPOK {
		return res, nil
	}

	// Re-read after the (up to 5s) network probe: the node may have been
	// edited or deleted meanwhile, and resurrecting a stale snapshot would
	// silently revert the user's concurrent changes.
	latest, ok := s.store.GetProxy(strings.TrimSpace(id))
	if !ok {
		return res, nil
	}
	udp := res.UDPASSOCIATE
	latest.UDPSupported = &udp
	latest.UpdatedAt = s.opts.Clock().UTC()
	if err := s.store.UpsertProxy(latest); err != nil {
		return res, err
	}
	return res, nil
}

// ---------------------------------------------------------------- 軟體清單

// ListApps 回傳軟體清單。
func (s *Service) ListApps() []profile.AppProfile { return s.store.ListApps() }

// SaveApp 新增或更新軟體；ID 為空時自動產生唯一 ID。
func (s *Service) SaveApp(a profile.AppProfile) (profile.AppProfile, error) {
	if strings.TrimSpace(a.ID) == "" {
		id, err := newID("app")
		if err != nil {
			return profile.AppProfile{}, err
		}
		a.ID = id
	}
	a.UpdatedAt = s.opts.Clock().UTC()
	if err := s.store.UpsertApp(a); err != nil {
		return profile.AppProfile{}, err
	}
	saved, ok := s.store.GetApp(strings.TrimSpace(a.ID))
	if !ok {
		return a, nil
	}
	return saved, nil
}

// DeleteApp 刪除軟體。
func (s *Service) DeleteApp(id string) error { return s.store.DeleteApp(strings.TrimSpace(id)) }

// PickExecutable 開啟原生選檔對話框；使用者取消時回傳 ("", nil)。
func (s *Service) PickExecutable() (string, error) {
	if s.opts.FilePicker == nil {
		return "", errors.New("app: file picker is not configured")
	}
	return s.opts.FilePicker(s.runtimeCtx())
}

// ---------------------------------------------------------------- L1 會話

func proxyDisplay(p profile.ProxyProfile) string {
	return p.Protocol + "://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func cloneSession(in RunningSession) RunningSession {
	out := in
	if in.ExitedAt != nil {
		t := *in.ExitedAt
		out.ExitedAt = &t
	}
	return out
}

// LaunchApp 依軟體設定的模式啟動：
//   - L1 / AUTO / 空：需綁定代理節點，注入 ProxyURL、NoProxy 與額外環境變數；
//   - SYSTEM：原生啟動，不注入任何代理環境變數、不展開參數佔位符，直接跟隨
//     Windows 系統代理（仍受 Job Object 進程樹追蹤與一鍵停止管控）；
//   - L3：M3 才實作，回傳明確錯誤。
func (s *Service) LaunchApp(appID string) (RunningSession, error) {
	a, ok := s.store.GetApp(strings.TrimSpace(appID))
	if !ok {
		return RunningSession{}, fmt.Errorf("app: app %q not found", appID)
	}

	cmd := make([]string, 0, len(a.Args)+1)
	cmd = append(cmd, a.ExePath)
	cmd = append(cmd, a.Args...)

	var (
		cfg       jobrunner.LaunchConfig
		proxyName string
		proxyDisp string
	)

	switch a.Mode {
	case profile.ModeL3:
		return RunningSession{}, errors.New("app: L3 mode is scheduled for M3; switch mode to L1 or SYSTEM to launch now")
	case profile.ModeSystem:
		cfg = jobrunner.LaunchConfig{
			Command:       cmd,
			Dir:           a.WorkDir,
			Env:           a.ExtraEnv,
			SkipEnvProxy:  true,
			SkipArgExpand: true,
		}
		proxyName = "系統代理"
		proxyDisp = "跟隨 Windows 系統代理"
	default:
		if strings.TrimSpace(a.ProxyID) == "" {
			return RunningSession{}, fmt.Errorf("app: app %q has no proxy bound; select a proxy node first", a.ID)
		}
		p, ok := s.store.GetProxy(a.ProxyID)
		if !ok {
			return RunningSession{}, fmt.Errorf("app: proxy %q bound to app %q not found", a.ProxyID, a.ID)
		}
		cfg = jobrunner.LaunchConfig{
			Command:  cmd,
			Dir:      a.WorkDir,
			ProxyURL: p.URL(),
			NoProxy:  a.NoProxy,
			Env:      a.ExtraEnv,
		}
		proxyName = p.Name
		proxyDisp = proxyDisplay(p)
	}

	return s.launch(a, cfg, proxyName, proxyDisp)
}

// RequestQuit 觸發宿主退出流程；未注入 Quitter 時回傳錯誤。
func (s *Service) RequestQuit() error {
	if s.opts.Quitter == nil {
		return errors.New("app: quit handler is not configured")
	}
	s.opts.Quitter(s.runtimeCtx())
	return nil
}

// launch 實際啟動行程並登記運行中會話。
func (s *Service) launch(a profile.AppProfile, cfg jobrunner.LaunchConfig, proxyName, proxyDisp string) (RunningSession, error) {
	handle, err := s.opts.Starter(cfg)
	if err != nil {
		return RunningSession{}, err
	}

	id, err := newID("session")
	if err != nil {
		_ = handle.Close()
		return RunningSession{}, err
	}

	sess := &session{
		dto: RunningSession{
			ID:           id,
			AppID:        a.ID,
			AppName:      a.Name,
			ExePath:      a.ExePath,
			ProxyName:    proxyName,
			ProxyDisplay: proxyDisp,
			RootPID:      handle.RootPID(),
			StartedAt:    s.opts.Clock(),
			Running:      true,
		},
		handle: handle,
		stopCh: make(chan struct{}),
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		sess.closeHandle()
		return RunningSession{}, errors.New("app: service is shutting down")
	}
	s.sessions[id] = sess
	// wg.Add must happen under the same lock Shutdown() takes before wg.Wait(),
	// otherwise a launch racing with shutdown can Add after Wait() started.
	s.wg.Add(1)
	s.mu.Unlock()

	go s.watch(sess)

	return cloneSession(sess.dto), nil
}

// watch 輪詢行程是否自然退出；退出時自動標記並釋放句柄。
func (s *Service) watch(sess *session) {
	defer s.wg.Done()
	ticker := time.NewTicker(sessionWaitInterval)
	defer ticker.Stop()
	for {
		select {
		case <-sess.stopCh:
			return
		case <-ticker.C:
		}
		exited, err := sess.handle.WaitExit(sessionWaitInterval)
		if err != nil || exited {
			s.markExited(sess)
			return
		}
	}
}

func (s *Service) markExited(sess *session) {
	s.mu.Lock()
	if sess.dto.Running {
		sess.dto.Running = false
		now := s.opts.Clock()
		sess.dto.ExitedAt = &now
	}
	s.mu.Unlock()
	sess.closeHandle()
}

// ListSessions 依啟動時間新→舊回傳會話快照。
func (s *Service) ListSessions() []RunningSession {
	s.mu.Lock()
	out := make([]RunningSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, cloneSession(sess.dto))
	}
	s.mu.Unlock()

	// Source is a Go map, so equal StartedAt values would otherwise come out in
	// a random order; the ID tiebreak makes the order fully deterministic.
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// StopSession 冪等地終止指定會話（關閉 Job Object 觸發 KILL_ON_JOB_CLOSE）。
func (s *Service) StopSession(sessionID string) error {
	s.mu.Lock()
	sess, ok := s.sessions[strings.TrimSpace(sessionID)]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("app: session %q not found", sessionID)
	}
	sess.signalStop()
	s.markExited(sess)
	return nil
}

// ClearExitedSessions 移除所有已結束的會話紀錄並回傳清除數量。
func (s *Service) ClearExitedSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.sessions {
		if !sess.dto.Running {
			delete(s.sessions, id)
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- 繞過探測

func validateProbeRequest(req ProbeRequest) (time.Duration, time.Duration, error) {
	if req.DurationSec < 0 || req.DurationSec > MaxProbeDurationSec {
		return 0, 0, fmt.Errorf("app: duration_sec %d out of range 0..%d", req.DurationSec, MaxProbeDurationSec)
	}
	if req.PollMs < 0 || req.PollMs > MaxProbePollMs || (req.PollMs > 0 && req.PollMs < MinProbePollMs) {
		return 0, 0, fmt.Errorf("app: poll_ms %d out of range %d..%d (0 = default)", req.PollMs, MinProbePollMs, MaxProbePollMs)
	}
	dur := time.Duration(req.DurationSec) * time.Second
	if req.DurationSec == 0 {
		dur = time.Duration(DefaultProbeDurationSec) * time.Second
	}
	poll := time.Duration(req.PollMs) * time.Millisecond
	if req.PollMs == 0 {
		poll = time.Duration(DefaultProbePollMs) * time.Millisecond
	}
	return dur, poll, nil
}

// RunBypassProbe 執行一次繞過探測；同一時間僅允許一個探測。
func (s *Service) RunBypassProbe(req ProbeRequest) (*probe.Report, error) {
	dur, poll, err := validateProbeRequest(req)
	if err != nil {
		return nil, err
	}

	if _, err := probe.ResolveInjectionMode(req.InjectionMode, nil); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}

	appID := strings.TrimSpace(req.AppID)
	cfg := probe.RunConfig{
		Duration:              dur,
		PollInterval:          poll,
		IncludeLoopbackBypass: req.IncludeLoopbackBypass,
		InjectionMode:         strings.TrimSpace(req.InjectionMode),
	}
	if appID != "" {
		a, ok := s.store.GetApp(appID)
		if !ok {
			return nil, fmt.Errorf("app: app %q not found", appID)
		}
		cmd := make([]string, 0, len(a.Args)+1)
		cmd = append(cmd, a.ExePath)
		cmd = append(cmd, a.Args...)
		cfg.Command = cmd
		cfg.Dir = a.WorkDir
		cfg.NoProxy = a.NoProxy
		cfg.Env = a.ExtraEnv
	} else {
		if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
			return nil, errors.New("app: command is required when no app is selected")
		}
		cmd := make([]string, len(req.Command))
		copy(cmd, req.Command)
		cfg.Command = cmd
	}

	// ExtraArgs 只屬於這一次探測，絕不寫回已儲存的 AppProfile。
	for _, a := range req.ExtraArgs {
		if strings.TrimSpace(a) == "" {
			continue
		}
		cfg.Command = append(cfg.Command, a)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return nil, errors.New("app: service is shutting down")
	}
	if s.probeRunning {
		s.mu.Unlock()
		cancel()
		return nil, ErrProbeRunning
	}
	s.probeRunning = true
	s.probeCancel = cancel
	s.probeDone = done
	s.mu.Unlock()

	defer func() {
		cancel()
		s.mu.Lock()
		s.probeRunning = false
		s.probeCancel = nil
		s.probeDone = nil
		s.mu.Unlock()
		close(done)
	}()

	report, err := s.opts.BypassProber(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if report == nil {
		return nil, errors.New("app: bypass prober returned no report")
	}

	// 歷史與 LastVerdict 寫入屬於盡力而為：探測本身已成功完成，
	// 落盤失敗不應讓使用者損失寶貴的探測結果。
	s.recordProbeResult(appID, cfg, report)
	return report, nil
}

func (s *Service) recordProbeResult(appID string, cfg probe.RunConfig, report *probe.Report) {
	cmd := report.Command
	if len(cmd) == 0 {
		cmd = cfg.Command
	}
	id, err := newID("probe")
	if err != nil {
		return
	}
	pids := make([]uint32, len(report.BypassPIDs))
	copy(pids, report.BypassPIDs)
	entry := profile.ProbeHistoryEntry{
		ID:               id,
		AppID:            appID,
		Command:          cmd,
		Verdict:          report.Verdict,
		RecommendedLevel: report.RecommendedLevel,
		ProbeHits:        report.ProbeHits,
		BypassTCPCount:   len(report.BypassTCP),
		UDPSocketCount:   len(report.UDPSockets),
		BypassPIDs:       pids,
		Timestamp:        s.opts.Clock().UTC(),
	}
	_ = s.store.AppendHistory(entry)

	if appID == "" {
		return
	}
	a, ok := s.store.GetApp(appID)
	if !ok {
		return
	}
	a.LastVerdict = report.Verdict
	_ = s.store.UpsertApp(a)
}

// CancelBypassProbe 取消進行中的探測；回傳是否確實取消了進行中的探測。
func (s *Service) CancelBypassProbe() bool {
	s.mu.Lock()
	cancel := s.probeCancel
	s.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// ListHistory 回傳探測歷史；appID 非空時僅回傳該軟體的紀錄。
func (s *Service) ListHistory(appID string) []profile.ProbeHistoryEntry {
	return s.store.ListHistory(strings.TrimSpace(appID))
}
