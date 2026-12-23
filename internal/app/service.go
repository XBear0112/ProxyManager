package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/l3"
	"proxymanager/internal/probe"
	"proxymanager/internal/profile"
	"proxymanager/internal/socksprobe"
)

// ErrProbeRunning 是同一時間僅允許一個探測的併發保護錯誤。
var ErrProbeRunning = errors.New("probe already running")

type session struct {
	dto    RunningSession
	handle ProcessHandle
	// rule 是此會話貢獻給 L3 後端的規則（含密碼，絕不對外序列化）。
	rule l3.Rule

	stopCh    chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
}

func (s *session) signalStop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}

func (s *session) closeHandle() {
	s.closeOnce.Do(func() {
		if s.handle != nil {
			_ = s.handle.Close()
		}
	})
}

// Service 是 Wails 綁定服務層，所有公開方法皆執行緒安全。
type Service struct {
	store *profile.Store
	opts  Options

	// l3Mu 序列化所有 L3 生命週期操作；鎖順序一律為 l3Mu → mu。
	l3Mu sync.Mutex

	mu       sync.Mutex
	sessions map[string]*session
	closed   bool

	probeCancel  context.CancelFunc
	probeDone    chan struct{}
	probeRunning bool

	// crashRecovery 由 l3Mu 保護的啟動恢復流程寫入，僅在 mu 下讀取快照。
	crashRecovery CrashRecoveryReport

	// installMu 保護 installBusy，防止併發雙擊安裝／卸載。
	installMu   sync.Mutex
	installBusy bool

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
	if opts.L3Installer == nil {
		opts.L3Installer = l3.NewProxiFyreInstaller(l3.ProxiFyreInstallerOptions{})
	}
	if opts.RelaunchElevated == nil {
		opts.RelaunchElevated = func(args []string) error {
			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("app: resolve executable: %w", err)
			}
						return l3.LaunchElevatedNoWait(exe, args, filepath.Dir(exe))
		}
	}
	if opts.L3Backend == nil {
		opts.L3Backend = l3.NewProxiFyreAdapter(l3.ProxiFyreOptions{
			ExePathProvider:  func() string { return store.GetL3Settings().ProxiFyrePath },
			Clock:            opts.Clock,
			WatchdogStarter:  opts.L3WatchdogStarter,
		})
	}
	return &Service{
		store:    store,
		opts:     opts,
		sessions: make(map[string]*session),
		ctx:      context.Background(),
	}, nil
}

// Startup 保存 Wails runtime context，並執行啟動時的 L3 殘留備份自動恢復檢查。
func (s *Service) Startup(ctx context.Context) {
	if ctx != nil {
		s.mu.Lock()
		s.ctx = ctx
		s.mu.Unlock()
	}
	// 鎖順序：l3Mu → mu。
	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()
	s.runStartupCrashRecovery(ctx)
}

// runStartupCrashRecovery 在啟動時檢查並（安全時）自動還原 L3 殘留備份。
// 需在持有 l3Mu 的情況下呼叫。
func (s *Service) runStartupCrashRecovery(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := s.opts.Clock().UTC()
	rep := CrashRecoveryReport{Checked: true, CheckedAt: &now}
	if s.opts.L3Backend == nil {
		rep.Detail = "未設定 L3 後端，略過崩潰恢復檢查。"
		s.setCrashRecovery(rep)
		return
	}

	pf := s.opts.L3Backend.Preflight(ctx)
	rep.ConfigPath = pf.ConfigPath
	if !pf.HasOrphanBackup {
		rep.Detail = "未偵測到未還原的 L3 設定備份。"
		s.setCrashRecovery(rep)
		return
	}

	rep.Detected = true
	if pf.ServiceConflict {
		// ProxiFyreService 執行中時還原會覆寫服務正在使用的設定，必須交由使用者處理。
		rep.ServiceConflict = true
		rep.Detail = "偵測到未還原的 L3 設定備份，但 ProxiFyreService 正在執行中；為避免覆寫服務使用中的設定，已略過自動還原，請先停止 ProxiFyreService 再手動還原。"
		s.setCrashRecovery(rep)
		return
	}

	if err := s.opts.L3Backend.RecoverBackup(); err != nil {
		rep.Error = err.Error()
		if pf.IsAdmin {
			// 已是管理員卻仍失敗，提權無濟於事，必須引導使用者檢視真正原因。
			rep.Detail = "偵測到未還原的 L3 設定備份，自動還原失敗；請檢視錯誤原因後手動還原。"
		} else {
			rep.NeedsAdmin = true
			rep.Detail = "偵測到未還原的 L3 設定備份，自動還原失敗；請以系統管理員身分重新啟動後再手動還原。"
		}
	} else {
		rep.AutoRecovered = true
		rep.Resolved = true
		rep.Detail = "偵測到未還原的 L3 設定備份，已於啟動時自動還原。"
	}
	s.setCrashRecovery(rep)
}

func (s *Service) setCrashRecovery(rep CrashRecoveryReport) {
	s.mu.Lock()
	s.crashRecovery = rep
	s.mu.Unlock()
}

// GetCrashRecovery 回傳啟動崩潰恢復報告的深拷貝快照。
func (s *Service) GetCrashRecovery() CrashRecoveryReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.crashRecovery
	if out.CheckedAt != nil {
		t := *out.CheckedAt
		out.CheckedAt = &t
	}
	return out
}

// ListAppPresets 回傳常用軟體預設範本（每次呼叫皆為全新深拷貝）。
func (s *Service) ListAppPresets() []profile.AppPreset { return profile.DefaultAppPresets() }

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
	if ctx == nil {
		ctx = context.Background()
	}

	// 鎖順序：l3Mu → mu。
	s.l3Mu.Lock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.l3Mu.Unlock()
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

	// 即使沒有登記中的 L3 會話也要停止後端，確保設定被還原、零殘留行程。
	if s.opts.L3Backend != nil {
		_ = s.opts.L3Backend.Stop(ctx)
	}
	s.l3Mu.Unlock()

	s.wg.Wait()
}

// ---------------------------------------------------------------- 應用資訊

// GetAppInfo 回傳版本、資料路徑與平台。
func (s *Service) GetAppInfo() AppInfo {
	return AppInfo{
		Version:     Version,
		DataPath:    s.store.Path(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		InitialView: s.opts.InitialView,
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

	res, writeErr, err := s.probeSocks5Node(p)
	if err != nil {
		return nil, err
	}
	if writeErr != nil {
		return res, writeErr
	}
	return res, nil
}

// probeSocks5Node 是 SOCKS5 TCP + UDP Associate 自檢與節點回寫的唯一實作
// （TestProxySOCKS5 與 requireL3Socks5 共用，避免兩條路徑漂移）。
//
// 回傳 (res, writeErr, err)：
//   - err != nil：探測本身失敗（prober 錯誤或回傳 nil），res 為 nil；
//   - writeErr != nil：探測成功但回寫節點失敗，res 仍可用；
//   - 兩者皆 nil：探測成功；TCP 握手成功後已重新讀取最新節點並回寫 UDPSupported
//     （重新讀取是為了不覆蓋使用者在探測期間的併發編輯）。
func (s *Service) probeSocks5Node(p profile.ProxyProfile) (*socksprobe.Result, error, error) {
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
		return nil, nil, err
	}
	if res == nil {
		return nil, nil, errors.New("app: socks prober returned no result")
	}
	if !res.TCPOK {
		return res, nil, nil
	}

	latest, ok := s.store.GetProxy(strings.TrimSpace(p.ID))
	if !ok {
		return res, nil, nil
	}
	udp := res.UDPASSOCIATE
	latest.UDPSupported = &udp
	latest.UpdatedAt = s.opts.Clock().UTC()
	if werr := s.store.UpsertProxy(latest); werr != nil {
		return res, werr, nil
	}
	return res, nil, nil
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

// DeleteApp 刪除軟體；該軟體仍有運行中的 L3 會話時拒絕，避免留下孤立規則。
func (s *Service) DeleteApp(id string) error {
	id = strings.TrimSpace(id)

	s.l3Mu.Lock()
	s.reconcileL3()
	s.mu.Lock()
	busy := false
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 && sess.dto.AppID == id {
			busy = true
			break
		}
	}
	s.mu.Unlock()
	s.l3Mu.Unlock()

	if busy {
		return fmt.Errorf("app: app %q has a running L3 session; stop it before deleting", id)
	}
	return s.store.DeleteApp(id)
}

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
//   - L3：強制上游 SOCKS5 TCP + UDP Associate 即時自檢（節點不支援 UDP 即攔截），
//     先套用 L3 規則（確保封包轉發早於目標程式第一個封包），再原生啟動目標程式；
//     目標行程樹全部退出後自動撤銷該會話的 L3 規則（無其他 L3 會話時停止後端並還原
//     app-config.json；仍有其他會話時熱更新只保留其餘規則）。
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
		mode      string
		proxyName string
		proxyDisp string
	)

	switch a.Mode {
	case profile.ModeL3:
		return s.launchL3(a, true)
	case profile.ModeSystem:
		mode = profile.ModeSystem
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
		mode = profile.ModeL1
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

	return s.launch(a, cfg, mode, proxyName, proxyDisp)
}

// StartL3Rule 只套用 L3 規則、不啟動目標 .exe（使用者自行開啟遊戲）。
func (s *Service) StartL3Rule(appID string) (RunningSession, error) {
	a, ok := s.store.GetApp(strings.TrimSpace(appID))
	if !ok {
		return RunningSession{}, fmt.Errorf("app: app %q not found", appID)
	}
	if a.Mode != profile.ModeL3 {
		return RunningSession{}, fmt.Errorf("app: app %q is in mode %q; only L3 apps can start an L3 rule", a.ID, a.Mode)
	}
	return s.launchL3(a, false)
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
func (s *Service) launch(a profile.AppProfile, cfg jobrunner.LaunchConfig, mode, proxyName, proxyDisp string) (RunningSession, error) {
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
			Mode:         mode,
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

// watch 等待整棵 Job 進程樹自然退出；退出後自動標記並釋放句柄。
func (s *Service) watch(sess *session) {
	defer s.wg.Done()
	if !waitForProcessTree(sess.stopCh, sess.handle) {
		return
	}
	s.markExited(sess)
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

// reconcileL3 在後端已停止（例：ProxiFyre 意外崩潰並還原設定）時，
// 把所有仍標記為運行中的 L3 會話一併收斂為已結束，避免卡死 DeleteApp /
// SaveL3Settings 改路徑 / RecoverL3Backup / 同一 App 重啟，
// 也避免後續啟動把已失效會話的規則靜默重新套用。
// 需在持有 l3Mu 的情況下呼叫（鎖順序：l3Mu → mu）。
func (s *Service) reconcileL3() {
	s.mu.Lock()
	targets := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 {
			targets = append(targets, sess)
		}
	}
	s.mu.Unlock()
	if len(targets) == 0 || s.opts.L3Backend == nil {
		return
	}
	if s.opts.L3Backend.Status().Running {
		return
	}
	for _, sess := range targets {
		sess.signalStop()
		s.markExited(sess)
	}
}

// ListSessions 依啟動時間新→舊回傳會話快照。
func (s *Service) ListSessions() []RunningSession {
	// 先於 s.mu 判斷是否含運行中 L3 會話；僅在需要時才取得 l3Mu 進行對帳，
	// 鎖順序一律為 l3Mu → mu，絕不反向取鎖以免死鎖。
	s.mu.Lock()
	hasRunningL3 := false
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 {
			hasRunningL3 = true
			break
		}
	}
	s.mu.Unlock()
	if hasRunningL3 {
		s.l3Mu.Lock()
		s.reconcileL3()
		s.l3Mu.Unlock()
	}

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
// L3 會話會額外撤銷規則：仍有其他規則時熱更新，否則停止後端並還原設定。
func (s *Service) StopSession(sessionID string) error {
	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()

	s.reconcileL3()

	s.mu.Lock()
	sess, ok := s.sessions[strings.TrimSpace(sessionID)]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("app: session %q not found", sessionID)
	}
	if sess.dto.Mode == profile.ModeL3 {
		return s.stopL3Session(sess)
	}
	sess.signalStop()
	s.markExited(sess)
	return nil
}

// StopAllL3 停止所有 L3 會話並確保後端完全停止；回傳停止的會話數。
func (s *Service) StopAllL3() (int, error) {
	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()

	s.mu.Lock()
	targets := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 {
			targets = append(targets, sess)
		}
	}
	s.mu.Unlock()

	for _, sess := range targets {
		sess.signalStop()
		s.markExited(sess)
	}
	err := s.opts.L3Backend.Stop(s.runtimeCtx())
	return len(targets), err
}

// ---------------------------------------------------------------- L3 設定與診斷

// GetL3Settings 回傳 L3 引擎設定。
func (s *Service) GetL3Settings() profile.L3Settings { return s.store.GetL3Settings() }

// hasRunningL3 需在持有 l3Mu 的情況下呼叫。
func (s *Service) hasRunningL3() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 {
			return true
		}
	}
	return false
}

// SaveL3Settings 儲存 L3 設定；L3 運行期間禁止更改 ProxiFyrePath，
// 否則會失去對既有備份目錄的追蹤，導致使用者原始 app-config.json 無法還原。
func (s *Service) SaveL3Settings(cfg profile.L3Settings) (profile.L3Settings, error) {
	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()

	s.reconcileL3()

	cur := s.store.GetL3Settings()
	if strings.TrimSpace(cfg.ProxiFyrePath) != cur.ProxiFyrePath {
		if s.hasRunningL3() || s.opts.L3Backend.Status().Running {
			return profile.L3Settings{}, errors.New("app: cannot change ProxiFyrePath while L3 is running; stop all L3 sessions first")
		}
	}
	if err := s.store.SaveL3Settings(cfg); err != nil {
		return profile.L3Settings{}, err
	}
	return s.store.GetL3Settings(), nil
}

// GetL3Preflight 回傳唯讀前置檢查報告（不改寫任何檔案）。
func (s *Service) GetL3Preflight() l3.PreflightReport {
	rep := s.opts.L3Backend.Preflight(s.runtimeCtx())
	if rep.Issues == nil {
		rep.Issues = []string{}
	}
	return rep
}

// GetL3Status 回傳 L3 後端狀態快照（永不含密碼）。
func (s *Service) GetL3Status() l3.Status {
	st := s.opts.L3Backend.Status()
	if st.ActiveRules == nil {
		st.ActiveRules = []l3.ActiveRuleSummary{}
	}
	return st
}

// RecoverL3Backup 在沒有運行中 L3 會話時還原殘留備份。
func (s *Service) RecoverL3Backup() error {
	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()

	s.reconcileL3()

	if s.hasRunningL3() {
		return l3.ErrBackupInUse
	}
	if err := s.opts.L3Backend.RecoverBackup(); err != nil {
		return err
	}
	// 手動還原成功後同步清除全域橫幅狀態。
	// AutoRecovered 必須維持 false：它只代表「啟動時自動還原」，
	// 設為 true 會讓前端顯示錯誤的「已於啟動時自動還原」綠色橫幅。
	s.mu.Lock()
	if s.crashRecovery.Detected && !s.crashRecovery.Resolved {
		s.crashRecovery.Resolved = true
		s.crashRecovery.NeedsAdmin = false
		s.crashRecovery.ServiceConflict = false
		s.crashRecovery.Error = ""
		s.crashRecovery.Detail = "已手動還原 L3 設定備份。"
	}
	s.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------- L3 會話

func (s *Service) l3Spec(rules []l3.Rule) l3.SessionSpec {
	settings := s.store.GetL3Settings()
	return l3.SessionSpec{
		Rules:     rules,
		BypassLAN: settings.EffectiveBypassLAN(),
		LogLevel:  settings.LogLevel,
	}
}

// runningL3Rules 回傳除 excludeID 之外所有運行中 L3 會話的規則（需持有 l3Mu）。
func (s *Service) runningL3Rules(excludeID string) []l3.Rule {
	s.mu.Lock()
	out := make([]l3.Rule, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess.dto.ID == excludeID || !sess.dto.Running || sess.dto.Mode != profile.ModeL3 {
			continue
		}
		out = append(out, sess.rule)
	}
	s.mu.Unlock()

	sort.SliceStable(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out
}

// requireL3Socks5 是 L3 啟動的強制前置檢查：目標 App 必須綁定 SOCKS5 節點，
// 且每次啟動都即時探測 TCP + UDP Associate（絕不信任快取的 UDPSupported）。
func (s *Service) requireL3Socks5(a profile.AppProfile) (profile.ProxyProfile, error) {
	if strings.TrimSpace(a.ProxyID) == "" {
		return profile.ProxyProfile{}, fmt.Errorf("app: app %q has no proxy bound; L3 requires a SOCKS5 node", a.ID)
	}
	p, ok := s.store.GetProxy(a.ProxyID)
	if !ok {
		return profile.ProxyProfile{}, fmt.Errorf("app: proxy %q bound to app %q not found", a.ProxyID, a.ID)
	}
	if p.Protocol != profile.ProtocolSOCKS5 {
		return profile.ProxyProfile{}, fmt.Errorf("app: L3 requires a socks5 node; proxy %q uses protocol %q", p.Name, p.Protocol)
	}

	res, _, err := s.probeSocks5Node(p)
	if err != nil {
		return profile.ProxyProfile{}, fmt.Errorf("app: upstream SOCKS5 self-test failed: %w", err)
	}
	if !res.TCPOK {
		return profile.ProxyProfile{}, fmt.Errorf("app: upstream SOCKS5 node %q is unreachable (TCP handshake failed: %s)", p.Name, res.Detail)
	}

	// probeSocks5Node 已於 TCP 握手成功後回寫 UDP 結果；此處重新讀取最新節點，
	// 讓回傳值與實際落盤狀態一致（回寫失敗時即為未變更的原節點）。
	if latest, ok := s.store.GetProxy(p.ID); ok {
		p = latest
	}

	if !res.UDPASSOCIATE {
		return profile.ProxyProfile{}, fmt.Errorf("app: 節點不支援 UDP（UDP Associate 失敗：%s）；L3 需要 UDP 轉發，已攔截啟動", res.Detail)
	}
	return p, nil
}

// launchL3 套用 L3 規則並（選用）啟動目標程式。
func (s *Service) launchL3(a profile.AppProfile, spawnApp bool) (RunningSession, error) {
	p, err := s.requireL3Socks5(a)
	if err != nil {
		return RunningSession{}, err
	}

	rule := l3.Rule{
		AppID:         a.ID,
		AppName:       a.Name,
		ExePath:       a.ExePath,
		DirWhitelist:  append([]string(nil), a.L3DirWhitelist...),
		ProxyHost:     p.Host,
		ProxyPort:     p.Port,
		ProxyUsername: p.Username,
		ProxyPassword: p.Password,
	}

	s.l3Mu.Lock()
	defer s.l3Mu.Unlock()

	// 後端若已意外崩潰，先收斂失效會話，否則會把死規則重新套用。
	s.reconcileL3()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return RunningSession{}, errors.New("app: service is shutting down")
	}
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 && sess.dto.AppID == a.ID {
			s.mu.Unlock()
			return RunningSession{}, fmt.Errorf("app: app %q already has a running L3 session; stop it first", a.ID)
		}
	}
	s.mu.Unlock()

	prev := s.runningL3Rules("")
	prevSpec := s.l3Spec(prev)
	rules := append(append([]l3.Rule(nil), prev...), rule)

	// 先套用規則，確保封包轉發在目標程式發出第一個封包前就生效。
	status, err := s.opts.L3Backend.Apply(s.runtimeCtx(), s.l3Spec(rules))
	if err != nil {
		return RunningSession{}, fmt.Errorf("app: apply L3 rules: %w", err)
	}
	// 熱更新會重啟後端子進程：既有存活會話記錄的 PID 必須跟著更新，
	// 否則 ListSessions() 會持續顯示已死亡的舊 PID。
	s.syncL3PID(status.PID)

	rollback := func() {
		rctx := s.runtimeCtx()
		if len(prev) > 0 {
			if st, rerr := s.opts.L3Backend.Apply(rctx, prevSpec); rerr == nil {
				s.syncL3PID(st.PID)
			}
			return
		}
		_ = s.opts.L3Backend.Stop(rctx)
	}

	var handle ProcessHandle
	if spawnApp {
		cmd := make([]string, 0, len(a.Args)+1)
		cmd = append(cmd, a.ExePath)
		cmd = append(cmd, a.Args...)
		handle, err = s.opts.Starter(jobrunner.LaunchConfig{
			Command:       cmd,
			Dir:           a.WorkDir,
			Env:           a.ExtraEnv,
			SkipEnvProxy:  true,
			SkipArgExpand: true,
		})
		if err != nil {
			rollback()
			return RunningSession{}, err
		}
		if handle == nil {
			rollback()
			return RunningSession{}, errors.New("app: starter returned no process handle")
		}
	}

	id, err := newID("session")
	if err != nil {
		if handle != nil {
			_ = handle.Close()
		}
		rollback()
		return RunningSession{}, err
	}

	sess := &session{
		dto: RunningSession{
			ID:           id,
			AppID:        a.ID,
			AppName:      a.Name,
			ExePath:      a.ExePath,
			Mode:         profile.ModeL3,
			ProxyName:    p.Name,
			ProxyDisplay: proxyDisplay(p),
			L3PID:        status.PID,
			RuleOnly:     !spawnApp,
			StartedAt:    s.opts.Clock(),
			Running:      true,
		},
		handle: handle,
		rule:   rule,
		stopCh: make(chan struct{}),
	}
	if handle != nil {
		sess.dto.RootPID = handle.RootPID()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if handle != nil {
			_ = handle.Close()
		}
		rollback()
		return RunningSession{}, errors.New("app: service is shutting down")
	}
	s.sessions[id] = sess
	if spawnApp {
		// wg.Add 必須與 Shutdown 取得同一把鎖，否則可能 Add 在 Wait 之後。
		s.wg.Add(1)
	}
	out := cloneSession(sess.dto)
	s.mu.Unlock()

	if spawnApp {
		go s.watchL3(sess)
	}
	return out, nil
}

// pidLister 是選用的內部接縫：可列出同一個 Job Object 內仍在運行的所有 PID。
// *jobrunner.Runner 天然滿足此介面，無需修改公開的 ProcessHandle。
type pidLister interface {
	ListPIDs() ([]uint32, error)
}

// waitForProcessTree 等待根行程與同一個 Job Object 內所有子行程都自然退出。
// 回傳 true 代表進程樹自然結束；回傳 false 代表收到 stopCh 外部停止訊號。
func waitForProcessTree(stopCh <-chan struct{}, handle ProcessHandle) bool {
	ticker := time.NewTicker(sessionWaitInterval)
	defer ticker.Stop()

	var waitErr error
	for {
		select {
		case <-stopCh:
			return false
		case <-ticker.C:
		}
		exited, err := handle.WaitExit(sessionWaitInterval)
		if err != nil || exited {
			waitErr = err
			break
		}
	}

	// 根行程退出後，若句柄可列出 Job 內 PID（例：Squirrel / Gemini Launcher /
	// 遊戲啟動器外殼拉起真正子進程後立即退出），必須等整棵行程樹歸零，
	// 否則提前關閉 Job 句柄會觸發 KILL_ON_JOB_CLOSE 把仍在運行的子進程一併殺掉。
	if waitErr == nil {
		if lister, ok := handle.(pidLister); ok {
			for {
				select {
				case <-stopCh:
					return false
				default:
				}
				pids, err := lister.ListPIDs()
				if err != nil || len(pids) == 0 {
					break
				}
				select {
				case <-stopCh:
					return false
				case <-ticker.C:
				}
			}
		}
	}
	return true
}

// watchL3 監看「L3 啟動」會話的目標行程樹；整棵行程樹全部退出後，
// 自動撤銷此會話的 L3 規則（若已無其他 L3 會話則停止後端並還原 app-config.json；
// 若仍有其他 L3 會話則熱更新只保留其餘規則）。
//
// 「僅規則」（StartL3Rule / RuleOnly）不會啟動本 goroutine，規則常駐直到使用者手動停止。
func (s *Service) watchL3(sess *session) {
	defer s.wg.Done()
	if !waitForProcessTree(sess.stopCh, sess.handle) {
		return
	}

	// 行程樹全部退出：自動撤銷此會話的 L3 規則。
	// stopL3Session 對「已結束會話」冪等返回，因此與 StopSession / Shutdown
	// 併發時零重複停止、零死鎖（鎖順序固定為 l3Mu → mu）。
	s.l3Mu.Lock()
	s.reconcileL3()
	_ = s.stopL3Session(sess)
	s.l3Mu.Unlock()
}

// syncL3PID 在後端熱更新成功後，同步所有存活 L3 會話記錄的後端 PID，
// 讓 ListSessions() 與 GetL3Status() 永遠一致。需在持有 l3Mu 的情況下呼叫。
func (s *Service) syncL3PID(pid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 {
			sess.dto.L3PID = pid
		}
	}
}

// markRemainingL3Exited 在後端已停止時，把其餘存活 L3 會話一併標記為結束，
// 避免前端誤導使用者以為它們仍受 L3 代理保護。需在持有 l3Mu 的情況下呼叫。
func (s *Service) markRemainingL3Exited(excludeID string) {
	s.mu.Lock()
	targets := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess.dto.Running && sess.dto.Mode == profile.ModeL3 && sess.dto.ID != excludeID {
			targets = append(targets, sess)
		}
	}
	s.mu.Unlock()

	for _, sess := range targets {
		sess.signalStop()
		s.markExited(sess)
	}
}

// stopL3Session 需在持有 l3Mu 的情況下呼叫。
func (s *Service) stopL3Session(sess *session) error {
	s.mu.Lock()
	running := sess.dto.Running
	s.mu.Unlock()
	if !running {
		return nil
	}

	remaining := s.runningL3Rules(sess.dto.ID)
	var backendErr error
	if len(remaining) > 0 {
		st, err := s.opts.L3Backend.Apply(s.runtimeCtx(), s.l3Spec(remaining))
		if err != nil {
			backendErr = fmt.Errorf("app: update L3 rules: %w", err)
			// 真實後端在啟動失敗時會還原備份並進入未運行狀態；
			// 若後端確實已停止，其餘會話不得再對外宣稱仍受 L3 保護。
			if !s.opts.L3Backend.Status().Running {
				s.markRemainingL3Exited(sess.dto.ID)
			}
		} else {
			s.syncL3PID(st.PID)
		}
	} else if err := s.opts.L3Backend.Stop(s.runtimeCtx()); err != nil {
		backendErr = fmt.Errorf("app: stop L3 backend: %w", err)
	}

	// 即使後端回報錯誤也要釋放目標句柄並標記退出，絕不卡死使用者。
	sess.signalStop()
	s.markExited(sess)
	return backendErr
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
	if req.PollMs < 0 || req.PollMs > MaxProbePollMs || (req.PollMs > 0 && req.PollMs < MinProbePollMs) {
		return 0, 0, fmt.Errorf("app: poll_ms %d out of range %d..%d (0 = default)", req.PollMs, MinProbePollMs, MaxProbePollMs)
	}
	var dur time.Duration
	if !req.ManualStop {
		if req.DurationSec < 0 || req.DurationSec > MaxProbeDurationSec {
			return 0, 0, fmt.Errorf("app: duration_sec %d out of range 0..%d", req.DurationSec, MaxProbeDurationSec)
		}
		dur = time.Duration(req.DurationSec) * time.Second
		if req.DurationSec == 0 {
			dur = time.Duration(DefaultProbeDurationSec) * time.Second
		}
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
		ManualStop:            req.ManualStop,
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
	a.LastMechanism = report.ProxyMechanism
	_ = s.store.UpsertApp(a)
}

// ApplyProbeRecommendation 將探測產出的推薦配置一鍵套用至已儲存的軟體：
// 更新 Mode、冪等補齊 RecommendedArgs（已有 {{PROXY_URL}} 時絕不重複添加），
// 並在 L3 模式且目前目錄白名單為空時自動帶入 ExePath 所在目錄。
func (s *Service) ApplyProbeRecommendation(appID string, rec probe.Recommendation) (profile.AppProfile, error) {
	id := strings.TrimSpace(appID)
	if id == "" {
		return profile.AppProfile{}, errors.New("app: app id is required")
	}
	switch rec.Mode {
	case profile.ModeL1, profile.ModeSystem, profile.ModeL3:
	default:
		return profile.AppProfile{}, fmt.Errorf("app: unsupported recommendation mode %q", rec.Mode)
	}

	a, ok := s.store.GetApp(id)
	if !ok {
		return profile.AppProfile{}, fmt.Errorf("app: app %q not found", id)
	}
	a.Mode = rec.Mode

	hasPlaceholder := false
	for _, arg := range a.Args {
		if strings.Contains(arg, probe.ProxyURLPlaceholder) {
			hasPlaceholder = true
			break
		}
	}
	for _, want := range rec.RecommendedArgs {
		w := strings.TrimSpace(want)
		if w == "" {
			continue
		}
		if strings.Contains(w, probe.ProxyURLPlaceholder) {
			// 冪等：已存在任何帶佔位符的參數就絕不重複添加。
			if hasPlaceholder {
				continue
			}
			a.Args = append(a.Args, w)
			hasPlaceholder = true
			continue
		}
		exists := false
		for _, arg := range a.Args {
			if arg == w {
				exists = true
				break
			}
		}
		if !exists {
			a.Args = append(a.Args, w)
		}
	}

	if rec.Mode == profile.ModeL3 && rec.SuggestL3DirWhitelist && len(a.L3DirWhitelist) == 0 {
		if filepath.IsAbs(a.ExePath) {
			if dir := filepath.Dir(a.ExePath); dir != "" && dir != "." {
				a.L3DirWhitelist = []string{dir}
			}
		}
	}

	a.UpdatedAt = s.opts.Clock().UTC()
	if err := s.store.UpsertApp(a); err != nil {
		return profile.AppProfile{}, err
	}
	saved, ok := s.store.GetApp(id)
	if !ok {
		return profile.AppProfile{}, fmt.Errorf("app: app %q not found after save", id)
	}
	return saved, nil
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

// ClearHistory 清空探測歷史並回傳刪除筆數；appID 為空清空全部，非空僅清空該軟體。
// 僅委派持久化層，絕不動 Apps、Proxies、L3 與 AppProfile.LastVerdict / LastMechanism。
func (s *Service) ClearHistory(appID string) (int, error) {
	return s.store.ClearHistory(strings.TrimSpace(appID))
}

// ---------------------------------------------------------------- L3 一鍵安裝／卸載與提權重啟

// allowedRestartViews 是 --view 的白名單，避免注入任意參數。
var allowedRestartViews = map[string]bool{
	"":         true,
	"apps":     true,
	"proxies":  true,
	"l3":       true,
	"probe":    true,
	"sessions": true,
}

func pathExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func (s *Service) isInstallBusy() bool {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	return s.installBusy
}

func (s *Service) acquireInstall() error {
	s.installMu.Lock()
	defer s.installMu.Unlock()
	if s.installBusy {
		return l3.ErrInstallBusy
	}
	s.installBusy = true
	return nil
}

func (s *Service) releaseInstall() {
	s.installMu.Lock()
	s.installBusy = false
	s.installMu.Unlock()
}

// GetL3InstallState 回傳 L3 安裝狀態快照（含忙碌旗標）。
func (s *Service) GetL3InstallState() l3.InstallState {
	st := s.opts.L3Installer.Inspect(s.runtimeCtx())
	st.Busy = s.isInstallBusy()
	return st
}

// PickInstallerFile 開啟原生選檔對話框選取 .exe / .msi 安裝檔。
func (s *Service) PickInstallerFile() (string, error) {
	if s.opts.InstallerPicker == nil {
		return "", errors.New("app: installer picker is not configured")
	}
	return s.opts.InstallerPicker(s.runtimeCtx())
}

// InstallL3 一鍵安裝 ProxiFyre；成功後可選主動提權重啟。
func (s *Service) InstallL3(req L3InstallRequest) (*L3InstallResponse, error) {
	if err := s.acquireInstall(); err != nil {
		return nil, err
	}
	defer s.releaseInstall()

	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "github"
	}
	opts := l3.InstallOptions{
		Source:    source,
		LocalPath: strings.TrimSpace(req.LocalPath),
	}
	if source == "github" && strings.TrimSpace(req.ProxyID) != "" {
		p, ok := s.store.GetProxy(strings.TrimSpace(req.ProxyID))
		if !ok {
			return nil, fmt.Errorf("app: proxy %q not found", req.ProxyID)
		}
		opts.ProxyURL = p.URL()
	}

	res, err := s.opts.L3Installer.Install(s.runtimeCtx(), opts)
	if err != nil {
		return nil, err
	}
	out := &L3InstallResponse{Result: res}

	pf := s.opts.L3Backend.Preflight(s.runtimeCtx())
	if pf.ExeFound && pf.ExePath != "" && !s.opts.L3Backend.Status().Running {
		cur := s.store.GetL3Settings()
		if !pathExists(cur.ProxiFyrePath) {
			cur.ProxiFyrePath = pf.ExePath
			if err := s.store.SaveL3Settings(cur); err == nil {
				out.AutoDetectedPath = pf.ExePath
			}
		}
	}

	if req.AutoElevate && !pf.IsAdmin {
		if err := s.restartAsAdmin("l3"); err != nil {
			// 安裝本身仍算成功；僅回報提權失敗原因。
			out.ElevateError = err.Error()
		} else {
			out.RestartingAsAdmin = true
		}
	}
	return out, nil
}

// UninstallL3 先停止所有 L3 會話並還原備份，再執行一鍵卸載。
func (s *Service) UninstallL3(includeDriver bool) (*l3.UninstallResult, error) {
	if err := s.acquireInstall(); err != nil {
		return nil, err
	}
	defer s.releaseInstall()

	notes := make([]string, 0, 2)
	if _, err := s.StopAllL3(); err != nil {
		notes = append(notes, "停止 L3 時發生錯誤："+err.Error())
	}
	if err := s.RecoverL3Backup(); err != nil && !errors.Is(err, l3.ErrExeNotFound) {
		notes = append(notes, "還原殘留備份時發生錯誤："+err.Error())
	}

	res, err := s.opts.L3Installer.Uninstall(s.runtimeCtx(), includeDriver)
	if err != nil {
		return nil, err
	}

	cur := s.store.GetL3Settings()
	if strings.TrimSpace(cur.ProxiFyrePath) != "" && !pathExists(cur.ProxiFyrePath) {
		cur.ProxiFyrePath = ""
		_ = s.store.SaveL3Settings(cur)
	}

	if len(notes) > 0 {
		if res.Detail == "" {
			res.Detail = strings.Join(notes, "；")
		} else {
			res.Detail += "；" + strings.Join(notes, "；")
		}
	}
	return res, nil
}

// RestartAsAdmin 以提權方式重啟本應用；已是管理員時回傳 l3.ErrAlreadyAdmin。
func (s *Service) RestartAsAdmin(view string) error {
	return s.restartAsAdmin(view)
}

func (s *Service) restartAsAdmin(view string) error {
	v := strings.ToLower(strings.TrimSpace(view))
	if !allowedRestartViews[v] {
		return fmt.Errorf("app: unknown view %q", view)
	}
	if s.opts.L3Backend.Preflight(s.runtimeCtx()).IsAdmin {
		return l3.ErrAlreadyAdmin
	}
	if s.opts.RelaunchElevated == nil {
		return errors.New("app: relaunch handler is not configured")
	}
	if s.opts.Quitter == nil {
		return errors.New("app: quit handler is not configured")
	}

	args := []string{"--wait-pid", strconv.Itoa(os.Getpid())}
	if v != "" {
		args = append(args, "--view", v)
	}
	// 關鍵不變量：僅在提權新實例確實拉起後才關閉目前實例。
	if err := s.opts.RelaunchElevated(args); err != nil {
		return err
	}
	s.opts.Quitter(s.runtimeCtx())
	return nil
}
