//go:build windows

package l3

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/profile"
)

const (
	defaultStartupCheckWait = 250 * time.Millisecond
	defaultWatchInterval    = 250 * time.Millisecond
)

// ProcessHandle 是被啟動子進程的最小生命週期接縫。
type ProcessHandle interface {
	RootPID() uint32
	WaitExit(timeout time.Duration) (bool, error)
	Close() error
}

// Starter 啟動一個隔離的 ProxiFyre 子進程。
type Starter func(cfg jobrunner.LaunchConfig) (ProcessHandle, error)

// ProxiFyreOptions 注入所有外部接縫，方便完全離線測試。
type ProxiFyreOptions struct {
	// ExePathProvider 若回傳非空白路徑則優先使用（需為存在的常規檔案）。
	ExePathProvider func() string
	// SearchPaths 依序嘗試的候選執行檔路徑。
	SearchPaths []string

	IsAdmin                func() bool
	DriverChecker          func() DriverStatus
	ServiceConflictChecker func() bool

	Starter Starter
	Clock   func() time.Time

	// StartupCheckWait：0 代表使用預設 250ms；< 0 代表不等待，
	// 僅做一次非阻塞輪詢（測試用）；> 0 代表等待該時長。
	StartupCheckWait time.Duration
	// WatchInterval：0 代表使用預設 250ms；< 0 代表停用背景監看。
	WatchInterval time.Duration

	// WatchdogStarter 為選填；nil 代表不啟動崩潰清理看門狗（既有測試零副作用）。
	WatchdogStarter WatchdogStarter
	// SelfPID 回傳看門狗要監看的父進程 PID；nil 代表使用 os.Getpid()。
	SelfPID func() uint32
}

// ProxiFyreAdapter 以隔離子進程方式管理 ProxiFyre。
type ProxiFyreAdapter struct {
	opts ProxiFyreOptions

	// opMu 序列化 Apply / Stop / RecoverBackup 生命週期操作。
	opMu sync.Mutex
	// mu 僅保護狀態欄位，Status / Preflight / watcher 皆可短暫持有。
	mu sync.Mutex
	wg sync.WaitGroup

	running   bool
	handle    ProcessHandle
	exePath   string
	dir       string
	rules     []ActiveRuleSummary
	startedAt *time.Time
	lastError string
	gen       uint64
	stopWatch chan struct{}
	// watchdog 在冷啟動建立備份後啟動，直到還原完成才被取消。
	watchdog WatchdogHandle
}

var _ Backend = (*ProxiFyreAdapter)(nil)

// NewProxiFyreAdapter 建立適配器並補上未注入的預設接縫。
func NewProxiFyreAdapter(opts ProxiFyreOptions) *ProxiFyreAdapter {
	if opts.IsAdmin == nil {
		opts.IsAdmin = defaultIsAdmin
	}
	if opts.DriverChecker == nil {
		opts.DriverChecker = defaultDriverStatus
	}
	if opts.ServiceConflictChecker == nil {
		opts.ServiceConflictChecker = defaultServiceConflict
	}
	if opts.Starter == nil {
		opts.Starter = func(cfg jobrunner.LaunchConfig) (ProcessHandle, error) {
			r, err := jobrunner.Start(cfg)
			if err != nil {
				return nil, err
			}
			return r, nil
		}
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if len(opts.SearchPaths) == 0 {
		opts.SearchPaths = defaultSearchPaths()
	}
	if opts.StartupCheckWait == 0 {
		opts.StartupCheckWait = defaultStartupCheckWait
	}
	if opts.WatchInterval == 0 {
		opts.WatchInterval = defaultWatchInterval
	}
	if opts.SelfPID == nil {
		opts.SelfPID = func() uint32 { return uint32(os.Getpid()) }
	}
	return &ProxiFyreAdapter{opts: opts}
}

// Name 回傳後端識別碼。
func (a *ProxiFyreAdapter) Name() string { return profile.L3BackendProxiFyre }

func isRegularFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func (a *ProxiFyreAdapter) resolveExe() (string, bool) {
	if a.opts.ExePathProvider != nil {
		if p := strings.TrimSpace(a.opts.ExePathProvider()); p != "" {
			return p, isRegularFile(p)
		}
	}
	for _, p := range a.opts.SearchPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if isRegularFile(p) {
			return p, true
		}
	}
	return "", false
}

func (a *ProxiFyreAdapter) buildReport(running bool) PreflightReport {
	rep := PreflightReport{Backend: a.Name(), Issues: []string{}}
	exe, found := a.resolveExe()
	rep.ExePath = exe
	rep.ExeFound = found
	dir := ""
	if exe != "" {
		dir = filepath.Dir(exe)
		rep.ConfigPath = filepath.Join(dir, ConfigFileName)
	}
	rep.IsAdmin = a.opts.IsAdmin()
	ds := a.opts.DriverChecker()
	rep.DriverInstalled = ds.Installed
	rep.DriverRunning = ds.Running
	rep.DriverDetail = ds.Detail
	rep.ServiceConflict = a.opts.ServiceConflictChecker()
	rep.HasOrphanBackup = !running && found && dir != "" && HasBackupState(dir)
	rep.Ready = rep.IsAdmin && rep.ExeFound && rep.DriverInstalled && !rep.ServiceConflict && !rep.HasOrphanBackup

	if !rep.IsAdmin {
		rep.Issues = append(rep.Issues, "需要以系統管理員身分執行")
	}
	if !rep.ExeFound {
		rep.Issues = append(rep.Issues, "找不到 ProxiFyre.exe")
	}
	if !rep.DriverInstalled {
		rep.Issues = append(rep.Issues, "未安裝 NDISAPI (ndisrd) 驅動")
	}
	if rep.ServiceConflict {
		rep.Issues = append(rep.Issues, "ProxiFyreService 正在執行中")
	}
	if rep.HasOrphanBackup {
		rep.Issues = append(rep.Issues, "偵測到未還原的設定備份，請先執行 RecoverBackup")
	}
	return rep
}

// Preflight 全程唯讀，不改寫任何檔案。
func (a *ProxiFyreAdapter) Preflight(ctx context.Context) PreflightReport {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	return a.buildReport(running)
}

func preconditionError(rep PreflightReport) error {
	switch {
	case !rep.IsAdmin:
		return ErrNotElevated
	case !rep.ExeFound:
		return ErrExeNotFound
	case !rep.DriverInstalled:
		return ErrDriverMissing
	case rep.ServiceConflict:
		return ErrServiceConflict
	case rep.HasOrphanBackup:
		return ErrOrphanBackup
	}
	return nil
}

func (a *ProxiFyreAdapter) setLastError(err error) {
	a.mu.Lock()
	a.lastError = err.Error()
	a.mu.Unlock()
}

// detachIfRunning 在「同一次 a.mu.Lock()」內完成「是否運行中」判斷與 detach，
// 消除 Apply 熱更新與 watcher 意外退出之間的 Check-Then-Act 競態。
//
// 回傳 (dir, exe, handle, wasRunning)：wasRunning == false 代表沒有任何運行中的
// 會話可熱更新（例如 watcher 剛搶先完成還原），呼叫端必須落回冷啟動分支
// 重新建立備份，否則會在沒有備份的情況下覆寫使用者的原始 app-config.json。
func (a *ProxiFyreAdapter) detachIfRunning() (string, string, ProcessHandle, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	stop := a.stopWatch
	a.stopWatch = nil
	a.gen++
	h := a.handle
	a.handle = nil
	wasRunning := a.running
	a.running = false
	a.rules = nil
	a.startedAt = nil
	dir, exe := a.dir, a.exePath
	if stop != nil {
		close(stop)
	}
	return dir, exe, h, wasRunning
}

// Apply 套用一組新規則；已運行時視為熱更新（保留原始備份）。
func (a *ProxiFyreAdapter) Apply(ctx context.Context, spec SessionSpec) (Status, error) {
	cfg, summaries, err := BuildProxiFyreConfig(spec)
	if err != nil {
		return a.Status(), err
	}
	payload, err := MarshalProxiFyreConfig(cfg)
	if err != nil {
		return a.Status(), err
	}

	a.opMu.Lock()
	defer a.opMu.Unlock()

	// 單一原子操作：同時完成「是否運行中」判斷與 detach。
	// 若 watcher 剛好搶先完成意外退出還原，wasRunning 會是 false，
	// 此時必須落回冷啟動分支重新建立備份；否則熱更新會在沒有備份的情況下
	// 覆寫 app-config.json，導致使用者原始設定永久遺失。
	dir, exe, h, wasRunning := a.detachIfRunning()
	if wasRunning {
		// 熱更新 M → N：只關閉舊子進程，絕不還原或覆寫原始備份。
		if h != nil {
			_ = h.Close()
		}
		a.wg.Wait()
		if err := a.launch(dir, exe, payload, summaries); err != nil {
			return a.Status(), err
		}
		return a.Status(), nil
	}

	// 冷啟動：先讓任何剛收尾的 watcher 完全結束，再重新建立備份。
	a.wg.Wait()

	rep := a.buildReport(false)
	if err := preconditionError(rep); err != nil {
		a.setLastError(err)
		return a.Status(), err
	}
	exePath := rep.ExePath
	cfgDir := filepath.Dir(exePath)
	if _, err := BeginBackup(cfgDir, a.opts.Clock()); err != nil {
		a.setLastError(err)
		return a.Status(), err
	}
	a.mu.Lock()
	a.exePath = exePath
	a.dir = cfgDir
	a.mu.Unlock()
	// 備份一建立就立刻啟動看門狗：此後任何時刻主進程異常終止都能兜底還原。
	if a.opts.WatchdogStarter != nil {
		wd, werr := a.opts.WatchdogStarter(a.opts.SelfPID(), cfgDir)
		if werr != nil {
			err := fmt.Errorf("l3: start watchdog: %w", werr)
			// 剛建好的備份無人認領，必須回滾乾淨，否則會留下孤立狀態檔。
			if rerr := RestoreBackup(cfgDir); rerr != nil {
				err = fmt.Errorf("%w (backup restore failed: %v)", err, rerr)
			}
			a.setLastError(err)
			return a.Status(), err
		}
		a.mu.Lock()
		a.watchdog = wd
		a.mu.Unlock()
	}
	if err := a.launch(cfgDir, exePath, payload, summaries); err != nil {
		return a.Status(), err
	}
	return a.Status(), nil
}

// launch 寫入設定並啟動子進程；任何失敗都會安全還原原始備份並保持未運行。
func (a *ProxiFyreAdapter) launch(dir, exe string, payload []byte, summaries []ActiveRuleSummary) error {
	fail := func(err error) error {
		// 還原失敗絕不可靜默吞掉：呼叫端與 LastError 必須知道原始設定可能未復原。
		if rerr := RestoreBackup(dir); rerr != nil {
			err = fmt.Errorf("%w (backup restore failed: %v)", err, rerr)
		}
		a.mu.Lock()
		wd := a.watchdog
		a.watchdog = nil
		a.running = false
		a.handle = nil
		a.rules = nil
		a.startedAt = nil
		a.lastError = err.Error()
		a.mu.Unlock()
		// 還原完成後才取消看門狗，且絕不持鎖等待子進程。
		if wd != nil {
			if werr := wd.CancelAndWait(defaultWatchdogCancelTimeout); werr != nil {
				err = fmt.Errorf("%w (watchdog cancel failed: %v)", err, werr)
				a.setLastError(err)
			}
		}
		return err
	}

	if err := WriteConfigAtomic(dir, payload); err != nil {
		return fail(fmt.Errorf("l3: write config: %w", err))
	}
	h, err := a.opts.Starter(jobrunner.LaunchConfig{
		Command:       []string{exe},
		Dir:           dir,
		SkipEnvProxy:  true,
		SkipArgExpand: true,
		// ProxiFyre 是背景引擎：必須靜默啟動，避免彈出無法用 Ctrl+C 關閉的黑框。
		HideWindow: true,
	})
	if err != nil {
		return fail(fmt.Errorf("l3: start proxifyre: %w", err))
	}
	exited, werr := h.WaitExit(a.opts.StartupCheckWait)
	if werr != nil || exited {
		_ = h.Close()
		if werr != nil {
			return fail(fmt.Errorf("l3: startup check: %w", werr))
		}
		return fail(errors.New("l3: proxifyre exited immediately after start"))
	}

	now := a.opts.Clock()
	a.mu.Lock()
	a.handle = h
	a.running = true
	a.rules = summaries
	a.lastError = ""
	ts := now
	a.startedAt = &ts
	a.mu.Unlock()
	a.startWatcher(h)
	return nil
}

func (a *ProxiFyreAdapter) startWatcher(h ProcessHandle) {
	if a.opts.WatchInterval < 0 {
		return
	}
	a.mu.Lock()
	a.gen++
	gen := a.gen
	stop := make(chan struct{})
	a.stopWatch = stop
	a.wg.Add(1)
	a.mu.Unlock()
	go a.watch(gen, h, stop, a.opts.WatchInterval)
}

func (a *ProxiFyreAdapter) watch(gen uint64, h ProcessHandle, stop <-chan struct{}, interval time.Duration) {
	defer a.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			exited, err := h.WaitExit(0)
			if err == nil && !exited {
				continue
			}
			// 錯誤與退出同樣代表句柄不再可用，必須走安全收尾；
			// 否則壞句柄會讓狀態永久卡在 Running: true 且備份永不還原。
			a.handleUnexpectedExit(gen, h, err)
			return
		}
	}
}

// handleUnexpectedExit 處理非 Stop / Apply 觸發的意外退出：還原備份並清空狀態。
func (a *ProxiFyreAdapter) handleUnexpectedExit(gen uint64, h ProcessHandle, cause error) {
	// 全程持鎖：先關閉句柄並還原備份，最後才對外發布「未運行」。
	// 如此一來任何觀察到停止的呼叫端，都必然看到已還原的 app-config.json，
	// 且與 Stop / Apply 的 detach 互斥，不會有重複還原或髒檔殘留。
	a.mu.Lock()
	if a.gen != gen || !a.running || a.handle != h {
		a.mu.Unlock()
		return
	}
	dir := a.dir
	_ = h.Close()
	rerr := RestoreBackup(dir)
	wd := a.watchdog
	a.watchdog = nil
	a.running = false
	a.handle = nil
	a.rules = nil
	a.startedAt = nil
	a.stopWatch = nil
	msg := "l3: proxifyre exited unexpectedly"
	if cause != nil {
		msg = fmt.Sprintf("l3: proxifyre wait failed (%v)", cause)
	}
	// 只有真的還原成功才可對外宣稱已還原；否則明確回報還原失敗。
	if rerr == nil {
		msg += "; config backup restored"
	} else {
		msg = fmt.Sprintf("%s; config backup restore failed: %v", msg, rerr)
	}
	a.lastError = msg
	a.mu.Unlock()

	// 釋放 a.mu 之後才等待看門狗；仍在 watch() goroutine 內，
	// 因此 a.wg.Wait() 會自動等看門狗收尾完畢。
	if wd != nil {
		_ = wd.CancelAndWait(defaultWatchdogCancelTimeout)
	}
}

// Stop 冪等且執行緒安全：停止 watcher、關閉句柄、還原備份。
func (a *ProxiFyreAdapter) Stop(ctx context.Context) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	dir, _, h, wasRunning := a.detachIfRunning()
	if h != nil {
		_ = h.Close()
	}
	a.wg.Wait()
	var err error
	if wasRunning && dir != "" {
		// 沒有運行中的會話（含 watcher 已搶先完成還原）時 RestoreBackup 為冪等 no-op。
		err = RestoreBackup(dir)
	}
	// 還原完成後才取消看門狗：若 Stop() 中途崩潰，看門狗仍能兜底還原。
	a.mu.Lock()
	wd := a.watchdog
	a.watchdog = nil
	a.mu.Unlock()
	if wd != nil {
		if werr := wd.CancelAndWait(defaultWatchdogCancelTimeout); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

// RecoverBackup 在未運行時還原殘留備份。
func (a *ProxiFyreAdapter) RecoverBackup() error {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	if running {
		return ErrBackupInUse
	}
	exe, found := a.resolveExe()
	if !found {
		return ErrExeNotFound
	}
	return RestoreBackup(filepath.Dir(exe))
}

// Status 回傳深拷貝快照，ActiveRules 永為非 nil 且不含密碼。
func (a *ProxiFyreAdapter) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusLocked()
}

func (a *ProxiFyreAdapter) statusLocked() Status {
	st := Status{
		Backend:     a.Name(),
		Running:     a.running,
		ExePath:     a.exePath,
		ActiveRules: make([]ActiveRuleSummary, 0, len(a.rules)),
		LastError:   a.lastError,
	}
	for _, r := range a.rules {
		st.ActiveRules = append(st.ActiveRules, ActiveRuleSummary{
			AppID:        r.AppID,
			AppName:      r.AppName,
			AppNames:     append([]string(nil), r.AppNames...),
			ProxyDisplay: r.ProxyDisplay,
		})
	}
	if a.handle != nil {
		st.PID = a.handle.RootPID()
	}
	if a.exePath != "" {
		st.ConfigPath = filepath.Join(filepath.Dir(a.exePath), ConfigFileName)
	}
	if a.dir != "" {
		st.BackupActive = HasBackupState(a.dir)
	}
	if a.startedAt != nil {
		t := *a.startedAt
		st.StartedAt = &t
	}
	return st
}
