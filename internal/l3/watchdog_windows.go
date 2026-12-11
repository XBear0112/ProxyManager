//go:build windows

package l3

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// 看門狗命令列旗標的單一事實來源（main.go 與測試共用，避免字串漂移）。
const (
	WatchdogFlag          = "--l3-watchdog"
	WatchdogParentPIDFlag = "--parent-pid"
	WatchdogConfigDirFlag = "--config-dir"
)

const (
	// createNoWindow 與 createNewProcessGroup：看門狗為無視窗的背景守護進程。
	// 絕不可加上 CREATE_BREAKAWAY_FROM_JOB，否則在外層受限 Job 下會
	// 直接以 ERROR_ACCESS_DENIED 啟動失敗。
	createNoWindow        = 0x08000000
	createNewProcessGroup = 0x00000200

	// cancelToken 是正常停止時由父進程寫入 stdin 的取消訊號。
	cancelToken = "CANCEL"
	// maxCancelBytes 限制取消通道的最大讀取量，避免異常輸入造成無限緩衝。
	maxCancelBytes = 64

	defaultWatchdogCancelTimeout = 2 * time.Second
	watchdogRestoreRetryInterval = 50 * time.Millisecond
	watchdogRestoreRetryWindow   = 2 * time.Second
	watchdogDrainWindow          = 50 * time.Millisecond
)

// WatchdogHandle 代表已啟動的 L3 異常崩潰清理看門狗。
type WatchdogHandle interface {
	// CancelAndWait 通知看門狗正常結束（不觸碰磁碟設定檔）並在 timeout 內等待其退出；
	// 若逾時仍未退出則強制終止，確保零殘留。重複呼叫必須冪等且執行緒安全。
	CancelAndWait(timeout time.Duration) error
}

// WatchdogStarter 啟動監看 parentPID 的看門狗，當主進程異常終止時還原 configDir 的備份。
type WatchdogStarter func(parentPID uint32, configDir string) (WatchdogHandle, error)

// NewSelfWatchdogStarter 以自身執行檔啟動 --l3-watchdog 子進程。
func NewSelfWatchdogStarter() WatchdogStarter {
	exe, err := os.Executable()
	if err != nil {
		return func(uint32, string) (WatchdogHandle, error) {
			return nil, fmt.Errorf("l3: resolve watchdog executable: %w", err)
		}
	}
	return NewCommandWatchdogStarter(exe, nil, nil)
}

// NewCommandWatchdogStarter 以指定執行檔與額外參數／環境變數啟動看門狗（測試用建構子）。
//
// extraArgs 會排在必要參數之前，讓測試用二進位能先完成自身旗標解析。
func NewCommandWatchdogStarter(exePath string, extraArgs []string, extraEnv []string) WatchdogStarter {
	return func(parentPID uint32, configDir string) (WatchdogHandle, error) {
		exe := strings.TrimSpace(exePath)
		if exe == "" {
			return nil, errors.New("l3: watchdog executable path is required")
		}
		args := make([]string, 0, len(extraArgs)+5)
		args = append(args, extraArgs...)
		args = append(args,
			WatchdogFlag,
			WatchdogParentPIDFlag, strconv.FormatUint(uint64(parentPID), 10),
			WatchdogConfigDirFlag, configDir,
		)
		cmd := exec.Command(exe, args...)
		if len(extraEnv) > 0 {
			cmd.Env = append(os.Environ(), extraEnv...)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: createNoWindow | createNewProcessGroup,
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, fmt.Errorf("l3: watchdog stdin pipe: %w", err)
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			return nil, fmt.Errorf("l3: start watchdog: %w", err)
		}
		return &commandWatchdog{cmd: cmd, stdin: stdin, done: make(chan struct{})}, nil
	}
}

type commandWatchdog struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser

	mu      sync.Mutex
	started bool
	timeout time.Duration
	result  error
	done    chan struct{}
}

// CancelAndWait 寫入 CANCEL、關閉 stdin 並等待看門狗退出；逾時則強制終止。
// 重複呼叫共用同一次取消流程，結果快取於 result，確保冪等且執行緒安全。
func (w *commandWatchdog) CancelAndWait(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultWatchdogCancelTimeout
	}
	w.mu.Lock()
	if !w.started {
		w.started = true
		w.timeout = timeout
		go w.run()
	}
	done := w.done
	w.mu.Unlock()

	<-done

	w.mu.Lock()
	defer w.mu.Unlock()
	return w.result
}

func (w *commandWatchdog) run() {
	if _, err := io.WriteString(w.stdin, cancelToken+"\n"); err != nil {
		// 寫入失敗代表管線已斷（看門狗可能已自行結束），仍必須回收進程。
		_ = err
	}
	_ = w.stdin.Close()

	waitCh := make(chan error, 1)
	go func() { waitCh <- w.cmd.Wait() }()

	var res error
	select {
	case err := <-waitCh:
		// 正常收到 CANCEL 時子進程以 0 退出；非零退出必須保留並回報根因，
		// 絕不可靜默吞掉（否則參數錯誤或異常崩潰會被誤判為乾淨結束）。
		if err != nil {
			res = fmt.Errorf("l3: watchdog exited abnormally: %w", err)
		}
	case <-time.After(w.timeout):
		if w.cmd.Process != nil {
			_ = w.cmd.Process.Kill()
		}
		<-waitCh
		res = fmt.Errorf("l3: watchdog did not exit within %s; terminated", w.timeout)
	}

	w.mu.Lock()
	w.result = res
	w.mu.Unlock()
	close(w.done)
}

// RunWatchdog 是看門狗子進程的主體：父進程異常終止時還原 configDir 的備份。
//
// 收到正常取消訊號時立即回傳 nil 且絕不觸碰任何檔案；
// 未收到取消而父進程退出時，以短重試還原備份（容忍 ProxiFyre 剛被
// KILL_ON_JOB_CLOSE 結束時尚未釋放的檔案鎖）。
//
// 任何路徑返回前都會以停止事件喚醒父進程 waiter、等待其收斂並關閉所有
// Win32 句柄，確保零句柄洩漏與零 goroutine 洩漏。
func RunWatchdog(parentPID uint32, configDir string, cancelReader io.Reader) error {
	if parentPID == 0 {
		return errors.New("l3: watchdog parent pid is required")
	}
	dir := strings.TrimSpace(configDir)
	if dir == "" {
		return errors.New("l3: watchdog config dir is required")
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("l3: watchdog config dir must be absolute: %q", dir)
	}

	cancelCh := make(chan string, 1)
	if cancelReader != nil {
		go func() {
			data, _ := io.ReadAll(io.LimitReader(cancelReader, maxCancelBytes))
			cancelCh <- strings.TrimSpace(string(data))
		}()
	} else {
		cancelCh <- ""
	}

	parentExited := make(chan struct{})
	var (
		procHandle windows.Handle
		stopEvt    windows.Handle
		waiter     sync.WaitGroup
	)
	// 必須帶 SYNCHRONIZE，否則等待父進程退出會以 ERROR_ACCESS_DENIED 失敗。
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, parentPID)
	switch {
	case err != nil || h == 0:
		// 開不出句柄代表父進程已不存在。
		close(parentExited)
	default:
		procHandle = h
		evt, eerr := windows.CreateEvent(nil, 1, 0, nil)
		if eerr != nil || evt == 0 {
			close(parentExited)
		} else {
			stopEvt = evt
			waiter.Add(1)
			go func() {
				defer waiter.Done()
				// 同時等待「父進程退出」與「本函式要求收斂」，
				// 讓正常取消路徑也能立刻喚醒並回收這個 goroutine。
				_, _ = windows.WaitForMultipleObjects([]windows.Handle{procHandle, stopEvt}, false, windows.INFINITE)
				close(parentExited)
			}()
		}
	}
	defer func() {
		if stopEvt != 0 {
			_ = windows.SetEvent(stopEvt)
		}
		waiter.Wait()
		if procHandle != 0 {
			_ = windows.CloseHandle(procHandle)
		}
		if stopEvt != 0 {
			_ = windows.CloseHandle(stopEvt)
		}
	}()

	select {
	case msg := <-cancelCh:
		if msg == cancelToken {
			return nil
		}
		// 管線非正常關閉：等父進程確實結束後才還原，避免與父進程爭檔案。
		<-parentExited
	case <-parentExited:
		// 父進程先結束：留短視窗排空管線中可能已寫入的 CANCEL。
		select {
		case msg := <-cancelCh:
			if msg == cancelToken {
				return nil
			}
		case <-time.After(watchdogDrainWindow):
		}
	}

	return restoreWithRetry(dir)
}

func restoreWithRetry(dir string) error {
	deadline := time.Now().Add(watchdogRestoreRetryWindow)
	var last error
	for {
		last = RestoreBackup(dir)
		if last == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(watchdogRestoreRetryInterval)
	}
	return fmt.Errorf("l3: watchdog restore backup in %s: %w", dir, last)
}
